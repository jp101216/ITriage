# SignDrop Guard (sdguard.sys)

A Windows file system minifilter that refuses the privileged file write
SignDrop depends on, while CLFS logfile authentication stays on.

SignDrop (published 10 November 2026, no CVE or Microsoft fix as of 29
November) gets Microsoft Defender to open a prepared CLFS log as SYSTEM.
`clfs.sys` then creates the log's `.cnpf` authentication file with the log's
own security descriptor, and Object Manager symbolic links redirect that
create to `C:\Program Files\Common Files\microsoft shared\ink\hid.dll`,
which `consent.exe` loads as SYSTEM. Turning CLFS authentication off removes
the path but reopens the older CLFS memory-corruption bugs, so that isn't a
fix.

Symbolic links are resolved before a create reaches the file system, so a
minifilter sees the real target, not the `.cnpf` name CLFS asked for. That's
where the guard sits.

> **Status: lab only.** It builds in CI and its decision logic is unit-tested,
> but it hasn't yet been run against the exploit on a real machine. It's
> test-signed, not production-signed. Start in audit mode.

## Rules

Both live in [`src/decision.c`](src/decision.c), plain C with no kernel
headers, tested in [`tests/test_decision.c`](tests/test_decision.c).

| Rule | Matches | Catches |
|---|---|---|
| `ink-dll` | any create that would write a DLL under `Common Files\microsoft shared\ink` (either Program Files), by anyone except `NT SERVICE\TrustedInstaller` | the public chain, however CLFS issues the create, and the exploit's own overwrite afterwards |
| `untrusted-sd` | a **kernel-mode** create, or set-security, that would leave a file in `System32`, `SysWOW64`, `WinSxS`, `Program Files` or Defender's `ProgramData` folder owned by, or writable by, an account that isn't SYSTEM, a service or Administrators (folders users can already write to are left out) | variants that redirect the same write somewhere else |

Things that don't match: the loader opening a DLL (a plain open), Windows
servicing, administrators' installers (user-mode, so `untrusted-sd` doesn't
apply), and overwrites that keep a file's existing security.

## Modes

`HKLM\SYSTEM\CurrentControlSet\Services\sdguard\Parameters\Mode`, read when
the filter loads:

| Mode | Behaviour |
|---|---|
| `0` (default) | **audit**: log what would be blocked, block nothing |
| `1` | block `ink-dll`, audit `untrusted-sd` |
| `2` | block both |

Any other value audits, so a typo can't start blocking. Change it with
`Install-SdGuard.ps1 -Mode audit|ink|all`, or set the value and run
`fltmc unload sdguard` then `fltmc load sdguard`.

Run audit mode first and read the log. `untrusted-sd` in particular should
stay in audit until it has been quiet through normal use and a Patch Tuesday.

## What it logs

| Where | What |
|---|---|
| System event log, source `sdguard` | 100 started, 101 would have blocked (audit), 102 blocked, 103 unloaded; strings: rule, file (its end, when long), process |
| ETW, provider `SignDropGuard` `{744739b8-6d72-55f0-aee2-eeb73d25cd70}` | the full path and process path, PID, disposition, kernel mode |
| Debugger / DebugView | one line per decision |

Reports are throttled to 32 a minute so a false positive can't flood the log.
Blocking is never throttled.

ITriage reads it: **SignDrop exposure** (`sec.signdrop`) says whether the
guard is loaded and in which mode, and **SignDrop hunt**
(`sec.signdrop-hunt`) reports events 101 to 103.

## Build

CI does it (`.github/workflows/guard.yml`), with the WDK from NuGet, on
`windows-2022`. The `sdguard-lab-x64` artifact has `sdguard.sys` signed with
a throwaway lab certificate, the certificate, the INF and the scripts.

Locally, with Visual Studio 2022 and its C++ workload:

```powershell
cd guard
nuget restore packages.config -PackagesDirectory packages
msbuild sdguard.vcxproj /p:Configuration=Release /p:Platform=x64
```

The decision tests run anywhere with a C compiler:

```sh
cc -std=c11 -Wall -Wextra -Werror -I guard/src guard/src/decision.c guard/tests/test_decision.c -o test_decision && ./test_decision
```

## Lab install

Use a VM you can snapshot, or a lab machine. A bug in a kernel driver
crashes the machine, and test signing lets any test-signed driver load.

1. Turn Secure Boot off in the firmware settings.
2. As administrator: `bcdedit /set testsigning on`, then restart.
3. Download and unzip the `sdguard-lab-x64` artifact from the workflow run.
4. As administrator, in that folder: `.\Install-SdGuard.ps1` (audit mode).
   It trusts the lab certificate on that machine, installs the service and
   event log source, and loads the filter.
5. `fltmc filters` should list `sdguard` at altitude 385300.

Remove it with `.\Uninstall-SdGuard.ps1`, then `bcdedit /set testsigning off`
and turn Secure Boot back on.

## Test plan

1. **Quiet in normal use.** In audit mode, use the machine for a day: install
   and update apps, run Windows Update, use the On-Screen Keyboard, accept
   UAC prompts. The System log should have 100 and nothing else from `sdguard`.
2. **Sees the public chain.** Snapshot. As a standard user, run the
   researcher's public proof-of-concept. Expect event 101 `ink-dll` for
   `hid.dll` by `MsMpEng.exe` (Defender may also block it; note which came
   first). Run ITriage's SignDrop hunt.
3. **Stops it.** Revert, set Mode 1, run it again. Expect event 102, no
   `hid.dll` in the ink folder, no SYSTEM console, and Defender and CLFS
   still working afterwards.
4. Record which process and kernel mode the event shows. That settles two
   things nobody has published yet: whether CLFS issues the create in kernel
   mode, and whether it passes the log's security descriptor on the create
   or sets it afterwards. The rules cover each case either way.

## Limits

- **Signing.** Production kernel drivers need Microsoft's signature, through
  attestation signing in the Partner Center, which needs an EV code-signing
  certificate. Azure Artifact Signing doesn't cover drivers.
- **Altitude.** 385300 is an unassigned test value in the Activity Monitor
  range. Request one from Microsoft before shipping.
- **Administrators can unload it.** By the time an attacker is SYSTEM, it has
  already lost; event 103 records the unload.
- **It's a stopgap.** Microsoft's fix should replace it. Unload it once the
  fix is installed and `sec.signdrop` reads Fixed.
