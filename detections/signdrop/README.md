# SignDrop detections

SignDrop is a Windows local privilege escalation (standard user to SYSTEM)
published with working code on 10 November 2026. It abuses CLFS logfile
authentication, the hardening Microsoft added to the Common Log File System
driver in October 2025. As of 29 November 2026 it has **no CVE, no Microsoft
advisory and no patch**, and the only workaround (turning CLFS authentication
off) reopens the older CLFS memory-corruption exploits it was built to stop.

This folder is the SIEM side of ITriage's two SignDrop modules:

| | What it answers | Where |
|---|---|---|
| `sec.signdrop` | Is this PC in scope? | ITriage |
| `sec.signdrop-hunt` | Was it used here? | ITriage |
| `sigma/` | Alert on it across the estate | your SIEM |
| `sysmon-signdrop.xml` | Record the events the rules and the hunt need | each endpoint |

## How the public chain works, and where each rule fires

Summarised from Cyderes Howler Cell's reproduction. No exploit code here.

| Stage | What happens | Caught by |
|---|---|---|
| 1. Setup | Builds a CLFS log in `%TEMP%\SigDrop_<GUID>`, relaunches the On-Screen Keyboard hidden, plants Object Manager symlinks | `signdrop_public_poc_workdir` (unmodified sample only) |
| 2. Product engaged | Calls Defender's signature-update RPC so Defender opens the log as SYSTEM | not in Sysmon (see gaps) |
| 3. Path redirect | Re-points the `.cnpf` symlink at `…\Common Files\microsoft shared\ink\hid.dll` | not in Sysmon (see gaps) |
| 4. Privileged write | `clfs.sys` creates the authentication file as SYSTEM, landing as `hid.dll` | `signdrop_ink_folder_dll_write`, `signdrop_cnpf_by_security_engine` (variants) |
| 5. Outcome | `consent.exe` loads the planted DLL, which starts `conhost.exe` as SYSTEM and kills the UAC prompt; the DLL is then deleted | `signdrop_consent_loads_ink_dll`, `signdrop_hid_dll_outside_windows`, `signdrop_consent_child_process` |
| Any | The released build runs under its own name or hash | `signdrop_public_poc_process` |
| Workaround | Someone turns CLFS authentication off | `signdrop_clfs_authentication_disabled` |

The exploit deletes its DLL once it has a SYSTEM shell, so a sweep of the ink
folder afterwards usually finds nothing. The events from stages 4 and 5 are
the evidence that lasts, which is why the Sysmon config matters.

## Rules

| Rule | Log source | Level |
|---|---|---|
| `signdrop_ink_folder_dll_write.yml` | file_event | critical |
| `signdrop_consent_loads_ink_dll.yml` | image_load | critical |
| `signdrop_consent_child_process.yml` | process_creation | critical |
| `signdrop_hid_dll_outside_windows.yml` | image_load | high |
| `signdrop_public_poc_process.yml` | process_creation | high |
| `signdrop_public_poc_workdir.yml` | file_event | high |
| `signdrop_cnpf_by_security_engine.yml` | file_event | medium |
| `signdrop_clfs_authentication_disabled.yml` | registry_set | medium |

All are `status: experimental`. Every rule parses and passes pySigma's offline
validators, and converts with the Splunk backend and Sysmon pipeline. **None
has been run against a real exploitation yet**; that's the next step (below).

Convert for your SIEM with [sigma-cli](https://github.com/SigmaHQ/sigma-cli):

```sh
sigma convert -t splunk -p sysmon sigma/
sigma convert -t kusto -p microsoft_xdr sigma/   # Defender XDR / Sentinel
```

## Sysmon

`sysmon-signdrop.xml` records exactly what the rules and `sec.signdrop-hunt`
read. **Merge its RuleGroups into your existing config**; applied alone it
replaces it. It also sets an `ArchiveDirectory`, so a DLL deleted from the ink
folder is kept as a copy for the investigation.

```powershell
sysmon64 -accepteula -i sysmon-signdrop.xml   # lab VM, fresh install
sysmon64 -c merged-config.xml                 # production, after merging
```

## Validating in CI

`.github/workflows/signdrop-detections.yml` checks the detection side on a
GitHub-hosted Windows runner, with no exploit code. It installs Sysmon with
this config and leaves harmless stand-ins for what SignDrop leaves behind: a
text file named `hid.dll` in the ink folder and a `%TEMP%\SigDrop_<guid>`
folder. Then it checks that Sysmon recorded them with the fields the
ink-folder and working-folder rules match on, and that `sec.signdrop-hunt`
reports them, first from disk and then, once they're deleted, from Sysmon's
events alone. It can't exercise the consent.exe rules or SignDrop Guard;
those need the lab run below.

## Validating in a lab

1. A Windows 11 25H2+ or Server 2025 VM, snapshotted, no network to anything you care about.
2. Install Sysmon with this config. Confirm CLFS authentication is on:
   `Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\CLFS\Authentication | Select Mode`
3. Run ITriage's `sec.signdrop` (expect: in scope) and `sec.signdrop-hunt` as administrator (expect: no signs).
4. As a standard user, run the researcher's public proof-of-concept. Defender may block it; that's a result too, and the hunt reports the detection.
5. Run `sec.signdrop-hunt` again and replay the Sysmon log through the converted rules. Record which stages fired.
6. Revert the snapshot.

Things to confirm while you're there, because nobody has published them yet:

- whether Sysmon attributes the stage 4 write to `MsMpEng.exe` or to `System`;
- whether Sysmon's FileDelete sees the exploit's transacted delete;
- the On-Screen Keyboard and pen-input DLLs `consent.exe` loads normally on your build.

## Gaps

- **Blocking** is [SignDrop Guard](../../guard/README.md)'s job: a minifilter that refuses the
  redirected write itself. Its System log events (source `sdguard`) are read by `sec.signdrop-hunt`.

- **Object Manager symlinks** under `\BaseNamedObjects\Restricted\` (stage 3) and
  **Defender's signature-update RPC** called from outside the Defender service tree
  (stage 2) are the two earliest signals Cyderes names. Sysmon records neither; they
  need an EDR or an RPC/ETW sensor. Rule ideas, not rules, until there's telemetry to test against.
- Rules keyed on names, paths and the hash catch the public code. A rebuilt variant
  can change all of them; the behavioural rules (consent.exe's child, hid.dll
  sideloading, an engine making `.cnpf` files) are the ones meant to outlast that.

## Sources

- Cyderes Howler Cell, *SignDrop: Windows Zero-Day That Turns Microsoft's Own CLFS
  Mitigation Into a Privilege Escalation Path* (12 Nov 2026):
  https://www.cyderes.com/howler-cell/signdrop-zero-day
- ThreatDefence, *Windows SignDrop CLFS Zero-Day: Mitigation and Hunting* (updated
  21 Nov 2026): https://threatdefence.com/article/windows-signdrop-clfs-zero-day-privilege-escalation-hunting
- BleepingComputer, *New Windows SignDrop zero-day gives hackers SYSTEM privileges*
  (12 Nov 2026): https://bleepingcomputer.com/news/security/new-windows-signdrop-zero-day-gives-hackers-system-privileges

When Microsoft ships a fix, add it to `FIXES` in
`crates/itriage-core/src/security/signdrop.rs` and update `STATUS_AS_OF`;
patched PCs then read as fixed.
