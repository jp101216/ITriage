# ITriage

[![CI](https://github.com/jp101216/ITriage/actions/workflows/ci.yml/badge.svg)](https://github.com/jp101216/ITriage/actions/workflows/ci.yml)

A cross-platform IT triage, repair and update tool for Windows and Linux: one
desktop app that is also a command line. The app has two views:

* **Technician console.** Pick checks, repairs and updates (or a preset), run
  them, and get streamed, severity-coded results with one-click fixes and
  knowledge-base links. The report opens with the **likely cause**, worked
  out from the findings. Every run is saved under its **ticket number**, the
  next run on that machine shows what changed, and **Trends** charts any
  measurement across them. Results export as ticket text, a full transcript,
  rich text for TeamDynamix, Markdown, or JSON. Nine themes, from the red HUD
  to a flat, quiet one.
* **Self-service check.** A calm page for the person at the PC: their computer
  name up front (with a copy button), one "Check my computer" button, results
  in plain words, a few safe fixes, and "Copy details for the service desk".

Given arguments, the same program runs without a window
(`itriage --preset triage`) and returns the PowerShell toolkit's exit codes,
for remote shells, scheduled tasks and RMM tools. The app is ITriage; the
command, the program file, its folders and the installers are lowercase
`itriage`, so scripts and upgrades never depend on capitals.

**Try the interface in your browser:**
[jp101216.github.io/ITriage](https://jp101216.github.io/ITriage/) runs the
app's own frontend on sample data, with nothing to install. It redeploys
whenever the frontend changes on `main` (`.github/workflows/pages.yml`).

**[Code signing policy](CODE_SIGNING_POLICY.md):** what's signed, by whom, and
what ITriage does and doesn't send over the network.

A **site profile** tailors it to an environment: which services, apps,
servers and devices a machine must have, which fixes are allowed, whether
installs are locked, the alert thresholds, which network probes run, and which
KB articles go with which problems.


---

## Coming from the PowerShell toolkit

ITriage carries over the four maintained scripts of
[Powershell-Ops-IR-Toolkit](https://github.com/jp101216/Powershell-Ops-IR-Toolkit)
3.0.0. `Invoke-LiveResponse.ps1` stays out of scope: incident response lives in
[LiveResponse-NG](https://github.com/jp101216/LiveResponse-NG).

| Script | In ITriage |
|---|---|
| `Invoke-NetTriage.ps1` | the **Slowness triage** preset (`--preset triage`) |
| `Compare-NetTriage.ps1` | an automatic before/after after every run, **History → tick two → Compare**, and `--compare OLD NEW` |
| `Invoke-EndpointTuneUp.ps1` | the **Tune-up** preset (`--preset tuneup`), plus opt-in Recycle Bin, DISM/SFC and restart modules |
| `Invoke-UpdateSystem.ps1` | the **Drivers & firmware** preset (`--preset updates`), plus an install button beside each pending update |

A preset is a starting point: pick it, then tick or untick modules.

Two presets have no script behind them, and change nothing:

| Preset | For | Runs |
|---|---|---|
| **Account lockout** (`--preset lockout`) | "I keep getting locked out" and "I can't sign in" | Sign-in & account lockouts, Domain & Group Policy, Clock & time sync, Network connectivity |
| **Health check** (`--preset health`) | "Is this PC sound?" | System information, Disk space & latency, Drive health & reliability, Security posture, Battery health, Available updates |

### Invoke-NetTriage → Slowness triage

| NetTriage | ITriage |
|---|---|
| System baseline, pending reboot, uptime | **System information**: make, model, serial, BIOS, motherboard, signed-in user, uptime, restart pending (and why) |
| CPU, memory, disk free and disk latency, top processes by real-time CPU% | **Top processes** (overall CPU load first), **Memory usage**, **Disk space & latency** |
| Adapters, IPv4/IPv6, gateway, DNS | **Network connectivity**: adapters, the route in use, its gateway and DNS servers, each server asked directly |
| VPN indicators (Cisco Secure Client, Zscaler) | **Wi-Fi & VPN**, which tells a running client from an active tunnel |
| (not in NetTriage) | **Wired 802.1X & NAC** on Windows: the wall jack's authentication and a NAC remediation VLAN |
| Proxy (WinHTTP and per-user WinINet) | **Proxy settings**, read from the signed-in user's settings even when ITriage runs elevated |
| RTT and packet loss to the gateway and DNS, DNS resolve time | **Latency & packet loss**; the timed lookup is in Network connectivity |
| TCP reachability for `CoreInfrastructure.json` | **Site services & endpoints**, from the profile's `[[require.endpoint]]` entries |
| `-TargetDestination`, `-TargetPorts` | **Destination test**: the field on its card, or `--target fileserver01:445,3389` (`--ports` also works) |
| Egress IP | Network connectivity (public IP) |
| `-DnsProbeName`, `-SkipPublicProbes`, `-SkipExternalIP` | `[network]` `dns_probe`, `public_probes = false`, `egress_url = ""` |
| Thresholds | the same defaults, changeable under `[thresholds]` |
| `-ExportPath`, `-RetainCount` | every run is saved to history (`--out PATH` writes a copy anywhere); `[history] keep` |
| `-Quiet` (summary to the clipboard) | **Export → Ticket text**; on the command line, the text report (pipe it to `clip`) |

### Compare-NetTriage → before and after

When a run finishes, ITriage compares it with the earlier run on that machine
that shares the most checks (the newest of those), so a triage is compared
with the last triage even if a tune-up ran in between. The comparison shows:

* problems that were **resolved** (recovered), are **new** (regressions), are
  **still failing**, or **changed** severity;
* **measurements** with before, after and whether each got better or worse:
  round trips, packet loss, DNS and TCP connect times, disk latency, CPU,
  memory, free space, Wi-Fi signal and uptime. A move within the noise
  (2 ms, 1 point, or 10% of the earlier value) counts as the same;
* checks that ran only this time or only last time, and **gaps**: a
  measurement one run has and the other doesn't, or a different site profile.

To compare any two saved runs: **History**, tick two, **Compare**; or
`itriage --compare before.json after.json` (add `--out comparison.json` to save
the comparison as JSON with a text summary beside it, as Compare-NetTriage's
`-ExportPath` does). They must be from the same computer.

### Invoke-EndpointTuneUp → Tune-up

| Tune-Up step | ITriage module |
|---|---|
| DNS flush and re-registration | Flush & re-register DNS |
| ARP and NetBIOS purge | Purge ARP & NetBIOS caches |
| TCP autotuning reset, NIC power saving off | TCP autotuning & NIC power |
| Winsock / TCP-IP reset, skipped on static addresses | Reset network stack: refused when any address is static; asks for a restart |
| Adapter restart, DHCP release/renew | Restart adapters & renew DHCP |
| Temp files across all profiles | Clear temp files (24-hour minimum age, `[cleanup] temp_min_age_hours`) |
| `-ClearRecycleBin` | Empty Recycle Bin (not in the preset: ask the user first) |
| `-DeepClean` (DISM + SFC) | Clean up & check system files (not in the preset: 15–45 minutes) |
| Volume TRIM / defrag | Optimize system drive |
| `gpupdate /force` | Refresh Group Policy |
| SCCM/MECM policy and inventory triggers | Run Configuration Manager actions |
| `-Reboot` | Restart the PC (runs last, 60-second warning), or **Restart in 60 s** on the banner when a step needs one |
| `-Phase`, `-SkipStackReset`, `-SkipAdapterRestart`, `-SkipTempCleanup` | untick the module, or name modules on the command line |
| `-WhatIf` | the **PREVIEW** switch, or `--what-if` |
| `-RemoteSafe` | the **REMOTE-SAFE** switch, `--remote-safe`, or `[policy] remote_safe = true` |

Like the script, it never clears event logs, resets firewall policy or the
WinHTTP proxy, clears prefetch, or empties the Windows Update, Delivery
Optimization or WER caches. Batch steps report per item (each adapter, each
Configuration Manager cycle) as changed, already set, skipped or failed.

### Invoke-UpdateSystem → Drivers & firmware

| UpdateSystem | ITriage |
|---|---|
| `-ScanOnly` | Available updates |
| `-AutoInstall` | Install drivers & firmware |
| OEM routing | the same ten manufacturers, matched on the SMBIOS manufacturer, then the model, then the motherboard. Dell Command \| Update, HP Image Assistant and Lenovo Thin Installer run unattended; Surface firmware comes through Windows Update; MyASUS, MSI Center, GIGABYTE Control Center, ASRock, Acer Care Center and Samsung Update are named for the technician to run. ITriage never flashes a BIOS itself. |
| `-UpdateId` | **Install this update** beside each pending update (`--fix install-update <id>`) |
| `-IncludeApps` | Install OS & app updates: pending Windows Update software updates, then `winget upgrade --all` |
| `-Force` for OEM-tool installs | **Install …** beside a missing OEM tool, allowed by `[policy] allow_installs` |
| `-WhatIf` | **PREVIEW** / `--what-if` |
| AC power check | Install drivers & firmware won't start on battery |

### Exit codes

The same as the toolkit's:

| Code | Meaning |
|---|---|
| 0 | Finished, including a diagnostic run that found problems |
| 1 | Nothing could run, bad arguments, or the `--out` report couldn't be written |
| 2 | Incomplete: a module couldn't run, a change partly failed, or the run was cancelled |
| 3010 | Changes finished and need a restart (3 on Linux, where exit codes stop at 255) |

Each saved report records its `exit_code` and the `tool_version` that made it.

### Not carried over

* `Invoke-LiveResponse.ps1`: see LiveResponse-NG.
* Copying to the clipboard from the command line: pipe the output to `clip`
  (Windows) or `xclip` instead.
* `-RebootDelaySeconds`: the restart warning is always 60 seconds.
* The ProgramData log folders: runs are saved per user in the history folder,
  and `--out` writes a copy wherever you need it.

## Modules

**Checks** (read-only; "All checks" selects only these):

| Module | Windows | Linux |
|---|---|---|
| System information | sysinfo, SMBIOS (firmware table, registry fallback), console user (WTS), pending restart from Servicing, Windows Update and pending file renames | sysinfo, `/sys/class/dmi`, `loginctl`, `reboot-required` / `needs-restarting` |
| Disk space & latency | free space per volume (warns at 15% free); latency and queue length from the `PhysicalDisk` performance counters | same; latency from `/proc/diskstats` |
| What's using the space | the biggest places on the system drive, by adding up folders: each profile and the folders inside it (`AppData` one level further in), `Windows.old`, the Recycle Bin, `Windows\Temp`, update downloads, memory dumps, `ProgramData`, `Program Files`, and the page and hibernation files, each with what can be done about it. It names folders, never files; skips links, other volumes and cloud files that aren't downloaded; and stops after 25 s, saying what it didn't reach | each home folder and the folders inside it, `/var/log`, `/var/cache`, `/tmp`, crash dumps, Docker, snap and flatpak data, `/opt`, `/usr` and swap files; sizes are blocks on disk |
| Memory usage | RAM and page file (warns at 80% used) | RAM and swap |
| Drive health & reliability | each drive's health, and (as administrator) wear, temperature and uncorrected errors and SMART's own failure prediction; then 30 days of the System and Application logs: blue screens with their stop codes, unexpected shutdowns, disk errors, and the apps that crash or hang most | drives from `/sys/block`; health and NVMe wear from `smartctl` as root; disk errors from the kernel journal; crashes from `coredumpctl` |
| Throttling & hardware errors | the processor's clock against its maximum right now (`% of Maximum Frequency`), judged against how busy it is; firmware speed limits from Kernel-Processor-Power event 37 over 7 days, with the time limited; WHEA corrected and fatal hardware errors (PCI Express, machine check, memory) over 30 days | the cpufreq clock against its maximum, the kernel's thermal-throttle counters, EDAC memory errors |
| Startup & sign-in speed | each start as Windows timed it (the Diagnostics-Performance log): the last one's time to the desktop, against 60 s / 120 s and against this PC's own usual; what Windows recorded as slowing a start (apps, drivers, services), with how often and by how much; the startup apps, and which are switched off | `systemd-analyze` (time to sign-in, the slowest units) and the autostart folders |
| Top processes | overall CPU load (warns at 75%), busiest processes, biggest memory users | same |
| Services | **native SCM**: Automatic services not running, exit codes decoded | `systemctl`: failed units and `is-system-running` |
| Network connectivity | IP Helper: adapters, route in use, gateway, DNS servers (each asked directly); a timed lookup, an outbound TCP probe, the public IP | `ip -j` (or `/proc/net/route`), `resolvectl` / `resolv.conf`, `curl` for the public IP |
| Latency & packet loss | ICMP (IcmpSendEcho) to the gateway and first DNS server: round trip and loss | `ping` (iputils or BusyBox) |
| Proxy settings | WinHTTP, and the signed-in user's proxy, PAC script or auto-detect | proxy environment variables, GNOME proxy settings |
| Destination test | for a host you give: DNS, a TCP connect per port (every address it resolves to), the route and interface the PC picks (noting a VPN), ping. A port you typed that doesn't answer is critical; with none typed, the four defaults are tried and a closed one is only information | same |
| Recent errors | **native Evt\* API**: System + Application, Critical/Error, last 24 h, grouped by provider + event ID | `journalctl -p err`, grouped by source + normalised message |
| Clock & time sync | W32Time source, **SNTP offset** vs. the DC or configured server, time zone | `timedatectl`, SNTP vs. the timesyncd/chrony source |
| Domain & Group Policy | domain join, **DC vs. cached-credential sign-in**, AD site, last computer policy refresh | the realm from `realm list`; as root, each SSSD domain online or offline with its active servers (`sssctl domain-status`), the machine account (`adcli testjoin`, where no reachable DC is a warning and a failed test critical) and the keytab's principals, KVNO and RC4-only keys (`klist -k -t -e`), and `sssd.conf` not `0600` root (critical: SSSD won't start) |
| Sign-in speed (Group Policy) | the last sign-in as a waterfall: profile load (User Profile Service 1 → 2) plus user policy (GroupPolicy 4001 → 8001), each client-side extension's time (5016) and failures (6016/7016), how many GPOs applied or were filtered out, and lost domain controllers (1129) or unreadable SYSVOL files (1058). Warns at 60 s, critical at 120 s | n/a |
| User profile & FSLogix | the signed-in person's profile folder from ProfileList (a `TEMP` folder is a temporary profile), profiles set aside as `<SID>.bak`, and 7 days of User Profiles Service events: temporary profiles (1511), load failures (1500/1502/1508/1542) with Windows' reason and the file, and the program holding a profile's `NTUSER.DAT` (1545/1552, which name it). With FSLogix installed: whether Profile Container is on and where its VHD or Cloud Cache locations are, frxsvc, this sign-in's `Status`/`Reason`/`ErrorCode` under `Profiles\Sessions\<SID>` decoded with Microsoft's tables (a local profile that keeps the container out is called out), the attached container's free space (warns at 15%), and FSLogix's own events: nearly full (33/34), in use elsewhere (39/51), no location (40), share unreachable (43), attach or sign-in failures (41/52) | n/a |
| Sign-in & account lockouts | the signed-in account on its domain controller (**NetAPI**): locked, disabled, wrong-password count, password expiry (warns 14 days out), the lockout policy (a Microsoft Entra ID account lives in the cloud, so for those it says so and checks the rest); mapped drives and whether their servers answer; and [what on this PC keeps locking it](#account-lockouts) | `passwd -S`, `chage`, `faillock`, Kerberos ticket, network mounts |
| Printers & print queue | **spooler API**: status flags, stuck jobs, default and label printers; Point and Print policy (computer, then the signed-in person's): who may install drivers, the approved and package-approved print servers, each connected printer's server against those lists, drivers that aren't package-aware when only package Point and Print is allowed, and drivers Windows protected print mode won't load | CUPS `lpstat` |
| Devices & peripherals | **SetupAPI**: Device Manager problem codes, microphones, cameras, card readers; USB selective suspend in the active power plan and each required USB device's own power settings, with the opt-in **Keep USB devices awake** fix | USB devices from sysfs |
| Outlook, Teams & OneDrive | for the person at the console: Outlook data files (.ost/.pst) against `MaxLargeFileSize`/`WarnLargeFileSize` or Outlook's 50 GB / 47.5 GB defaults; the Click-to-Run version, update channel (named from Microsoft's channel GUIDs) and a profile minimum; Desktop, Documents and Pictures moved into OneDrive while OneDrive isn't running; the new Teams cache size with **Clear Teams cache**; leftover classic Teams; the Entra sign-in broker and AAD/Operational errors in 24 h | n/a |
| Intune enrollment & apps | an MDM enrollment whose ProviderID is `MS DM Server` (Windows' built-in Deploy, Cloud and Local Authority enrollments don't count, so an unmanaged PC reads as not enrolled); the last syncs from the DeviceManagement-Enterprise-Diagnostics-Provider/Sync log (208/209: when, and the status it ended with), warning past 24 h and critical past 7 days without a successful one; the Admin log's errors over 7 days; the Intune Management Extension service; Win32 app results from the extension's `EnforcementStateMessage` (failed ones by Intune app ID, with the error decoded where Microsoft documents it) and **Sync with Intune**. Compliance is decided by the Intune service and isn't read | n/a |
| Edge IE mode site list | the `InternetExplorerIntegrationLevel` and `InternetExplorerIntegrationSiteList` policies (computer, then user); the site list fetched from its web address or file share and read (version 2, or version 1 reported as legacy); which of the profile's application URLs and the target open in IE mode; Edge's version | n/a |
| Wi-Fi & VPN | **WLAN API**: SSID, signal (warns at 70%), security, radio, channel, link rates; Cisco Secure Client and Zscaler clients and tunnels | `nmcli`, VPN clients and tunnel interfaces |
| Wired 802.1X & NAC | the Wired AutoConfig service (a warning when it's stopped on a PC that used 802.1X); the last day's Wired-AutoConfig events: the latest outcome (15505 succeeded, 15514 failed, with its reason text and certificate error codes named), failures before a success, and attempts suspended (15506); each port's state from `netsh lan show interfaces` (English only; the events are the source of truth); a wired address inside `[network] quarantine_subnets` (critical: NAC's remediation VLAN). In the Slowness triage preset | n/a |
| Machine certificates | LocalMachine\My expiry; warns 14 days out. For each one in use (it has a private key): its CRL fetched live from each HTTP distribution point (expired is critical, expiring within `[security] crl_warn_hours` a warning, unreachable a warning; LDAP points are left to the chain check), its OCSP and issuer URLs, and the chain engine's own revocation verdict, so a check that passes on a cached CRL while the distribution point is down still shows | n/a |
| Entra, Kerberos & SSO sign-in | device join and authentication, Windows Hello and the signed-in user's PRT/WAM status (`dsregcmd`, skipped with `public_probes = false`); the Kerberos ticket cache through LSA (TGT and when it expires, service tickets, RC4 or DES tickets, the KDC), only when ITriage runs as the signed-in user unelevated; and servers that rejected a ticket (System event 4, KRB_AP_ERR_MODIFIED: a duplicate SPN or a stale account password) | the Kerberos cache from MIT `klist -e` |
| Battery health | design vs. full-charge capacity (`powercfg /batteryreport`), cycles | sysfs `power_supply` |
| Policy blocks | which security rule stopped a program, plugin or save in the last 7 days: Defender ASR rules (named from Microsoft's GUID table), Controlled folder access, antivirus detections, AppLocker and App Control (WDAC), each folded by rule and file with how often and when. A block today on an app the profile requires is critical; audit-mode rules are information | AppArmor and SELinux denials from the kernel and audit journal (and `audit.log` as root) |
| Security posture | BitLocker on the system drive, Defender real-time protection and definition age (warns at 3 days), other antivirus and EDR sensors, the firewall per profile (critical when it's off for the profile in use), Secure Boot, TPM, UAC, and who is an administrator of the PC | LUKS under the root file system, endpoint agents, firewalld / ufw / nftables, Secure Boot, TPM, sudo and wheel members |
| SignDrop exposure | whether this PC is in scope for SignDrop, the unpatched CLFS privilege escalation (standard user to SYSTEM) published 10 November 2026 with no CVE or fix: CLFS logfile authentication's `Mode` (0 enforcement and 1 learning are in scope; 2 and 3 mean it's off, which reopens older CLFS exploits, and is a warning too), the Windows build against the fixes ITriage knows of (none yet), whether Defender, the public code's route, is running, and whether [SignDrop Guard](guard/README.md) is loaded and in which mode. See [`detections/signdrop`](detections/signdrop/README.md) | n/a |
| SignDrop hunt | signs SignDrop was used: `hid.dll` or a `.cnpf` file in `Common Files\microsoft shared\ink` (critical), the public code's `%TEMP%\SigDrop_*` folders in every profile, a SYSTEM `conhost.exe` in a signed-in session started from `consent.exe` or orphaned, and the events the chain leaves, folded by kind: Sysmon (30 days of consent.exe's children and DLL loads; the newest 7 days of file events, for ink-folder writes and deletes and `.cnpf` files made by antimalware engines), Security 4688, Defender, and SignDrop Guard's own System log events (101 audit, 102 blocked, 103 unloaded). The exploit deletes its DLL, so the events are what last; without Sysmon it says so. Best run as administrator | n/a |
| Required & clinical apps | the profile's required apps and minimum versions, plus a watchlist of clinical clients | dpkg / rpm / pacman packages |
| Site services & endpoints | the profile's required services; its servers checked by DNS + TCP, in parallel, with connect times | systemd units; same |
| Site custom checks | the profile's own [`[[check]]` rules](#custom-checks): registry values, files and their versions, services, running programs, and how often event IDs were logged | files, services, running programs, a unit's journal entries |
| Available updates | **WUA COM** search (KB, MSRC severity) with an install button per update, Windows Update drivers, pending restart, winget, current BIOS, the OEM tool's state | apt/dnf/pacman/zypper (no root), fwupd, reboot required |
| Why updates fail | Windows Update's own history through **WUA COM** (`QueryHistory`, local, nothing downloaded): the last 90 days' installs grouped by update (by KB number, so a definition update's versions count together), each one that hasn't installed since it failed with how often, when, its last error code, the name and cause Microsoft gives for it (about 50 codes from Microsoft's Windows Update error pages) and the next step; three failures is critical. Component store corruption (0x800F081F, 0x800F0831, 0x80073712…) points at **Clean up & check system files** | n/a |

**Repairs and maintenance** (change the machine; picked on purpose and confirmed):

| Module | Windows | Linux | Admin | Remote-safe |
|---|---|---|:-:|:-:|
| Flush & re-register DNS | `ipconfig /flushdns`, then `/registerdns` when elevated | `resolvectl flush-caches` | | runs |
| Purge ARP & NetBIOS caches | `netsh interface ip delete arpcache`, `nbtstat -R`, `nbtstat -RR` | `ip neigh flush all` | ✔ | locked |
| TCP autotuning & NIC power | `netsh int tcp set global autotuninglevel=normal`; adapter sleep settings off. What they were is saved first, and **Revert tune-up** puts them back | n/a | ✔ | locked |
| Reset network stack | `netsh winsock reset`, `netsh int ip reset`, `netsh int ipv6 reset`; refused with any static address | n/a | ✔ | locked |
| Restart adapters & renew DHCP | restart physical adapters that are up, wait for each, `ipconfig /release` and `/renew` | `nmcli connection up` on each connected device's connection: one request that NetworkManager carries out itself, so a session over that device can't leave it down | ✔ | locked |
| Clear temp files | every profile's temp folder and `Windows\Temp` (your own without admin); older than 24 h; skips files in use and links | your own files in the temp folder, leaving other accounts' folders alone; refuses as root | | runs |
| Empty Recycle Bin | all drives, for the account ITriage runs as | `~/.local/share/Trash` | | runs |
| Clean up & check system files | `DISM /StartComponentCleanup`, then `sfc /scannow` | n/a | ✔ | runs |
| Optimize system drive | `defrag C: /O /U` (TRIM on SSD, defrag on HDD) | `fstrim -av` | ✔ | runs |
| Refresh Group Policy | `gpupdate /force` | n/a | | locked |
| Run Configuration Manager actions | machine policy, application deployment and hardware inventory cycles, if the client is running | n/a | ✔ | locked |
| Restart the PC | restart in 60 s with a save-your-work message; runs last | `shutdown -r +1` | ✔ | locked |

**Updates** (change the machine; locked when `allow_installs = false`):

| Module | Windows | Linux |
|---|---|---|
| Install OS & app updates | **WUA COM** download + install (optional/preview skipped), then `winget upgrade --all` | full non-interactive upgrade with the detected package manager |
| Install drivers & firmware | BitLocker suspended for one restart, then the OEM tool (see the routing above), plus Windows Update drivers when there's no OEM tool (`[updates] windows_update_drivers = "always"` installs them after the tool too); won't run on battery | `fwupdmgr` (LVFS) |

Install modules are split by risk, so you can patch the OS without also
flashing a BIOS.

The workstation checks answer the questions a desk asks first on a shared or
clinical PC. A few details:

* **Clock**: Kerberos refuses domain sign-in past 5 minutes of drift. The
  offset is a warning over 10 s and critical over 3 minutes.
* **Domain**: a user signed in with cached credentials (no DC answered) gets a
  warning, because password changes, new groups and policy won't apply.
* **Printers**: jobs queued behind a printer in an error state are called out
  as stuck. Zebra-style label printers are tagged. A Print Spooler that's
  disabled on purpose (PrintNightmare hardening on servers) isn't flagged.
* **Wi-Fi**: Windows 11 24H2 hides network names from apps without location
  access; the check says so instead of showing a blank.
* **Clinical apps** watchlist: Citrix Workspace, VMware/Omnissa Horizon,
  Imprivata, Epic Hyperspace/Hyperdrive, Dragon Medical/PowerMic, common VPN
  clients and EDR agents. It only reports what's installed; requirements come
  from the profile.

### Account lockouts

After a password change, anything still holding the old password keeps trying
it, and every try counts toward the lockout. **Sign-in & account lockouts**
reads the account's state from a domain controller (or from the PC, for a
local account) and then looks for the holders on the PC itself:

| It looks for | How | Fix offered |
|---|---|---|
| Credentials saved under the account's name | Credential Manager, names only: the secrets are never read | **Remove saved credentials** |
| Another session of the same person, left disconnected | the session list (WTS) | **Sign out the session** (technicians) |
| Services that log on as the account | the Service Control Manager | none: the finding says where to enter the new password |
| Scheduled tasks with a stored password | Task Scheduler | none, likewise |
| Failed sign-ins to this PC in the last 24 hours, by what made them (a service, a task, Remote Desktop, the keyboard) and why | Security log event 4625; needs administrator rights | |

A locked account also gets **Unlock** (technicians; it needs an account
allowed to unlock users, which is usually the one you relaunch as
administrator with). The report says plainly that unlocking doesn't last
while a source remains.

What it can't see is the same thing on another device: a phone's mail app, a
Wi-Fi or VPN profile, a second PC. When nothing on this PC explains a
lockout, it says so and points at those, and at event 4740 on the domain
controller, which names the computer each lockout came from. Saved
credentials belong to each user, so they're only listed when ITriage runs as
the person affected, not relaunched as another administrator.

### Likely cause

Every report opens with up to three lines saying what is most likely wrong:
"Weak Wi-Fi (42%) is the most likely reason for a slow or dropping
connection", "A drive is failing", "The account is locked out". They come
from a fixed list of rules over the findings (`insight.rs`), not a guess: each
names the findings it rests on and what to do next, and when several apply
the one that explains the most comes first (a failing drive before a full
one, no network before slow DNS). A preview or a module that couldn't run
proves nothing and is ignored. After a one-click fix re-checks a module, the
lines are worked out again.

A full disk cites what **What's using the space** flagged as clearable (or
its biggest folder), and says to run that check when it hasn't been. A slow
start names what Windows recorded as holding it up.

A program that won't run is named with the rule that stopped it ("natspeak.exe
is being blocked by security policy, not failing on its own: ASR rule …
stopped it 3 times"). A slow sign-in names its slowest Group Policy step
("Folder Redirection took 41.0 s of a 63.0 s sign-in"), or the domain
controller that didn't answer. A busy processor that's also being held back by
firmware or heat is reported as that, and the busiest program isn't blamed.

A temporary profile names the program that held the profile's registry file,
when Windows logged one. An FSLogix container kept out by a local profile
says to remove that profile; a full one, or one in use elsewhere, says so. An
update that keeps failing is explained by its error code ("Windows updates
fail because the component store is damaged (KB…, 0x800F0831)", with Clean up
& check system files as the next step), and a PC that hasn't synced with
Intune for a week, or has Win32 apps that failed, is called out.

### Fewer false positives in the Services check

A plain `StartMode = Auto and State != Running` query flags dozens of healthy
services. Services skips the ones that are stopped by design:

* trigger-start services, which Windows starts on an event and lets stop again;
* per-user service templates (`CDPUserSvc` and friends), since only their
  per-session copies run;
* a short, documented list of self-stopping updaters (`sppsvc`, Google/Edge/Brave
  updaters, …).

What's left is ranked. An Automatic service that **crashed** (non-zero exit code,
decoded to text such as *"The process terminated unexpectedly"*) is critical. A
plain stopped Automatic service is a warning, and a stopped *delayed-start* one
is informational.

Recent errors similarly downgrades DCOM 10016/10010, which Microsoft documents
as expected noise.

## Preview, remote-safe and restarts

**Preview** (the PREVIEW switch, or `--what-if`) turns every module that
would change the machine into a dry run. Each one says exactly what it would
do: the commands it would run, the adapters it would restart, the temp files
it would delete (counted for real), the updates and app upgrades it would
install. Steps that couldn't run on this machine show as skipped. Nothing is
changed, and read-only checks run as usual.

**Remote-safe** (the REMOTE-SAFE switch, `--remote-safe`, or
`[policy] remote_safe = true`) locks anything that could drop a remote
session or restart the PC: cache purges, TCP and adapter power changes, the
stack reset, adapter restarts, Group Policy and Configuration Manager
triggers, and restarts. DNS flush and re-registration stay available, as in
the script. The engine checks it again when a module or fix runs, whatever
the UI showed.

When a change needs a restart to finish (a stack reset, Windows updates,
DISM), a banner names the step and offers **Restart in 60 s** (the signed-in
user gets a save-your-work message) and **Cancel restart**.

## Advanced troubleshooting cases

The technician view has five investigation controls beside the report:
**Troubleshoot**, **Record issue**, **Timeline**, **Working PC**, and **Case bundle**.
They connect eight capabilities:

| Capability | How to use it |
|---|---|
| Application connections | Select **Application connections** after configuring `[[require.application]]` URLs; see DNS, direct route/TCP, proxy context, TLS validation and expected HTTP statuses. |
| Intermittent recordings | **Record issue** captures bounded resource/connection samples and the Wi-Fi signal and access point; **Problem happened now** (or Enter in the marker box) adds a marker. Stop safely and use **Replay recording**: a chart with the markers, moves between access points and failed connections on it, and the samples near a marker or the failures alone. |
| Entra / Microsoft 365 identity | **Entra, Kerberos & SSO sign-in** inspects device join/authentication and diagnostic PRT/WAM/Hello state on Windows, and the Kerberos ticket cache, without reading tokens or tickets. Run as the affected user without elevation for user SSO and tickets. |
| Wi-Fi / wired authentication history | **Wi-Fi & wired authentication history** summarizes existing connection, 802.1X and certificate-related logs, preserving timestamps and reason fields. |
| Change timeline | Collect **Recent changes timeline**, then **Timeline** to inspect changes near the reported onset, or everything collected: each row in local time, placed against the onset ("12 min before"), with its kind and what happened in a sentence. A burst of one kind is one row. Nearby activity is a possible link, not proof of causation. |
| Working-PC baseline | Open the affected PC's report, then **Working PC** to choose a known-working report of the same platform and role (only other PCs' reports are offered). Import another PC's JSON through **Open** first. Proxy, clock and domain settings are compared along with apps, services and posture. |
| Adaptive runbooks | **Troubleshoot** offers printing, VPN, sign-in, slow-application and slow-PC workflows. They choose read-only follow-up checks from results and explain each phase (a slow PC only has its folders added up when the disk is the problem). Repairs retain their existing confirmation. |
| Escalation ZIP | **Case bundle** previews every included file, applies consistent pseudonyms and optional custom privacy terms, then exports a local ZIP with SHA-256 digests. Logs are opt-in. |

Recordings attach to the displayed report of this PC and save a new history
entry. A report from another PC cannot be given local recording measurements.
Baseline comparisons attach to the displayed report for export; saved originals
remain available in History. Collecting fresh timeline/authentication history
appends it to the same case, preserving its recording and earlier findings.
Case exports contain existing report evidence, not
new collections or arbitrary file attachments.

See [the investigation guide](docs/investigations.md) for profile examples,
CLI equivalents, collection limits, privacy review and platform coverage.

## Site profiles

A profile is a TOML file. ITriage uses the first one it finds:

1. **Machine-wide**: `%ProgramData%\itriage\profile.toml` (Windows) or
   `/etc/itriage/profile.toml` (Linux). Deploy it with your management tool;
   only administrators can edit it there.
2. `ITRIAGE_PROFILE=<file>`, for testing a profile.
3. **Personal**: `%APPDATA%\itriage\profile.toml` or `~/.config/itriage/profile.toml`.
4. The built-in default: everything allowed, nothing required.

A machine-wide profile that doesn't parse **fails closed**: ITriage runs
read-only and shows the parse error in a banner, rather than quietly ignoring
the policy.

```toml
name = "Clinical workstation"

[policy]
allow_installs = false            # patching comes from SCCM/Intune: lock the install modules
fixes = ["restart-spooler", "clear-print-queue", "gpupdate", "start-service:Spooler"]
start_in = "self-service"         # or "technician"
technician_view = true            # false = kiosk: self-service only
remote_safe = true                # start with session-dropping changes locked

[time]
server = "dc01.example.org"       # measure the clock against this
zone = "Eastern Standard Time"    # flag a wrong time zone

[network]
public_probes = false             # no www.microsoft.com, 8.8.8.8 or public-IP lookups
dns_probe = "intranet.example.org"
tcp_probe = "ehr-gateway.example.org:443"

[thresholds]
wifi_signal_pct = { warn = 70, crit = 50 }

[[require.service]]
name = "Spooler"

[[require.app]]
name = "Citrix Workspace"
min_version = "24.2"

[[require.endpoint]]
label = "EHR gateway"
host = "ehr-gateway.example.org"
port = 443

[[require.device]]
label = "Badge reader"
match = "pcProx"

[[kb]]
module = "desk.printers"
match = "stuck"
title = "Clear a stuck print queue"
url = "https://kb.example.org/printing/stuck-queue"
```

Every setting, with its default:

| Setting | Default | |
|---|---|---|
| `[policy] allow_changes` | `true` | anything that changes the machine |
| `[policy] allow_installs` | `true` | the two install modules and the install buttons |
| `[policy] fixes` | every fix except opt-in ones | one-click fixes that may run; `start-service:<name>` allows one service. `keep-usb-awake` runs only when listed here |
| `[policy] start_in` | `"technician"` | or `"self-service"` |
| `[policy] technician_view` | `true` | `false` keeps the app in self-service mode |
| `[policy] remote_safe` | `false` | start in remote-safe mode (technicians can switch it off) |
| `[time] server`, `zone` | the machine's own source; none | clock offset and time zone checks |
| `[network] public_probes` | `true` | the public DNS name, TCP probe and public-IP lookup |
| `[network] dns_probe` | `"www.microsoft.com"` | the timed lookup (an explicit name runs even with public probes off) |
| `[network] tcp_probe` | `"8.8.8.8:53"` | the outbound TCP probe (same rule) |
| `[network] egress_url` | `"https://ifconfig.me/ip"` | public-IP lookup (falls back to api.ipify.org); `""` skips it |
| `[network] target_ports` | `[443, 80, 445, 3389]` | the destination test's ports when none are given |
| `[network] tcp_timeout_ms` | `1500` | per TCP check, shared by every address a name resolves to |
| `[network] ping_count`, `ping_timeout_ms` | `4`, `1000` | ICMP echoes per probe and the wait for each |
| `[network] quarantine_subnets` | `[]` | NAC remediation VLANs (`["10.250.0.0/16"]`); a wired address in one is critical |
| `[thresholds]` | NetTriage's | `uptime_days` 7/14, `cpu_pct` 75/90, `memory_pct` 80/90, `disk_free_pct` 15/10, `disk_latency_ms` 15/30, `wifi_signal_pct` 70/50, `gateway_rtt_ms` 20/50, `network_rtt_ms` 80/150, `dns_ms` 100/300, `packet_loss_pct` 1/10, `definitions_age_days` 3/7 (antivirus), `password_expiry_days` 14/3 (days left), `startup_seconds` 60/120 (time to the desktop), `logon_seconds` 60/120 (profile load plus sign-in policy), each as `{ warn, crit }` |
| `[security] require_encryption` | unset | unset: an unencrypted laptop is a warning and a desktop is only noted. `true`: critical on every PC. `false`: only noted |
| `[security] user_may_be_admin` | `true` | `false` flags a signed-in user who is an administrator of the PC |
| `[security] crl_warn_hours` | `24` | warn when a machine certificate's revocation list expires within this many hours |
| `[audit] event_log` | `true` | copy each audit line to the Windows event log or syslog. Only a managed profile can turn it off |
| `[privacy] redact_serial` | `false` | show REDACTED for the serial number (also `--redact-serial`) |
| `[updates] windows_update_drivers` | `"auto"` | `"always"` installs Windows Update drivers after the OEM tool too |
| `[updates] suspend_bitlocker` | `true` | before the manufacturer's tool runs, BitLocker is suspended for one restart, so a BIOS update doesn't leave the PC asking for its recovery key; if protection is on and can't be suspended, nothing is installed. `false` leaves BitLocker to the tool |
| `[updates] notify` | `true` | a tag in the header when a newer ITriage is out: one request a day to GitHub, nothing downloaded. Also off whenever `public_probes` is off |
| `[cleanup] temp_min_age_hours` | `24` | temp files changed more recently are kept |
| `[history] keep` | `100` | saved runs kept; `0` keeps them all. Watch captures aren't counted: they have their own limits below |
| `[status] url`, `timeout_ms` | none, `2000` | the site's [incident feed](#known-incidents), `https://` only. Only a managed profile's counts |
| `[advanced] watch` | `false` | [watch mode](#watch-mode): save a capture by itself when something goes wrong |
| `[advanced] watch_max_mb`, `watch_keep_days` | `200`, `7` | how much disk watch captures may use, and how long they're kept |
| `[advanced] watch_triggers` | `["cpu", "gateway_loss", "app_paths", "app_hang"]` | what makes watch mode save a capture |
| `[mcp] enabled` | `true` | allow [`itriage --mcp`](#ai-clients-mcp) |
| `[mcp] redact` | `true` | pseudonymize host, account and domain names and addresses in what AI clients get |
| `[mcp] redact_terms` | `[]` | more words to pseudonymize (up to 100) |
| `[mcp] checks` | every read-only check | limit which checks AI clients may run |
| `[ui] theme` | `"red"` | the technician console's default [theme](#themes); a technician's own pick wins |
| `[[require.service]]`, `[[require.app]]`, `[[require.endpoint]]`, `[[require.device]]` | none | what this machine must have |
| `[[kb]]` | none | knowledge-base links for matching findings |
| `[[check]]` | none | the site's own read-only [custom checks](#custom-checks), up to 100 |

### Custom checks

Every site has a few things ITriage can't know to look for: the badge-tap
agent should point at the production appliance, a printer-mapping script
should have run this week, nobody should have signed in with a temporary
profile today. A `[[check]]` in the profile describes one of them, and
**Site custom checks** runs them, so the desk doesn't wait for a new release
to check something new.

```toml
[[check]]
label = "Badge-tap agent points at production"
kind = "registry"
key = 'HKLM\SOFTWARE\SSOProvider\ISXAgent'
value = "IPTXPrimServer"
equals = "imprivata.example.org"
severity = "critical"
help = "This PC is pointed at another appliance. Reinstall the agent from Software Center."

[[check]]
label = "Temporary-profile sign-ins"
kind = "event"
log = "Application"
provider = "Microsoft-Windows-User Profiles Service"
ids = [1511, 1515]                # none allowed in the last 24 hours (the default)

[[check]]
label = "Printer mapping script ran this week"
kind = "file"
platform = "windows"
path = '%ProgramData%\Example Health\printmap.log'
max_age_days = 7
```

| `kind` | Looks at | Conditions (one per check) | Platforms |
|---|---|---|---|
| `registry` | `key` (`HKLM\…`, `HKCU\…` or `HKU\…`), and optionally one `value` in it | `exists`, `equals`, `contains`, `matches`, `min`/`max`, `min_version` | Windows |
| `file` | `path`, with `%VARIABLES%` (Windows) or `~/` and `$HOME` (Linux) expanded | `exists`, `contains`, `matches` (first 1 MB, UTF-8 or UTF-16), `min_version` (the file's version resource), `max_age_days` | both |
| `service` | `name`: a Windows service or a systemd unit | `exists`, `state` (`running`, the default, or `stopped`) | both |
| `process` | `name` of a running program (`.exe` optional, any case) | `exists` (default `true`) | both |
| `event` | `log`, `ids` (up to 20), optionally `provider`, over `within_hours` (default 24) | `max_count` (default 0) | Windows |
| `journal` | `unit`'s errors over `within_hours`, or with `matches`, its entries whose message matches | `max_count` (default 0) | Linux |

Every check takes `label` and `kind`; `severity` (`info`, `warning` (the
default) or `critical`) grades a failure, `help` is shown under it, and
`platform = "windows"` or `"linux"` keeps a `file`, `service` or `process`
check to one OS. `equals` and `contains` ignore case; `matches` is a regular
expression (start it with `(?i)` to ignore case). A failed `service` check
that expected `running` offers **Start service**, under the profile's fix
policy as usual. A `[[kb]]` rule with `module = "site.rules"` links articles
to these rows like any other.

What a check can't do is the point of the design:

* **Nothing runs.** There's no kind for a command or a script. A profile can
  make ITriage look somewhere, never do something, so a custom check is as
  read-only as the built-in ones, and a personal profile gets no more power
  from them than it already had.
* **No query injection.** Event-log queries are assembled from numbers and
  from log and provider names limited to letters, digits, spaces and `-_./`,
  checked when the profile is read and again just before the query.
* **Bounded.** At most 100 checks, 20 event IDs each and 30 days back; files
  are read up to 1 MB; patterns are compiled with size limits.
* **A typo stays local.** A check that's written wrong (an unknown setting, a
  condition that doesn't fit its kind, two conditions, a pattern that doesn't
  compile) shows as a warning on that row saying what's wrong, and the other
  checks still run. Only TOML that doesn't parse at all makes the profile
  invalid, as before.
* **No false all-clear.** On Linux, a journal that records nothing, or one
  this account can only partly see, is reported as "couldn't check" rather
  than "none".

`HKCU` is the account ITriage runs as; when it runs elevated as a different
account, that's the administrator's hive, not the signed-in person's.

How it was tested: unit tests plan and judge every kind (registry values of
each type, real files in UTF-8 and UTF-16, services, this test's own process,
counts and journal lines) and check that each mistake above is named; the
example profiles' checks are all valid; the module was run from the command
line on Linux against both example profiles (the home lab's journal check
reported the empty journal, the clinical profile's Windows-only checks were
skipped), and the core crate is Clippy-clean for Windows. The Windows smoke
run in CI runs the clinical profile's checks for real.

Two complete examples live in [`profiles/`](profiles/): a clinical workstation
and a home lab. Their hosts and articles are placeholders to replace with your
own. Click the profile tag in the header to see which profile is active,
where it came from and what it allows.

## One-click fixes

Findings can carry a fix button. Every fix is a fixed, built-in procedure: a
profile can switch fixes off but never define new commands. Before running,
the policy (and remote-safe mode) is checked again in the engine, whatever the
UI showed. Every attempt, allowed, refused or failed, is written to the audit
log (`audit.jsonl` in the app's state folder) **and** to the Windows
Application event log (source `itriage`, registered by the installers) or
syslog: event 1100 when a fix succeeds, 1101 when it fails, and 1102 when the
policy or remote-safe mode refused it (1000 is a run, 1001 a module that
changed the machine). Each event's last line carries the ticket, the account
and whether it ran elevated. Each line of `audit.jsonl` holds the SHA-256 of
the line before it, so `itriage --verify-audit` finds a line that was edited,
removed or slipped in. `--fix ID --what-if` (and the confirmation dialog) says
what a fix would do on this PC before it runs. After a fix runs, the
module re-checks itself so you see whether it worked. A fix never repeats a
change, though: on a module that changes the machine, a preview is refreshed
as a preview and the results of a real run stay as they were, and the engine
turns any re-check of such a module into a preview whatever the UI asks for.

| Fix | Offered when | Windows | Linux | Admin |
|---|---|---|---|:-:|
| Restart Print Spooler | the print service is down | stop + start Spooler, with any running services that depend on it (Fax, LPD) stopped first and started again after | `systemctl restart cups` | ✔ |
| Clear print queue | jobs are stuck behind a printer error | stop Spooler, empty `spool\PRINTERS`, start | `cancel -a -x` | ✔ |
| Resync clock | clock drift over 10 s | `w32tm /resync` (then `/rediscover`) | `chronyc makestep`, or restart timesyncd | ✔ |
| Refresh Group Policy | policy older than 24 h | `gpupdate /force` (locked by remote-safe) | n/a | |
| Start service | a stopped Automatic or required service | SCM start | `systemctl start` | ✔ |
| Flush DNS cache | DNS resolution failed | `ipconfig /flushdns` | `resolvectl flush-caches` | |
| Restart in 60 s | a restart is pending | `shutdown /r /t 60` with a message (locked by remote-safe) | `shutdown -r +1` | Linux |
| Cancel restart | after a scheduled restart | `shutdown /a` | `shutdown -c` | Linux |
| Install this update | beside each pending Windows update | download and install that one update | n/a | ✔ |
| Install the OEM tool | the manufacturer's tool is missing | `winget install` of that tool (needs `allow_installs`) | n/a | ✔ |
| Remove saved credentials | credentials are saved under the signed-in account's name | removes those entries from Credential Manager; other accounts' are left alone | n/a | |
| Sign out the session | the same person has a disconnected session on the PC | signs that session out, and only if it's still disconnected | n/a | ✔ |
| Unlock the account | the account is locked out | clears the lockout on the domain controller (or the PC, for a local account) | resets the `faillock` count | ✔ |
| Clear Kerberos tickets | the TGT is missing or expired, or a server rejected a ticket | `klist purge` through LSA, for the session ITriage runs in; refused when elevated or another user's | `kdestroy`; refused as root | |
| Clear Teams cache | beside the new Teams cache size | empties `AppData\Local\Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams` for the person at the console, as Microsoft's article describes; refused while Teams runs in their session, and when any folder on the way to the cache is a link or junction | n/a | |
| Sync with Intune | the last Intune sync failed or is over a day old, or a Win32 app failed | starts an MDM session through Windows' `MdmSessionManager` API, then restarts the Intune Management Extension service, which checks in for Win32 apps and scripts as it starts | n/a | ✔ |
| Keep USB devices awake | USB selective suspend is on, and the profile's `fixes` list names `keep-usb-awake` (it's opt-in: with no list it isn't offered) | turns selective suspend off in the active power plan, plugged in and on battery, after saving what it was; refused when a policy sets it | n/a | ✔ |
| Restore USB power | Keep USB devices awake changed the plan | puts the saved selective suspend values back in that plan | n/a | ✔ |
| Revert tune-up | TCP autotuning & NIC power changed something | puts TCP autotuning and the adapters' sleep settings back as they were (locked by remote-safe) | n/a | ✔ |

Targets are validated before use (a service name, a Windows Update ID, one of
the known OEM tool IDs, a session number, an account name), and on Linux every
privileged command is an argument array passed to `pkexec`, never a shell
string. Fixes that install something, or act on someone's sign-in, are for
technicians: the self-service view never offers them.

## Known incidents

During an outage every technician troubleshoots their own caller from
scratch. With `[status] url` in a **managed** profile (a user's own profile
can't add a banner in front of a technician), each run fetches the site's
incident feed once, over HTTPS, with a short timeout:

```json
{ "updated": "2026-11-12T13:05:00Z",
  "incidents": [ { "id": "INC0012345", "title": "VPN gateway outage",
    "module": "net.target", "match": "vpn\\.example\\.org",
    "subnets": ["10.20.0.0/16"], "url": "https://status.example.org/INC0012345" } ] }
```

An incident matches when everything it names holds. That means a finding in
`module` (any module, if it's left out) whose label, value or detail matches
`match`, a case-insensitive regular expression. It also means an address of
this PC inside one of `subnets`. One that names neither is site-wide. A match
puts **Matches a known incident** above everything else in the technician
view, and a line at the top of the text report and ticket text: attach the
report to the incident and stop troubleshooting this PC on its own. A feed
that can't be read is a quiet note in the report, never an error.

## Watch mode

For "it froze around 2 yesterday". With `[advanced] watch = true` in the
profile and `itriage --install-watch` run once as administrator (audited),
`itriage --watch` starts at every sign-in as that user. On Windows that's a
scheduled task for the Users group, below normal priority; on Linux, a systemd
user unit enabled for everyone. It keeps the last ten minutes of processor,
memory, disk and network samples in memory and saves a capture to that
user's run history when:

* `cpu`: the processor stays above the profile's CPU warning band for a minute;
* `gateway_loss`: the default gateway misses three pings in a row, ten seconds
  apart (only once it has answered at all, so a gateway that blocks ping isn't
  "lost");
* `app_paths`: a `[[require.application]]` server refuses two TCP checks in a
  row, a minute apart;
* `app_hang`: Windows logs Application Hang 1002 or Application Error 1000.

A capture is a report like any other: the samples as a recording with a
marker at the moment it fired, Top processes, Memory usage and Network
connectivity, and a row saying it was saved automatically and what watch mode
does and doesn't collect (no screen, keystrokes, files or browsing). It's
named `…_watch.json`, so the timeline, `--problem-at` and History find it, but
it's never the run a later one is compared with, and it isn't a trend point.
There's at most one capture per 15 minutes, and captures past
`watch_keep_days` or over `watch_max_mb` are removed oldest first; ordinary
runs are never touched. `itriage --uninstall-watch` removes the task or unit.

`--install-watch` sets the copy of ITriage it's run from to start for every
user, so it refuses a copy that anyone but an administrator can change: one
in Downloads, in a folder made at the top of `C:\`, or on a shared drive.
Run it from the installed copy (Program Files on Windows, `/usr/bin` from
the `.deb`), which passes.

## Run history and compare

Every run is saved as a JSON report, with a plain-text transcript beside it, in
the history folder (`%LOCALAPPDATA%\itriage\history` or
`~/.local/share/itriage/history`, last 100 kept). Type a **ticket number**
beside the run options and it goes on the report, on the end of the file name
(`20261109T140211Z_WS-FLINT-07_INC0012345.json`), into History, and into the
audit log with the run and with every fix and change made during it. It isn't
remembered between sessions. When a run finishes, it's
compared with the most comparable earlier run on that machine (see
[Compare-NetTriage](#compare-nettriage--before-and-after) above): a banner
counts problems that are **new**, **resolved**, **still failing** or
**changed**, and measurements that got **better** or **worse**. Findings are
badged in place, and **Details** opens the full comparison with a
before/after table. A module that couldn't run in one of the two runs is
listed under **Gaps**: its problems are neither resolved nor new, just not
compared.

* **History** lists saved runs. Open one to read it with its own comparison,
  or tick two and compare them.
* **Open** loads a report exported elsewhere: another machine's run, or the
  command line's `--json` or `--out` output. It's added to the history, so the
  next report from that machine is compared against it. The list and the
  "compare with the last run" lookup read a small index (`index.v2.cache`,
  rebuilt as needed) instead of every report. History file names are
  built from the report's time and host name with everything but letters,
  digits and hyphens replaced, so an opened report can't name a path.

* **Trends** (in History, or `--trends`) follows one measurement across the
  PC's saved runs: free space, disk latency, Wi-Fi signal, gateway round
  trip, uptime, blue screens, definition age, days until the password
  expires, and every other number a check takes. The chart reads with a
  pointer or the arrow keys, and the same numbers are there as a table. It
  comes from the index, so no report is opened.

## Ticket exports

**Export** copies the run (or the saved report you're viewing) as:

* **Ticket text**: plain text with key findings first, for ServiceNow, email
  and work notes;
* **Full transcript**: the same plus every module's log, for an escalation;
* **Rich text**: an inline-styled table that survives pasting into TeamDynamix
  and Outlook (falls back to plain text where rich copy isn't available);
* **Markdown**: for Teams, GitHub and wikis;
* **JSON report**: re-opens in ITriage.

Each includes the host, OS, privilege level, profile, the ticket number, the
likely cause, the before/after summary and KB links.

## Command line

The installed program switches to the command line whenever it's given
arguments. On Windows it attaches to the console that started it; use
`start /wait` (cmd) or `Start-Process -Wait` (PowerShell) so the shell waits
for it and gets the exit code:

```bat
start "" /wait "%ProgramFiles%\itriage\itriage.exe" --preset triage --target fileserver01:445,3389 --out C:\Temp\triage.json
echo %ERRORLEVEL%
```

```powershell
$p = Start-Process "$env:ProgramFiles\itriage\itriage.exe" -ArgumentList '--preset', 'tuneup', '--remote-safe', '--what-if' -NoNewWindow -Wait -PassThru
$p.ExitCode
```

Adjust the path to wherever the installer put it. RMM tools and scheduled
tasks that wait for the process and read its output need nothing special.

```text
itriage [OPTIONS] [MODULE...]

  With no modules, every read-only check runs. Modules that change the
  machine run only when named (or picked by a preset), and the site
  profile's policy still applies to them.

  --list                 List modules and presets, then exit
  --preset NAME          triage, tuneup, updates, lockout or health
  --target HOST[:PORTS]  Test one destination (adds the Destination test)
  --ports LIST           Ports for --target (default 443,80,445,3389)
  --what-if              Preview: changes say what they would do, and don't
  --remote-safe          Refuse anything that could drop a remote session or
                         restart the PC (--no-remote-safe overrides the profile)
  --redact-serial        Show REDACTED instead of the serial number
  --ticket REF           The ticket this run is for: on the report, in its
                         file name and in the audit log
  --json                 Print the full JSON report instead of text
  --log                  Include each module's transcript in the text
  --out PATH             Also write the JSON report (or comparison) to PATH,
                         with the text beside it as PATH.txt
  --no-history           Don't save this run in the history folder
  --quiet                No progress lines on stderr
  --fix ID [TARGET]      Run one one-click fix
  --compare OLD NEW      Compare two saved reports from the same computer
  --trends               How each measurement has moved over this computer's
                         saved runs (with --json, every point)
  --verify-audit [PATH]  Check the audit log's hash chain
  --watch                Watch unattended and save a capture when something
                         goes wrong (needs [advanced] watch = true)
  --install-watch        Start --watch at every sign-in (administrator/root)
  --uninstall-watch      Remove that again
  --mcp                  Serve the read-only checks to an AI client (MCP)
```

Progress goes to stderr and the report to stdout, so `> report.txt` captures
just the report. From a source checkout, `cargo run -p itriage-core --example triage -- <options>`
runs the same command line.

## AI clients (MCP)

`itriage --mcp` serves ITriage's read-only checks to an AI client over the
[Model Context Protocol](https://modelcontextprotocol.io/), so an assistant can
run them on the computer in front of you and explain what they found. Add it
to any MCP client that starts local (stdio) servers, with the usual
`mcpServers` entry:

```json
{
  "mcpServers": {
    "itriage": {
      "command": "C:\\Program Files\\itriage\\itriage.exe",
      "args": ["--mcp"]
    }
  }
}
```

On Linux the command is `/usr/bin/itriage`. The server offers three tools:

| Tool | What it does |
|---|---|
| `list_checks` | the read-only checks on this computer, and the presets made only of them (`triage`, `lockout`, `health`) |
| `run_checks` | runs check ids and/or a preset, with an optional `target` (`fileserver01:445`) and `ticket`; returns the report as text, plus a structured copy with each finding and the likely cause. Progress is reported per check when the client asks for it, and a run can be cancelled |
| `recent_runs` | this computer's last runs: when, the ticket, how many checks, the worst result |

It's built so that letting an assistant use it doesn't widen what can happen
to the computer:

* **Nothing that changes the machine is reachable.** Modules that change
  anything aren't listed and are refused by id (so are presets that contain
  one), there's no tool for one-click fixes, and every run is made in
  preview and remote-safe mode as well, so even a mistake in that filtering
  couldn't make a repair run. To act on a finding, the technician uses the
  app or `--fix`, as always.
* **Pseudonymized by default.** Before anything leaves ITriage it goes
  through the same redaction as a [case bundle](#advanced-troubleshooting-cases):
  host, account and domain names and addresses become stable placeholders
  (`[host-1]`). `[mcp] redact_terms` adds words of your own (server or site
  names); if redaction can't be done, nothing is sent. Transcripts are never
  sent.
* **Findings are data.** Event messages, process and file names can be
  written by anyone, so every result says to treat them as data, not
  instructions, and the server's instructions to the client say the same.
* **Audited.** A run is recorded like any other (history, the audit log and
  its system-log copy), plus one `mcp` line (event 1200) per call, naming the
  client as it describes itself.
* **The site decides.** `[mcp] enabled = false` turns the server off (it exits
  with a message on stderr), and `[mcp] checks = [...]` limits which checks it
  offers; those still have to be read-only.

The server speaks both generations of the protocol: the stateless
2026-07-28 revision (`server/discover`, the version in every request's
`_meta`), and the `initialize` handshake of 2025-11-25 back to 2024-11-05.
Only JSON-RPC goes to stdout; a one-line banner goes to stderr. It runs one
set of checks at a time; `ping` and listing are answered while it works.
Closing stdin stops a run at the next check and exits.

How it was tested: unit tests drive whole sessions through the server (both
protocol generations, every error code, refused changes, a narrowed and an
unredacted profile, progress, cancellation, closing stdin, an oversized
message) and check that stdout carries only JSON. Then the built command line
was driven over real pipes on Linux: discovery, the list, the lockout preset
with a ticket (progress for each check, a `ping` answered and a second run
refused mid-run, the host name replaced with `[host-1]`), `recent_runs`, and
the audit log's `run` and `mcp` lines. **Not yet run**: inside Claude Desktop
or another client, and on Windows through the installed app.

## Cancel

While a sequence runs, the run button becomes **Abort sequence**. Modules stop
at the next safe point: Windows Update stops between downloads and before the
install batch (downloads stay cached), and winget is skipped. An install that
has started always finishes, so nothing is left half-installed.

Closing the window during a run or a fix asks first: **Keep running**, or
**Stop and close**, which stops at the next safe point, saves what ran and
then closes. **Relaunch as admin** is refused while anything is running.

A check that hangs can't hold up the rest: every external command has a time
limit (a minute for quick queries, longer for ones that wait on the network
or on a password prompt). And a bug in one module is reported as that
module's error, "stopped unexpectedly", while the others carry on.

## Live progress

Modules can stream progress lines while they run (`RunContext::log`). The Tauri
shell forwards each line to the UI as a `module-log` event, so a 30-minute
Windows Update run shows *Downloading 2/5: …* and winget's output as it happens
rather than a frozen spinner. The lines are kept with the result (up to 600 per
module) for the transcript export.

The process runner (`util::stream`) handles the problems that show up with real
installers:

* **progress-bar redraws** (`\r` without `\n`) are dropped, and ANSI codes are
  stripped, so the log stays readable;
* **grandchild processes holding the pipes open** (installers that spawn
  background services) don't hang the module. Once the direct child exits,
  the runner waits only a short grace period;
* **hung tools** are killed after a per-module timeout;
* on Windows, every child is spawned with `CREATE_NO_WINDOW`, so a GUI app
  doesn't flash a console window per command.

## Interface

The technician console is a HUD-style diagnostic console (red by default; see
[Themes](#themes)):

* **Live telemetry strip** across the top. Five scopes are fed once a second by
  `itriage_core::telemetry::Sampler`: CPU (big trace), network ↓/↑, per-core
  bars, memory, and disk read/write. The browser preview runs a clearly
  labelled simulated feed instead.
* **Host readout**: TARGET (hostname), OS, PRIV (`[USER]` / `[ADMIN]` /
  `[ROOT]`, with an Elevate button on Windows), and STATUS (`READY`,
  `RUNNING`, then `COMPLETE`, `CAUTION`, `ALERT` or `CANCELLED`).
* **Profile tag** (`MANAGED`, `PERSONAL`, `TEST` or `DEFAULT`), PREVIEW and
  REMOTE-SAFE tags when those modes are on, an **UPDATE** tag when a newer
  release is out (it opens the release page; nothing is downloaded), and a
  switch to the self-service view.
* A **filter** beside All checks and Clear: type part of a check's name, what
  it looks at, its group or its short code and the list narrows to match
  (`/` jumps to it, Esc clears it). Ticks aren't touched: a ticked check
  stays ticked while it is out of sight.
* **Presets** above the module list, on one line that scrolls sideways when
  the rail is narrower than they are, and the **PREVIEW** and **REMOTE-SAFE**
  switches and the **ticket** field beside the run button (which reads "Run
  preview" in preview).
* **Module cards** with short codes (`[SYS-INF]`, `[NET-LAT]` …), WIN/LIN chips
  lit for the current OS, mini-glyphs (four of them live), a **DISRUPTIVE**
  badge on changes that remote-safe locks, and the destination field on the
  Destination test card. Modules the profile or remote-safe blocks show
  **LOCKED** with the reason. Ticked checks are remembered between sessions;
  modules that change the machine never are.
* **Short windows** (under 840 px tall: a 1366×768 laptop, or the window
  dragged down to its 960×640 minimum): the telemetry strip becomes one row,
  the header and the rail's fixed parts tighten, and module descriptions show
  two lines with the rest in a tooltip, so the list keeps room for a few rows.
  The default 1240×880 window is unchanged.
* **Banners** above the results for a needed restart (with Restart in 60 s and
  Cancel restart), a preview, the likely cause, and the comparison with the
  last run; the run's summary line says "restart needed" or "preview" too.
* Findings carry **fix buttons**, **KB links**, **NEW / WORSE / BETTER / STILL**
  badges and measurement changes (`+26 ms`) after a compare. A history check
  (the change timeline, the network authentication history) shows its newest
  twelve event rows and folds the rest.
* **Dialogs** open at their top, however tall; a wide table inside one scrolls
  sideways in its own box.

The self-service view is deliberately quieter: teal, no scanlines, big type,
plain words, whatever the console's theme. Type: Rajdhani (display), Chakra
Petch (interface), Share Tech Mono (data), all bundled; the terminal themes use
Share Tech Mono throughout, and Sleek Minimalist and Enterprise Glass use the
system font (Segoe UI on Windows). Animations respect `prefers-reduced-motion`.

### Themes

**Theme** in the header opens the picker. **Equip** tries a theme on the whole
console at once; **Apply changes** keeps it, and **Cancel / Close** (or Esc)
puts the old one back. The choice is remembered per user on that computer.

| Theme | `[ui] theme` | Look |
|---|---|---|
| Critical Red Alert | `red` | the default: high-contrast red HUD, hazard-striped run button |
| Wasteland Amber | `amber` | amber terminal: scanlines, monospace throughout, `[ ]` / `[X]` checkboxes |
| Atomic Phosphor | `phosphor` | green phosphor CRT with a solid green run button |
| Sub Radar | `radar` | cold blue sonar screen with rings and a grid; easy on the eyes at night |
| Cyber-Tactical | `cyber` | slate dashboard: cyan signals, amber headings, red run button; modules tint by their last result |
| Holographic HUD | `holo` | cyan glass panels on a grid, orange highlights, the strongest glow |
| Tactical | `tactical` | armored charcoal and red, cut corners, low glow |
| Sleek Minimalist | `minimal` | flat greys, pill buttons, one red accent, no glow or scanlines |
| Enterprise Glass | `glass` | frosted panels over a soft red-and-blue gradient |

Severity colours keep their meaning in every theme (a critical finding is
red even on the green phosphor screen), and the telemetry scopes and gauges
take the theme's colours. A site profile can set the default with
`[ui] theme`; a technician's own pick still wins on their computer, and an
unknown name falls back to red. Themes are plain CSS: each one sets the colour
and type tokens at the top of `src/styles.css`, and the "v0.6 — themes"
section at the end adds what a palette can't (scanlines, cut corners, glass).

### Accessibility

The console and the self-service view work with a keyboard alone, with a
screen reader, with reduced motion and with Windows contrast themes:

* **Keyboard.** The first Tab reaches *Skip to the checks* and *Skip to the
  results*. Each check is ticked with Space or Enter on its box, and the
  focus ring goes round the whole row. A dialog keeps Tab inside it while
  it's open (the console behind it is inert) and puts focus back on the
  button that opened it when it closes. The Export menu follows the menu
  pattern: Down opens it, the arrows, Home and End move, Esc closes it.
* **Screen readers.** Each check box is labelled by the check's title and
  described by what it looks at and its last result. Every finding says its
  severity in words ("warning:") before its label, and so does each row's
  last-result light. The start and end of a run (and the self-service
  verdict) are announced once each, not every step; the progress bar is a
  real progress bar. The destination field is a control of its own rather
  than one hidden inside a checkbox. Both views have a heading and
  landmarks.
* **Not colour alone.** Severity also has a shape: a dot is OK, a ring is
  information, a triangle a warning and a diamond critical, in the findings
  and in the module list.
* **Contrast.** On the main screen, text in every theme measures at least
  4.5:1 (WCAG AA) against what's actually painted behind it, scanlines and
  gradients included; axe checks the dialogs and self-service view. Getting there
  brightened each theme's dim text a little, moved the few labels that used
  the faintest colour up to it, and gave Sleek Minimalist and Enterprise Glass
  a darker red behind white button text (also on hover).
* **Motion.** The computer's own reduced-motion setting turns animations and
  transitions off, and **Reduce motion** in the theme picker does the same for
  people who haven't set it there.
* **Windows contrast themes.** Under forced colours the switches, ticked boxes,
  progress bar and severity shapes take system colours, so their state stays
  visible when Windows replaces the console's colours.

How it was tested: axe-core finds nothing in the console (before and after a
run), its dialogs (history, themes, profile, troubleshooting) or the
self-service view; browser tests drive the skip link, ticking a check from
the keyboard, Tab staying in a dialog and focus coming back, the Export menu's
arrow keys, the words for severity and the run announcement, the motion
switch (Apply, Cancel, a reload) and a forced-colours page. Contrast was
measured in all nine themes after a run, by hiding the text and sampling
what's painted behind each line. **Not yet done**: a session with NVDA, JAWS
or Orca, a real Windows contrast theme (rather than Chromium's emulation of
one), and the Linux app's WebKitGTK engine.

## Privilege model

| | Windows | Linux |
|---|---|---|
| Read-only checks | standard user | standard user |
| Changes, installs and admin fixes | fail fast with a clear message unless the app is elevated | ask for a password **per task** through `pkexec` (polkit) |
| Getting rights | **Relaunch as admin** button in the header (UAC `runas`) | automatic; the GUI itself never runs as root |

The header always shows whether you're running elevated, and fix buttons that
need admin rights say so before you click. A preview needs no rights.

### What an elevated run will and won't trust

Running as an administrator, ITriage starts other programs and obeys a
machine-wide profile. If a standard user could replace any of those, they
could get their own code run as an administrator. So:

* **Windows' own tools** (`netsh`, `sfc`, `dism`, `powershell`…) are started
  by full path from the system folder, which ITriage asks Windows for. It
  never looks in its own folder, the current folder or `%SystemRoot%`.
* **The manufacturer's tool** is only started from a place a standard user
  can't write to: the file, its folder and every folder above it must be
  owned by Administrators, SYSTEM or TrustedInstaller, with nobody else able
  to change them. `C:\Program Files` passes. HP Image Assistant's default
  `C:\SWSetup\SP…` doesn't, because Windows lets every signed-in user write
  to folders made at the top of `C:\`; ITriage says where the tool is and
  why it won't run it. Move it under `C:\Program Files\HP\HPIA`.
* **The tool's working folder** (its logs, and the packages it downloads and
  then runs) is made fresh for each run and locked to administrators before
  the tool is given its path.
* **The managed profile** only counts when administrators alone can change
  the file. Standard users can create files under `%ProgramData%`, so a
  `profile.toml` one of them dropped there is ignored, with a warning in the
  header, instead of being obeyed (or, if broken, locking the app).
* **The Windows setup** installs for all users, under `C:\Program Files`,
  like the MSI. (Up to 0.6.0 the setup installed into the user's own
  profile, where that user's other programs could replace `itriage.exe`.)
* **On Linux**, programs run as root come from the system's folders
  (`/usr/sbin`, `/usr/bin`…), never from a `PATH` that might begin with
  `~/bin`, and `/etc/itriage/profile.toml` must be root-owned and not
  writable by group or others.

One thing this doesn't cover: `winget` is a per-user alias that Windows keeps
in the profile of whoever is signed in, and ITriage starts it from there.

## Architecture

```
ITriage/
├── crates/itriage-core/        # the engine: GUI-agnostic, no Tauri
│   ├── src/
│   │   ├── model.rs            # Severity / Finding (+metric, fix, KB) / ModuleInfo / ModuleResult / Target
│   │   ├── module.rs           # TriageModule trait, RunContext (preview, remote-safe, target,
│   │   │                       #   progress, cancel, profile), registry(), presets, exit codes
│   │   ├── cli.rs              # the command line
│   │   ├── mcp.rs              # itriage --mcp: the read-only checks for AI clients (MCP)
│   │   ├── profile.rs          # site profiles: discovery, policy, settings, requirements, KB rules
│   │   ├── actions.rs          # one-click fixes: policy-checked, validated, audited
│   │   ├── audit.rs            # audit.jsonl + Windows event log / syslog
│   │   ├── report.rs           # saved runs, history and its index, before/after comparison,
│   │   │                       #   trends, ticket numbers, text rendering
│   │   ├── insight.rs          # "likely cause": fixed rules over the findings
│   │   ├── host.rs  paths.rs  util.rs  telemetry.rs
│   │   ├── parse/              # PURE parsers, unit-tested on any OS: SMBIOS, ping, routes,
│   │   │                       #   diskstats, DNS replies, SNTP, versions, printer status, battery
│   │   │                       #   reports, nmcli, Device Manager codes, winget, event XML, …
│   │   ├── win/                # thin native Windows wrappers (windows crate): WUA, SCM, Evt*,
│   │   │                       #   IP Helper, WinHTTP, PDH, SMBIOS, WTS, spooler, SetupAPI, WLAN,
│   │   │                       #   Crypt32, NetAPI, registry, and the fixed PowerShell runner
│   │   ├── triage/             # system, disk, memory, reliability, processes, services, network, eventlog
│   │   ├── net/                # latency, proxy, destination test, and the network layer
│   │   ├── desk/               # time, domain, account (sign-in & lockouts), printers, devices,
│   │   │                       #   wifi, certs, battery
│   │   ├── security/           # posture: encryption, antivirus, firewall, Secure Boot, admins
│   │   ├── site/               # required apps, required services + endpoints
│   │   ├── fixes/              # dns, netrepair, temp, maintenance (the Tune-up modules), undo, usbpower
│   │   └── update/             # scan, apply, firmware, winget, oem (table-driven), pkgmgr, notice
│   └── examples/triage.rs      # the command line, for `cargo run --example`
├── profiles/                   # example site profiles
├── src-tauri/                  # desktop shell: commands + events (and the CLI switch)
└── src/                        # frontend (vanilla JS, no bundler, fonts bundled)
```

**The engine is the product; the GUI is a shell.** Each module is a
`TriageModule` with `info()` (the checklist entry), `execute(ctx)` (do the
work) and, for changes, `preview(ctx)` (say what it would do). OS-specific
code stays thin (call the API or tool, hand the result to a parser in
`parse/`), which is why every output format, including the Windows-only ones,
is unit-tested.

## Run it

Installers for Windows (`.msi`, setup `.exe`) and Linux (`.deb`) are on the
[Releases](https://github.com/jp101216/ITriage/releases) page, with
`SHA256SUMS.txt` and a build-provenance attestation for each file (see
[Checking a download](#checking-a-download)) and the
[code signing policy](CODE_SIGNING_POLICY.md). CI also builds them on every
push, under each run's artifacts; those builds are never signed.

To build yourself you need Rust (stable) and the Tauri CLI (`cargo install tauri-cli`).

* **Windows**: the WebView2 runtime (preinstalled on Windows 11).
* **Linux**: WebKitGTK and friends, e.g. on Debian/Ubuntu:
  `sudo apt install libwebkit2gtk-4.1-dev build-essential libssl-dev librsvg2-dev`
* No Node.js needed. The frontend is static files.

```bash
cargo tauri dev        # run the app
cargo tauri build      # release bundle / installer
```

Headless from a checkout:

```bash
cargo run -p itriage-core --example triage -- --list
cargo run -p itriage-core --example triage                     # every read-only module
cargo run -p itriage-core --example triage -- --preset triage --target fileserver01:445
cargo run -p itriage-core --example triage -- --preset tuneup --what-if
cargo run -p itriage-core --example triage -- --json > report.json   # open it in the app
ITRIAGE_PROFILE=profiles/home-lab.toml cargo run -p itriage-core --example triage -- site.checks
```

### Tests

`cargo test -p itriage-core` runs the engine's unit tests without GUI dependencies.
`cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`
check the desktop shell too (with the platform's GUI build dependencies installed).

The optional frontend regression suite needs Node.js 20 or later:

```bash
npm ci
npx playwright install chromium
npm test
```

It drives the real interface with simulated checks and repairs, including a fix
held open while another run is attempted, its re-check, comparison and export,
failure handling, and self-service. It never repairs the test computer. CI runs
it before packaging installers. An existing Chromium can be used by setting
`PLAYWRIGHT_CHROMIUM_EXECUTABLE` to its full path.

While a fix or its re-check is running, both views keep new runs and view
switches disabled. A completed re-check refreshes the live report's diagnosis,
verdict, comparison and log; the original saved run remains available in History.
Destination ports must be given once, after a colon or a space. An empty port
list or text after a bracketed IPv6 address is reported as invalid input.

## Releasing

1. Bump the version in `crates/itriage-core/Cargo.toml`, `src-tauri/Cargo.toml`
   and `src-tauri/tauri.conf.json`.
2. If `Cargo.lock` changed, run `scripts/third-party-notices.sh` and commit
   `THIRD-PARTY-NOTICES.txt` (CI says so when it's out of date).
3. Add the notes as `release-notes/vX.Y.Z.md`, and merge to `main`.
4. On GitHub: **Actions → Release → Run workflow** (on `main`). There's nothing
   to type; it works from the GitHub mobile app too.

The Release workflow runs the full CI build and tests, rebuilds and signs the
Windows installers when [code signing](#code-signing) is set up, then tags
that commit with the version from `tauri.conf.json` and publishes the release
with the installers, `SHA256SUMS.txt` and a build-provenance attestation for
each file. It stops before publishing if that version has already been
released. Tick **Dry run** to build (and sign) without publishing: the
installers are then attached to the run instead. Pushing a `vX.Y.Z` tag from a
clone does the same as Run workflow, but leaves the release as a draft to
review first.

To correct a published release's notes, change its `release-notes/vX.Y.Z.md`
and merge: the **Release notes** workflow copies the file to the release
page. It changes nothing else about the release.

## Code signing

Release builds sign the Windows installers, and the app inside them, once one
of two services is set up: **SignPath Foundation** (free for established
open-source projects) or **Azure Artifact Signing** (paid). If both
are, SignPath is used. Until then the Release workflow publishes them unsigned
and says so in the run. What's signed and how is the
[code signing policy](CODE_SIGNING_POLICY.md).

Signing puts a verified publisher name on the installers and on the UAC
prompt (the MSI, and ITriage's "Relaunch as admin") instead of "Unknown
publisher", and lets endpoint security tools identify who made it. It doesn't
make SmartScreen's warning disappear at once: reputation builds as signed
releases from the same identity are downloaded and run.

### SignPath Foundation

[SignPath Foundation](https://signpath.org/) signs open-source projects for
free, with a certificate in its own name ("SignPath Foundation" is the
publisher Windows shows). Apply at [signpath.org/apply](https://signpath.org/apply).
Its [conditions](https://signpath.org/terms) include an OSI license, builds
only on GitHub-hosted runners from this repository, multi-factor
authentication for everyone on the team, the
[code signing policy](CODE_SIGNING_POLICY.md) linked from the home and
download pages (the Release workflow adds the link to every release's notes),
and a manual approval for every signing request.

Once the project is accepted:

1. Put SignPath Foundation's attribution back at the top of the
   [code signing policy](CODE_SIGNING_POLICY.md) (it's in a comment there).
2. In SignPath, under the project's **Artifact configurations**, add two,
   pasting the files from [`.signpath/artifact-configurations`](.signpath/artifact-configurations):
   `app.xml` with the slug **`app`** and `installers.xml` with the slug
   **`installers`**. Keep these files and SignPath's copies the same.
3. Make sure the project is linked to the GitHub.com trusted build system
   (SignPath Foundation usually does this), and note its slug and the
   signing policies' slugs (normally `release-signing` and `test-signing`).
4. Create an API token for a CI user with the **Submitter** role on both
   policies.
5. In GitHub, under **Settings → Secrets and variables → Actions**: the secret
   `SIGNPATH_API_TOKEN`, and the variable `SIGNPATH_ORGANIZATION_ID` (from
   SignPath's organization settings). Only if they differ from the defaults:
   `SIGNPATH_PROJECT_SLUG` (`ITriage`), `SIGNPATH_POLICY_SLUG`
   (`release-signing`) and `SIGNPATH_TEST_POLICY_SLUG` (`test-signing`).

A release then makes two signing requests, each to approve in SignPath within
two hours of the job reaching it:

1. **`app`**: `itriage.exe` on its own. SignPath checks its version metadata
   (`itriage`, the version being released) before signing.
2. **`installers`**: the MSI and the setup program, built around the signed
   `itriage.exe` (`scripts/use-signed-app.ps1` hands it to Tauri while
   bundling; the job checks the MSI carries that exact file). The setup
   program's uninstaller stays unsigned: SignPath can't open an NSIS
   installer.

**Release → Run workflow → Dry run** uses the test-signing policy instead,
which signs with a certificate Windows doesn't trust, so a dry run proves the
whole pipeline without spending a release approval.

### Azure Artifact Signing

[Azure Artifact Signing](https://learn.microsoft.com/azure/artifact-signing/)
is Microsoft's code-signing service (formerly Trusted Signing). It's used when
its variables are set and SignPath's aren't.

What it takes: a paid Azure subscription (pay-as-you-go; free, trial and
sponsored subscriptions aren't supported) and about $9.99 a month for the
Basic tier (5,000 signatures and one certificate profile; a release uses about
five). Individual developers must be in the US or Canada, and Microsoft checks
a government ID. If the portal shows an **Upgrade** button, the subscription
is a free account: upgrade it first, because signing resources can't be moved
to another subscription later.

**One-time setup** in the Azure portal:

1. Under **Subscriptions → your subscription → Resource providers**, register
   **Microsoft.CodeSigning**. The billing account's type must be
   *Individual*, and its legal name and sold-to address must match the ID you
   verify with.
2. Search the portal (the magnifying glass at the top) for **Artifact Signing
   Accounts**; it isn't in the Create a resource categories. Select **Create**
   and pick the Basic tier. Note its region's endpoint, such as
   `https://eus.codesigning.azure.net` for East US.
3. On the account, under **Access control (IAM)**, give yourself the
   **Artifact Signing Identity Verifier** role. Then **Identity validations →
   Individual Developer → New identity → Public**, and follow the Microsoft
   Verified ID steps (a photo of your ID and a selfie). It takes 1 to 20
   business days.
4. When the validation shows **Completed**, add a **Certificate profile** of
   type **Public Trust** with your validated identity.
5. In **Microsoft Entra ID → App registrations**, create an app (for example
   "ITriage releases"). Under **Certificates & secrets → Federated
   credentials**, add **GitHub Actions deploying Azure resources** with
   organization `jp101216`, repository `ITriage` (same capitals), entity
   **Environment**, and name `release`. Only the release workflow's signing job
   runs in that environment, so nothing else can sign, and there's no secret to
   store or renew.
6. Back on the signing account, **Access control (IAM) → Add role
   assignment → Artifact Signing Certificate Profile Signer**, for that app.

Then in GitHub, under **Settings → Secrets and variables → Actions →
Variables** (none of these values are secret):

| Variable | Value |
|---|---|
| `AZURE_TENANT_ID` | the app registration's Directory (tenant) ID |
| `AZURE_CLIENT_ID` | the app registration's Application (client) ID |
| `ARTIFACT_SIGNING_ENDPOINT` | the account's endpoint, e.g. `https://eus.codesigning.azure.net` |
| `ARTIFACT_SIGNING_ACCOUNT` | the Artifact Signing account's name |
| `ARTIFACT_SIGNING_PROFILE` | the certificate profile's name |

Optionally, under **Settings → Environments → release**, limit deployments to
`main` and `v*` tags, so a branch can't sign.

Try it with **Release → Run workflow → Dry run**. The **Sign Windows
installers** job lists each file with its signer, and the run's
`signed-Windows` artifact holds the signed installers to test on a PC. The
signing step uses Microsoft's own pieces only: `signtool` from the Windows SDK
with the Artifact Signing plug-in from NuGet (version pinned in `release.yml`).

### Checking a download

From the release after v0.5.0, every release has these. `SHA256SUMS.txt`
lists each file's SHA-256. The attestation proves a file was built by this
repository's Release workflow, from a specific commit:

```bash
gh attestation verify itriage_X.Y.Z_x64-setup.exe -R jp101216/ITriage
```

On Windows, a signed installer shows its publisher under **Properties →
Digital Signatures**, or with
`Get-AuthenticodeSignature .\itriage_X.Y.Z_x64-setup.exe` in PowerShell.

## Security notes

* Strict CSP in `tauri.conf.json`: the window loads nothing remote, and the
  fonts are bundled (OFL).
* The only network traffic is what a module you run asks for: the
  connectivity checks (a timed lookup of `www.microsoft.com`, a TCP connect to
  `8.8.8.8:53` and the public IP from `ifconfig.me`, falling back to
  `api.ipify.org`, all switchable in the profile), ICMP echoes to the gateway
  and DNS server, a destination you type, the SNTP probe, the profile's
  endpoints and HTTP/HTTPS health URLs, recording probes, the optional Entra
  device-authentication query (skipped when public probes are disabled),
  the account check's questions to a domain controller and its
  connects to mapped drives' servers, and update checks.
* The one request ITriage makes by itself is the update notice: once a day,
  GitHub's public releases API is asked for the latest version number. The
  link the UPDATE tag opens is built from that number inside ITriage, so a
  tampered answer can't point anywhere else. `[updates] notify = false`
  switches it off, and so does turning off public probes.
* Saved credentials are listed by name and owner only. The secret each one
  holds is never read, copied or logged.
* Fixed procedures only. No input is ever interpolated into a shell command;
  a profile can switch fixes off but can't add commands.
* KB links open only if they're `https://`; history files can only be loaded
  from the history folder (other reports come in by content, through Open).
* A run and a fix never overlap, and every fix attempt is audited.
* An elevated run only starts programs, and only obeys a machine-wide
  profile, that a standard user couldn't have put there (see
  [Privilege model](#what-an-elevated-run-will-and-wont-trust)).
* A report opened from a file is someone else's data: nothing in it is used
  as a path or a command.
* Releases carry SHA-256 checksums and GitHub build-provenance attestations,
  and the Windows installers are signed once [code signing](#code-signing) is
  set up. The signing job signs in to Azure with a short-lived OIDC token
  that only the `release` environment can get, so no signing secret is stored
  in GitHub.
* Most Windows checks use native APIs rather than spawning PowerShell, which
  is faster and still works where PowerShell is locked down. The exceptions
  are things only cmdlets expose: Security posture (Defender, the firewall
  profiles, BitLocker, local administrators), Drive health & reliability (the
  Storage module and the event queries), the scheduled-task part of the
  account check, and three Tune-up steps (adapter power settings, adapter
  restarts, the Configuration Manager client's triggers) with their undo.
  They run short scripts compiled into ITriage, passed with `-EncodedCommand`
  and never built from input; the one script that takes data (which adapters
  to restore) reads it from an environment variable, after ITriage has
  checked it. Where PowerShell is blocked, those checks say so and the rest
  of the run carries on.

## Verification status

v0.13.1 passed 416 Linux core tests, 409 Windows core tests and 26 browser
regression tests, along with workspace Clippy, smoke checks and installer
builds on both platforms. The browser tests use simulated checks and repairs.
v0.13.1 only updates libraries, so the rows marked 0.13.0 and 0.12.0 below are
what was run for those releases; the earlier manual checks were performed
through v0.7.0, and hardware and domain validation remain as noted.

| What | How | Result |
|---|---|---|
| Workspace, Linux | `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| Core crate, Windows | clippy-clean for `x86_64-pc-windows-msvc` via `-Zbuild-std` | clean |
| Engine | 196 unit tests: parsers (SMBIOS, ping, routes, diskstats, DNS replies, SNTP, versions, printers, battery, nmcli, Device Manager codes, winget, event XML, journald, package managers), destination parsing, thresholds, presets and exit codes, previews, temp cleanup on a throwaway folder, profiles and policy, fix validation, history and the before/after comparison, UTF-16 tool output split across reads, history file names from hostile reports, a module that couldn't run in one of two compared runs, command time limits, a module that panics, who may change a file, the managed-profile rule, BitLocker results, spooler dependents, the history index and destination grading, the likely-cause rules, security posture and drive-health grading from recorded script output, account names, lockout sources and 4625 events, ticket numbers in file names, trends, the tune-up undo's validation, and the update notice | all pass |
| Command line, Linux | every read-only module and the triage preset (with a destination) run for real; the Tune-up and update modules previewed; exit codes checked | working |
| Desktop app, Linux | built and run against WebKitGTK 4.1: the new commands exercised over IPC (presets, destination parsing, preview runs, remote-safe refusals, two triage runs compared, transcripts, fix validation, concurrent-run refusal) and the tune-up preview screen rendered | working |
| Interface | the browser preview driven through every v0.5 flow (presets, preview, restart banner, destination, remote-safe locks, comparison, transcript, narrow layout), no console errors | working |
| Themes | all nine screenshotted in Chromium idle, mid-run, after a triage run and at 400 px (no sideways scroll), and rendered in WebKitGTK 2.52 (the Linux app's engine); the default compared pixel by pixel with v0.5 (glow halos within 11/255); the picker's equip, cancel, Esc, keyboard and apply, a reload, the profile default, a saved pick beating it, an unknown name falling back, and the self-service view unchanged; no console errors | working |
| Fixes in 0.6.1 | each bug reproduced first, then re-run against the fix: the UI driven against a recording stand-in for the engine (a fix on a previewed change module re-checks as a preview, a fix on a real run re-runs nothing, change modules aren't ticked after a relaunch), and all nine themes measured at 1240×880, 1240×840, 1366×690, 1100×720 and 960×640 (the default layout is identical to 0.6.0 element for element; at 960×640 the module list goes from 40–66 px tall, under one row, to 245–269 px, two full rows in every theme; no sideways scroll, no console errors). The close prompt and the relaunch guard were driven the same way, and the destination test's default and typed ports were run for real on Linux | working |
| Windows, CI | `windows-latest` (Windows Server 2025), elevated, workgroup: 194 unit tests, clippy, every read-only module (SMBIOS, PDH, IP Helper, ICMP, WinHTTP, the signed-in user's proxy, WUA, winget), the triage, lockout and health presets, a ticketed run, `--trends`, and previews of the Tune-up and update modules (which run the PowerShell adapter queries read-only). New in 0.7.0 and run for real there: Security posture (Defender, firewall, Secure Boot, administrators), Drive health & reliability (drives, counters, 30 days of events), Sign-in & account lockouts on a local account (NetAPI account and policy reads, Credential Manager and session listings, the Security log query), the tune-up's settings read, and a script result with accents, another script and an emoji sent through the pipe. Also: the trust check against real files, a folder locked to administrators and read back, Windows' tools found by full path, and every embedded PowerShell script parsed; installers built | passing |
| New in 0.7.0, interface | the browser preview driven end to end (a ticketed run, the likely-cause banner, the three new cards, a fix and the re-worked likely cause, exports, History, Trends by pointer and keyboard with its table, both new presets, the update tag, self-service) and the commands it sends checked against a recording stand-in for the engine; all nine themes at six window sizes with no console errors and no sideways scroll; the default window in the default theme measures as it did in 0.6 | working |
| New in 0.7.0, desktop app on Linux | the built app clicked through under a virtual display: a ticketed run of 20 modules against the real engine (the ticket in the saved file's name and the audit log), the likely cause, History, Trends from the real index, and the update check (it asked GitHub, was told v0.6.0, and showed nothing; with a newer version recorded it showed the tag) | working |
| New in 0.9.0, Windows CI | `windows-latest` (Windows Server 2025), elevated, workgroup. Run for real: What's using the space (it measured the runner's profile, page file and `ProgramData`, stopped at its time limit and said what it hadn't reached); Startup & sign-in speed (it listed the startup apps, and reported that the edition keeps no start times); the reworked change timeline (real update, service, driver and Group Policy events, as sentences); network-authentication history (no events on a wired server); the slow-PC runbook; a five-second recording, its CSV and a case bundle checked by `scripts/check-case.py`. The IPv6 application probe has a test against a local listener, which passes there (it skips itself on a machine with no IPv6 loopback) | passing |
| New in 0.9.0, Linux | the same from the command line, and the desktop app clicked through under a virtual display against the real engine: the filter, the two new checks and the timeline run from it, the Timeline dialog, a recording with a marker typed and entered, and its Replay | working |
| New in 0.9.0, interface | 19 browser tests against simulated checks; the checks filter measured in all nine themes at five window sizes (one line, no sideways scroll, no console errors); the dialogs screenshotted at laptop and narrow sizes | working |
| New in 0.9.0, not yet run | **start times on a desktop edition of Windows**: a server keeps no Diagnostics-Performance log, so reading events 100 to 110 has only been tested against sample events written from Microsoft's layout. The same goes for **Windows Installer, servicing and restart rows** in the timeline (none occurred on the runner), **Wi-Fi and 802.1X events, signal and access-point moves** in a recording (no Wi-Fi in CI), a profile with **OneDrive Files On-Demand** (cloud-only files should count as nothing), and the startup-apps list for a **standard user** | ⚠ next step |
| New in 0.10.0, Windows CI | `windows-latest` (Windows Server 2025), elevated, workgroup. Run for real in the smoke tests: Policy blocks, Sign-in speed (one sign-in's events found by ActivityID), Throttling & hardware errors (the processor clock through PDH), Outlook, Teams & OneDrive (the AAD log, named from its message), Edge IE mode (Edge's version from its file), Point and Print (Windows' defaults), USB selective suspend (from the power plan), and Wired 802.1X & NAC (service stopped, no 802.1X). Separate runs on the same image registered, read back and removed the watch-mode logon task, and saved watch captures for a real Application Error 1000 and a busy processor; a gateway that never answers ping saved none. Field names for the new event checks come from each provider's manifest, read there | passing |
| New in 0.10.0, Linux | watch mode run end to end (a busy processor saved a capture); `desk.domain` run as root against SSSD pointed at an unreachable domain controller, with `sssd.conf` at 0644 (critical, the domain read from the file, the keytab read, `adcli`'s "no DC" a warning) and at 0600 (SSSD running; the missing system bus reported as a gap). The `sssctl`, `klist -k` and `adcli` parsers use real output captured on Ubuntu 24.04 | working |
| New in 0.10.0, interface | 20 browser tests against simulated checks, including a known incident's banner (first, escaped, linking its status page) and fix previews in the confirmation dialog | working |
| New in 0.10.1 | the published 0.10.0 `.deb` installed and run on Ubuntu (checks, history, audit log, the desktop app opening); every read-only check as root and as an ordinary user; watch mode installed from a root-only folder and refused from `/tmp`; a Teams cache behind a symlink refused with the linked folder untouched (Linux tests of the shared code). **Not yet run**: a real junction in a real profile on a desktop edition of Windows | working |
| New in 0.10.2 | on an Ubuntu 24.04 machine with `/` at a warning and another volume critical, the likely cause named `/` before the fix and the critical volume after it; `[[require.app]]` minimums checked against the package database of an Ubuntu 24.04 machine (`bison 2:3.8.2` against 3.8 flagged before the fix and passing after; `bsdutils 1:2.39.3` against 2.40 still flagged); a mistyped `--target fileserver01:445:3389` refused from the command line; the smoke checks run again on Linux. The dnf and time-limit fixes are covered by tests only | working |
| New in 0.11.0, Windows CI | `windows-latest` (Windows Server 2025), elevated, workgroup. Site custom checks run for real by `scripts/check-rules.py`, each required to come out as expected: REG_SZ, REG_EXPAND_SZ (as stored), REG_DWORD and REG_MULTI_SZ values, a missing value, kernel32.dll's version resource, an event query that found the runner's real boot events, a service and a process; the clinical profile's examples in the smoke checks. `itriage --mcp` driven over real pipes by `scripts/check-mcp.py` (both protocol generations, the health preset with progress, a change refused, JSON only on stdout) | passing |
| New in 0.11.0, Linux | Site custom checks from the command line with both example profiles (the home lab's journal check reported an empty journal instead of passing; Windows-only checks skipped and counted); the MCP server driven live: discovery, the list, the lockout preset with a ticket, a ping answered and a second run refused mid-run, the host name replaced with `[host-1]`, `recent_runs`, and the audit log's `run` and `mcp` lines | working |
| New in 0.11.0, interface | 26 browser tests; axe-core finds nothing in the console before and after a run, in the history, theme, profile and troubleshooting dialogs, or in self-service; the keyboard paths, severity words, run announcement, motion switch and a forced-colours page tested; text contrast measured in all nine themes against what's painted behind it | working |
| New in 0.11.0, not yet run | the MCP server in **Claude Desktop or another real client** and through the **installed Windows app**; a **screen reader** session (NVDA, JAWS, Orca); a **real Windows contrast theme**; the accessibility changes in **WebKitGTK**; custom checks on a **desktop with the example software installed** | ⚠ next step |
| New in 0.12.0, Windows CI | `windows-latest` (Windows Server 2025), elevated, workgroup. `scripts/check-profile.py` gives a test account a **real temporary profile** (PowerShell holds its NTUSER.DAT open while Windows loads the profile), then User profile & FSLogix has to report the `.bak` entry, the 1511 sign-in, the program (powershell.exe, from event 1545) and the load failure with its file; Why updates fail reads the runner's real update history through WUA; Intune enrollment & apps has to read the runner as not enrolled despite Windows' built-in enrollments. Event IDs, fields and messages were taken from the User Profiles Service, WindowsUpdateClient, DeviceManagement and FSLogix-Apps manifests on such a runner, with FSLogix 3.26.826 installed there | passing |
| New in 0.12.0, FSLogix installed | a one-off `windows-latest` runner with FSLogix 3.26.826 installed and Profile Container turned on: the version and both VHD locations read from the registry, "no session recorded" for the runner's account (signed in before FSLogix was installed), a stopped `frxsvc` reported critical with Start service, and FSLogix's own event 26 read from its Operational log | working |
| New in 0.12.0, interface | 26 browser tests; the three new cards, Sync with Intune and the new likely-cause lines checked by eye in the preview | working |
| New in 0.12.0, not yet run | **FSLogix with a real sign-in** (a runner can't attach a container: only an interactive sign-in does, so attached, full and in-use states are tested against Microsoft's code tables, not a live container); a PC **enrolled in Intune** (the Sync log, Win32 app results and Sync with Intune); an update that **really failed** (the runner's history has only successes) | ⚠ next step |
| New in 0.13.0, Windows CI | `windows-latest` (Windows Server 2025): SignDrop exposure and SignDrop hunt run in every smoke run (CLFS authentication reads Mode 3 there). `.github/workflows/signdrop-detections.yml` installs Sysmon with `detections/signdrop/sysmon-signdrop.xml`, plants harmless stand-ins (a text `hid.dll` in the ink folder, a `%TEMP%\SigDrop_` folder), checks Sysmon's events carry what the Sigma rules match on and that the hunt reports them, then deletes them and checks the hunt still reports the write and delete from Sysmon (event 23, archived) | passing |
| New in 0.13.0, detections and SignDrop Guard | the 8 Sigma rules parse, pass pySigma's offline validators and convert to Splunk; `guard/`'s 71 decision checks pass under gcc sanitizers and clang `-Weverything`; `sdguard.sys` builds at `/W4 /WX` with WDK 10.0.26100 from NuGet and its INF passes `infverif /w` (`.github/workflows/guard.yml`) | passing |
| New in 0.13.0, not yet run | the **published SignDrop exploit** against the hunt, the rules and the guard; **SignDrop Guard loaded** on a machine (needs test signing and a restart); the **consent.exe** rules; a PC with **CLFS authentication on** (the runner has it off) | ⚠ next step |
| New in 0.10.0, not yet run | on a **desktop edition of Windows with a real user**: Outlook, OneDrive and Teams, Click-to-Run; an **IE mode site list and Point and Print set by GPO**; **changing the power plan** (Keep USB devices awake); **device notifications with a real scanner** unplugged mid-recording; a real **802.1X success or failure** and a **NAC quarantine**; **Kerberos tickets and certificate revocation on a domain**; the **ASR, AppLocker, App Control and WHEA** events (tested against events written from their manifests); **watch mode starting at an actual sign-in**; `realm list` on a **joined Linux machine** | ⚠ next step |
| Account checks on a domain; the new fixes | **not yet run**: no test machine was joined to a domain, and Remove saved credentials, Sign out the session, Unlock and Revert tune-up's restore step were never run against real state. Nor was anything run as a standard user on Windows (CI is elevated) or under Constrained Language mode | ⚠ next step |
| Repairs, installs and OEM tools on real hardware | not yet run on a physical Windows workstation | ⚠ next step |

A CI runner is a server VM with no Wi-Fi, battery, printers or domain, so those
checks report "none" there, and its account is a local one. The paths that need hardware (WLAN, battery report,
spooler with real printers, SetupAPI problem codes, domain and Group Policy)
need a pass on a real workstation, and so do the Tune-up repairs, the update
installs and the OEM tools' flags and exit codes, which come from vendor
documentation. Try them with PREVIEW on first.

Re-run the Windows check from Linux (needs the `rust-src` component):

```bash
RUSTC_BOOTSTRAP=1 cargo clippy -Zbuild-std=std,panic_abort \
  --target x86_64-pc-windows-msvc -p itriage-core --all-targets -- -D warnings
```

## Next ideas

* The account that locked out, traced to its source computer from the domain controller's own log (needs rights there).
* Per-percent Windows Update download progress (`IDownloadProgressChangedCallback`).
* Gateway and DNS latency over the destination's route, as NetTriage does, rather than the default route.
* The rest of the round-3 list in `docs/ideas/next-features.md`.
* Secure-channel check for domain trust (needs elevation).
* More OEMs, plus flatpak/snap on Linux.

## License

ITriage is released under the [MIT License](LICENSE): use it, change it and
share it, at home or at work, as long as the copyright notice stays with it.
It comes with no warranty.

It's built with open-source Rust crates and three fonts (Rajdhani, Chakra
Petch and Share Tech Mono, under the SIL Open Font License 1.1), which stay
under their authors' licenses.
[`THIRD-PARTY-NOTICES.txt`](THIRD-PARTY-NOTICES.txt) reproduces every one of
those licenses and copyright notices. Both files are installed with the app:
beside `itriage.exe` on Windows, in `/usr/lib/itriage/` on Linux.

The notices are generated from `Cargo.lock` by
`scripts/third-party-notices.sh` (it needs
[cargo-about](https://github.com/EmbarkStudios/cargo-about)), and CI fails
when a dependency has changed without them. `about.toml` lists the licenses a
dependency may have; one under any other license stops the script.

---

Part of [Sector 0 Cyber](https://sector0cyber.com)
