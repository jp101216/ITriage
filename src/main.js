/* ITriage frontend logic — v0.13.0.
 *
 * Two views over the same engine:
 *   • Technician: the HUD console (red by default, eight more themes in the
 *     picker). Module rail, streaming report, one-click fixes, KB links, run
 *     history and compare, export formats, cancel.
 *   • Self-service: a calm teal "check my computer" page for the person at the
 *     PC, with the computer name up front, plain-language results, a few safe
 *     fixes and a "copy details for the service desk" button.
 *
 * Runs in two modes from the same code:
 *   • Inside the Tauri window → window.__TAURI__ exists; calls the real Rust
 *     commands, listens for streamed progress events, and polls live telemetry.
 *   • In a plain browser → no __TAURI__; a mock drives the same UI with sample
 *     data and a simulated telemetry feed, so the interface can be previewed
 *     without building anything.
 */
(function () {
  "use strict";

  const isTauri = !!(window.__TAURI__ && window.__TAURI__.core);
  const VERSION = "v0.13.0";

  /* ----------------------------- icons ----------------------------- */
  const sv = (body, extra) =>
    `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"${extra || ""}>${body}</svg>`;
  const I = {
    logo: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12h4l2-5 3 10 2.5-7 1.5 2H22"/></svg>',
    logoCalm: '<svg viewBox="0 0 24 24" fill="none" stroke="#3ccfbc" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12h4l2-5 3 10 2.5-7 1.5 2H22"/></svg>',
    check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 12l5 5L20 6"/></svg>',
    play: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M7 4v16l13-8z"/></svg>',
    stop: '<svg viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="6" width="12" height="12" rx="1"/></svg>',
    caret: sv('<path d="M9 6l6 6-6 6"/>', ' stroke-width="2.4"'),
    warn: sv('<path d="M12 9v4m0 4h.01M10.3 3.9 2 18a2 2 0 0 0 1.7 3h16.6a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/>'),
    shield: sv('<path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"/>'),
    term: sv('<path d="M4 17l6-5-6-5M12 19h8"/>'),
    rack: sv('<rect x="3" y="4" width="18" height="6" rx="1"/><rect x="3" y="14" width="18" height="6" rx="1"/><path d="M7 7h.01M7 17h.01M11 7h6M11 17h6"/>'),
    alert: sv('<path d="M12 9v4m0 4h.01M10.3 3.9 2 18a2 2 0 0 0 1.7 3h16.6a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/>'),
    trash: sv('<path d="M4 7h16M10 11v6M14 11v6M5 7l1 13h12l1-13M9 7V4h6v3"/>'),
    refresh: sv('<path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/>'),
    radar: sv('<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l6-6"/>'),
    download: sv('<path d="M12 3v12m0 0l-5-5m5 5l5-5M4 21h16"/>'),
    chip: sv('<rect x="6" y="6" width="12" height="12" rx="1"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>'),
    clock: sv('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'),
    domain: sv('<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M6 16v-4h12v4"/>'),
    printer: sv('<path d="M7 9V3h10v6"/><rect x="3" y="9" width="18" height="8" rx="1.5"/><path d="M7 14h10v7H7z"/>'),
    plug: sv('<path d="M9 2v5M15 2v5"/><path d="M6 7h12v4a6 6 0 0 1-12 0z"/><path d="M12 17v5"/>'),
    wifi: sv('<path d="M2.5 9a14 14 0 0 1 19 0M5.5 12.5a9.5 9.5 0 0 1 13 0M8.6 16a5 5 0 0 1 6.8 0"/><circle cx="12" cy="19.2" r="1.2" fill="currentColor" stroke="none"/>'),
    cert: sv('<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M7 8h6M7 11h4"/><circle cx="16.5" cy="12.5" r="2.5"/><path d="M15 14.5V21l1.5-1 1.5 1v-6.5"/>'),
    battery: sv('<rect x="2.5" y="7" width="17" height="10" rx="1.5"/><path d="M21.5 10.5v3M5.5 10v4M8.5 10v4M11.5 10v4"/>'),
    apps: sv('<rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><rect x="14" y="14" width="6" height="6" rx="1"/>'),
    target: sv('<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/>'),
    lock: sv('<rect x="5" y="11" width="14" height="10" rx="1.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>'),
    open: sv('<path d="M12 15V3m0 0L7 8m5-5 5 5M4 21h16"/>'),
    export: sv('<path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>'),
    book: sv('<path d="M4 5.5A1.5 1.5 0 0 1 5.5 4H11v16H5.5A1.5 1.5 0 0 1 4 18.5zM20 5.5A1.5 1.5 0 0 0 18.5 4H13v16h5.5a1.5 1.5 0 0 0 1.5-1.5z"/>'),
    bolt: sv('<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>'),
    copy: sv('<rect x="8" y="8" width="12" height="12" rx="1.5"/><path d="M16 8V5.5A1.5 1.5 0 0 0 14.5 4h-9A1.5 1.5 0 0 0 4 5.5v9A1.5 1.5 0 0 0 5.5 16H8"/>'),
    okc: sv('<circle cx="12" cy="12" r="9"/><path d="M8 12.5l2.5 2.5L16 9.5"/>'),
    xc: sv('<circle cx="12" cy="12" r="9"/><path d="M9 9l6 6M15 9l-6 6"/>'),
    swap: sv('<path d="M7 7h12l-3-3M17 17H5l3 3"/>'),
    gauge: sv('<path d="M4 17a8 8 0 1 1 16 0"/><path d="M12 17l4.5-5"/><circle cx="12" cy="17" r="1.4" fill="currentColor" stroke="none"/>'),
    globe: sv('<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.2 3 14.8 0 18M12 3c-3 3.2-3 14.8 0 18"/>'),
    aim: sv('<circle cx="11" cy="11" r="6"/><path d="M11 3v3M11 16v3M3 11h3M16 11h3M15.5 15.5 21 21"/>'),
    layers: sv('<path d="M12 3 3 8l9 5 9-5z"/><path d="M3 13l9 5 9-5"/>'),
    nic: sv('<rect x="3" y="7" width="18" height="10" rx="1.5"/><path d="M7 11v2M10 11v2M13 11v2M16 11v2"/>'),
    sliders: sv('<path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1"/><circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="18" r="2"/>'),
    wrench: sv('<path d="M15 4a5 5 0 0 0-4.6 6.9L4 17.3V20h2.7l6.4-6.4A5 5 0 0 0 20 9l-3 3-3-1-1-3z"/>'),
    power: sv('<path d="M12 3v8M7 6.3a8 8 0 1 0 10 0"/>'),
    pulse: sv('<path d="M3 12h4l2-6 4 12 2-6h6"/>'),
    key: sv('<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3M13.5 9.5l2 2"/>'),
    trend: sv('<path d="M3 17l6-6 4 4 8-8M15 7h6v6"/>'),
    bulb: sv('<path d="M9 18h6M10 21h4M12 3a6 6 0 0 0-4 10.5c.7.7 1 1.5 1 2.5h6c0-1 .3-1.8 1-2.5A6 6 0 0 0 12 3z"/>'),
    eye: sv('<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>'),
    palette: sv('<path d="M12 3a9 9 0 0 0 0 18c1.2 0 2-.8 2-1.9 0-.5-.2-1-.5-1.3-.3-.4-.5-.8-.5-1.3 0-1 .8-1.9 1.9-1.9H17a4 4 0 0 0 4-4C21 6.5 17 3 12 3z"/>' +
      '<g fill="currentColor" stroke="none"><circle cx="7.5" cy="11" r="1.2"/><circle cx="10" cy="7" r="1.2"/><circle cx="14.5" cy="7" r="1.2"/><circle cx="17" cy="11" r="1.2"/></g>'),
    nodes:
      '<svg viewBox="0 0 92 26" fill="none" stroke="currentColor" stroke-width="1.2">' +
      '<path d="M46 13 62 4M46 13 70 15M46 13 58 23M46 13 30 6M46 13 26 19M62 4 84 7M70 15 84 7M70 15 86 20" opacity=".7"/>' +
      '<g fill="currentColor" stroke="none"><circle cx="46" cy="13" r="4.2"/><circle cx="62" cy="4" r="2.2"/><circle cx="70" cy="15" r="2.6"/>' +
      '<circle cx="84" cy="7" r="2.2"/><circle cx="86" cy="20" r="2"/><circle cx="58" cy="23" r="2"/></g>' +
      '<circle cx="30" cy="6" r="2.2"/><circle cx="26" cy="19" r="2.2"/></svg>',
    radarBig:
      '<svg class="radar" viewBox="0 0 100 100" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">' +
      '<circle cx="50" cy="50" r="46" opacity=".5"/><circle cx="50" cy="50" r="31" opacity=".4"/><circle cx="50" cy="50" r="16" opacity=".35"/>' +
      '<path d="M50 4v92M4 50h92" opacity=".25"/>' +
      '<g class="sweep"><path d="M50 50 L50 4 A46 46 0 0 1 82.5 17.5 Z" fill="currentColor" fill-opacity=".18" stroke="none"/><path d="M50 50 L50 4"/></g>' +
      '<circle cx="68" cy="34" r="2.5" fill="currentColor" stroke="none"/></svg>',
  };

  /* --------- module catalogue (mirrors itriage-core::registry) ------ *
   * Drives the browser preview and the very first paint. In the Tauri app
   * the list then comes live from Rust (with OS-specific descriptions and
   * the site policy's and remote-safe mode's locks). */
  const mod = (id, title, category, description, extra) =>
    Object.assign(
      { id, title, category, description, mutating: false, requires_admin: false, platforms: ["windows", "linux"], disruptive: false, takes_target: false },
      extra || {}
    );
  const WIN = { platforms: ["windows"] };
  const CHANGE = (warning, extra) => Object.assign({ mutating: true, warning }, extra || {});
  const ADMIN = { requires_admin: true };
  const DROP = { requires_admin: true, disruptive: true };
  const CATALOGUE = [
    mod("system.info", "System information", "system", "OS, CPU and memory, make and model, serial number, BIOS version, who is signed in, uptime (warns past 7 days) and any pending restart."),
    mod("system.disk", "Disk space & latency", "system", "Free vs. total space per volume (warns under 15% free) and disk latency with queue length (warns at 15 ms)."),
    mod("system.storage", "What's using the space", "system", "The biggest places on the system drive: each profile and its folders, old Windows installations, update downloads, memory dumps, the Recycle Bin, temp folders and the page file. Names folders, not files."),
    mod("system.memory", "Memory usage", "system", "RAM and swap in use. Warns at 80% used, critical at 90% (the site profile can change both)."),
    mod("system.reliability", "Drive health & reliability", "system", "Each drive's health, wear and errors (SMART), and the last 30 days of blue screens, unexpected shutdowns, disk errors and the apps that crash most."),
    mod("system.hardware", "Throttling & hardware errors", "system", "Whether the processor is running below its rated speed (firmware or heat limits), and corrected or fatal hardware errors in the last 30 days (WHEA)."),
    mod("system.startup", "Startup & sign-in speed", "system", "How long the last starts took (warns past 60 s to the desktop), what Windows recorded as slowing them down, and what starts with the PC."),
    mod("system.changes", "Recent changes timeline", "system", "Recent update, installer, driver, service, policy and restart evidence. Correlates timing without claiming causation."),
    mod("proc.top", "Top processes", "processes", "Overall CPU load (warns at 75%), the busiest processes right now, and the biggest memory users. Flags anything pinning a core or holding a quarter of RAM."),
    mod("proc.services", "Services", "processes", "Automatic services that aren't running, with exit codes. Skips trigger-start services that stop by design."),
    mod("net.connectivity", "Network connectivity", "network", "Adapters and addresses, the route in use with its gateway and DNS servers, a timed DNS lookup, an outbound TCP test and the public IP."),
    mod("net.latency", "Latency & packet loss", "network", "Round trip and packet loss to the gateway and the first DNS server over ICMP. Warns at 20 ms or 1% loss to the gateway."),
    mod("net.proxy", "Proxy settings", "network", "The machine-wide WinHTTP proxy, and the signed-in user's proxy, PAC script or auto-detect setting."),
    mod("net.target", "Destination test", "network", "DNS, a TCP connect on each port, the route the PC picks, and ping, for one host you type in (ports default to 443, 80, 445, 3389).", { takes_target: true }),
    mod("net.applications", "Application connections", "network", "Profile-defined application URLs: DNS, direct route, TCP, proxy context, validated TLS and expected HTTP status."),
    mod("net.wifi-auth", "Wi-Fi roaming & network authentication", "network", "Recent Wi-Fi associations, disconnects, 802.1X and certificate-validation events, including wired authentication."),
    mod("net.wired-auth", "Wired 802.1X & NAC", "network", "The wired 802.1X service, the last day's authentications and failures with their reasons, each wired port's state, and an address in one of the site's NAC quarantine subnets.", WIN),
    mod("eventlog.errors", "Recent errors", "eventlog", "Critical and error events from the System and Application logs in the last 24 hours, grouped by source and event ID."),
    mod("desk.time", "Clock & time sync", "workstation", "Clock offset against the time server, where the time comes from, and the time zone. Domain sign-in fails past 5 minutes of drift."),
    mod("desk.domain", "Domain & Group Policy", "workstation", "Domain membership, whether a domain controller or cached credentials signed you in, the AD site, and when Group Policy last applied. On Linux: the realm, SSSD online or offline, the machine account and keytab, and sssd.conf's permissions."),
    mod("desk.logon", "Sign-in speed (Group Policy)", "workstation", "How long the last sign-in spent loading the profile and applying Group Policy, which policy step took the time or failed, and lost contact with the domain controller during policy processing.", WIN),
    mod("desk.profile", "User profile & FSLogix", "workstation", "Whether the signed-in person got a temporary profile, profiles Windows set aside (.bak), the last 7 days of profile load failures and the program that held a profile's registry file, and FSLogix: the container's status for this sign-in, its free space and FSLogix's own errors.", WIN),
    mod("desk.account", "Sign-in & account lockouts", "workstation", "Whether the signed-in account is locked, disabled or about to need a new password, mapped drives, and what on this PC keeps locking it: saved credentials, stale sessions, services, scheduled tasks and failed sign-ins."),
    mod("desk.identity", "Entra, Kerberos & SSO sign-in", "workstation", "Device join and authentication, Windows Hello, signed-in-user PRT/WAM status, and the Kerberos tickets: TGT, RC4 tickets, the KDC, and servers that rejected a ticket. Reads no tokens."),
    mod("desk.printers", "Printers & print queue", "workstation", "Print Spooler state, every printer's status, stuck jobs, the default printer, label printers, and Point and Print: who may install drivers, the approved print servers, and drivers protected print mode won't load."),
    mod("desk.m365", "Outlook, Teams & OneDrive", "workstation", "Outlook data files against their size limit, the Microsoft 365 Apps version and update channel, Desktop and Documents in OneDrive without OneDrive running, the Teams cache, and Entra sign-in broker errors.", WIN),
    mod("desk.intune", "Intune enrollment & apps", "workstation", "Whether this PC is enrolled in Intune, when it last synced and whether that worked, the week's MDM errors, the Intune Management Extension, and Win32 apps that failed to install, with a Sync with Intune fix.", WIN),
    mod("desk.browser", "Edge IE mode site list", "workstation", "Whether Edge's Internet Explorer mode is set up, whether its Enterprise Mode Site List can be fetched and read, and which of the site's application URLs (and the target) open in IE mode.", WIN),
    mod("desk.devices", "Devices & peripherals", "workstation", "Devices with driver problems (the Code 43s), microphones, cameras and card readers, devices the site profile requires, and USB power saving (selective suspend) that makes idle scanners drop out."),
    mod("desk.wifi", "Wi-Fi & VPN", "workstation", "The connected Wi-Fi network, signal strength (warns at 70%), security (802.1X or not), radio and link rate, and VPN client and tunnel evidence."),
    mod("desk.certs", "Machine certificates", "workstation", "Computer certificates (used for 802.1X Wi-Fi and VPN), when they expire (warns 14 days out), and whether their revocation lists are reachable and current.", WIN),
    mod("desk.battery", "Battery health", "workstation", "Charge, power source, and battery wear (capacity left vs. design, cycle count). Flags batteries under 80%."),
    mod("sec.posture", "Security posture", "security", "Disk encryption, antivirus and how old its definitions are, the firewall, Secure Boot, the TPM, and who is an administrator of this PC."),
    mod("sec.blocks", "Policy blocks", "security", "Which security rule stopped a program, plugin or save in the last 7 days: Defender ASR rules, Controlled folder access, antivirus detections, AppLocker and App Control (WDAC)."),
    mod("sec.signdrop", "SignDrop exposure", "security", "Whether this PC is in scope for SignDrop, the unpatched Windows CLFS privilege escalation (standard user to SYSTEM) published in November 2026: CLFS logfile authentication's mode, the Windows build against any Microsoft fix, and whether Defender, the public code's route, is running.", WIN),
    mod("sec.signdrop-hunt", "SignDrop hunt", "security", "Signs SignDrop was used here: the DLL it writes to the ink folder, its working folders, SYSTEM consoles in a signed-in session, and the Sysmon, Security and Defender events the chain leaves. Sees more as administrator and with Sysmon installed.", WIN),
    mod("site.apps", "Required & clinical apps", "site", "Apps the site profile requires (with minimum versions), plus which clinical clients are installed: Citrix, Imprivata, Epic, Dragon, VPN, EDR."),
    mod("site.checks", "Site services & endpoints", "site", "Services the site profile requires are running, and the servers it lists (EHR, file, print, license) answer, with connect times."),
    mod("site.rules", "Site custom checks", "site", "The site profile's own read-only checks ([[check]]): registry values, files, services, programs, and events or journal entries, each with what it should be."),
    mod("fix.dns", "Flush & re-register DNS", "repair", "Flushes the DNS resolver cache (ipconfig /flushdns) and re-registers this PC's DNS records (ipconfig /registerdns).",
      CHANGE("Clears cached DNS lookups, so the next few page loads may be a little slower.")),
    mod("fix.netcache", "Purge ARP & NetBIOS caches", "repair", "Purges the ARP cache (netsh interface ip delete arpcache) and the NetBIOS name cache (nbtstat -R / -RR).",
      CHANGE("Forgets every cached neighbour address; connections pause for a moment while they're looked up again.", DROP)),
    mod("fix.tcp", "TCP autotuning & NIC power", "repair", "Sets TCP receive autotuning back to normal and turns off the adapters' sleep settings (DeviceSleepOnDisconnect, SelectiveSuspend).",
      CHANGE("Changes TCP and adapter power settings. The adapter settings apply the next time each adapter restarts.", Object.assign({}, DROP, WIN))),
    mod("fix.netstack", "Reset network stack", "repair", "Resets the Winsock catalog and the TCP/IP stack (IPv4 and IPv6). Applies after a restart. Refused when any address is static.",
      CHANGE("Resets Winsock and TCP/IP to defaults. Static IP settings would be lost (ITriage refuses if it finds any), and a restart is needed.", Object.assign({}, DROP, WIN))),
    mod("fix.adapters", "Restart adapters & renew DHCP", "repair", "Restarts every physical network adapter that's up, waits for each to come back, then renews DHCP (ipconfig /release, /renew).",
      CHANGE("Every network connection drops for up to a minute. A remote session will disconnect and should reconnect on its own.", DROP)),
    mod("fix.temp", "Clear temp files", "fixes", "Deletes temp files older than a day from every user profile and C:\\Windows\\Temp (only your own without admin). Skips files in use.",
      CHANGE("Permanently deletes temp files older than a day. Files in use are skipped.")),
    mod("fix.recycle", "Empty Recycle Bin", "fixes", "Permanently deletes what's in the Recycle Bin (the Trash on Linux) for the account ITriage runs as.",
      CHANGE("Permanently deletes files the user may still expect to recover. Ask them first.")),
    mod("fix.repair", "Clean up & check system files", "fixes", "DISM component-store cleanup, then System File Checker (sfc /scannow). Takes 15–45 minutes; use when corruption is suspected or space is critical.",
      CHANGE("Runs DISM and SFC, which take 15–45 minutes and keep the disk busy. Don't restart until they finish.", Object.assign({}, ADMIN, WIN))),
    mod("fix.optimize", "Optimize system drive", "fixes", "Optimises the system drive: TRIM on an SSD, defragmentation on a hard disk (defrag /O).",
      CHANGE("Keeps the disk busy for a few minutes (longer on a hard disk).", ADMIN)),
    mod("fix.gpupdate", "Refresh Group Policy", "fixes", "Reapplies computer and user Group Policy (gpupdate /force).",
      CHANGE("Reapplies every policy. Network and proxy policies can blip connections while they apply.", Object.assign({ disruptive: true }, WIN))),
    mod("fix.sccm", "Run Configuration Manager actions", "fixes", "Triggers the SCCM/MECM client's machine policy, application deployment and hardware inventory cycles, if the client is installed.",
      CHANGE("Asks the Configuration Manager client to fetch policy and evaluate deployments now; software it's told to install may start installing.", Object.assign({}, DROP, WIN))),
    mod("update.scan", "Available updates", "updates", "Pending Windows Update patches and drivers, winget app upgrades, restart state, the current BIOS and the OEM driver/BIOS tool. Installs nothing."),
    mod("update.history", "Why updates fail", "updates", "Windows Update installs that failed in the last 90 days: which update, how many times, the last error code and what Microsoft says causes it, and whether it has installed since. Reads the update history; contacts nothing.", WIN),
    mod("update.apply", "Install OS & app updates", "updates", "Installs pending Windows Update patches (security & quality) and upgrades winget apps. Optional/preview updates are skipped.",
      CHANGE("Installs every pending Windows update and app upgrade. This can take 30+ minutes, apps being upgraded may close, and a restart is usually needed afterwards.", ADMIN)),
    mod("update.firmware", "Install drivers & firmware", "updates", "Drivers, BIOS and firmware through the manufacturer's tool (Dell, HP, Lenovo), and Windows Update drivers. Won't run on battery.",
      CHANGE("May flash BIOS/firmware. Keep laptops on AC power and don't power off until it finishes. A restart is usually needed; BitLocker may ask for its recovery key if it isn't suspended first.", ADMIN)),
    mod("fix.restart", "Restart the PC", "fixes", "Restarts in 60 seconds, warning the signed-in user to save their work. Runs last in a sequence; Cancel restart stops it.",
      CHANGE("The PC restarts one minute after this runs. Unsaved work is lost if the user doesn't save it.", DROP)),
  ];

  /** Ready-made selections (mirrors itriage-core::module::PRESETS). */
  const PRESET_CATALOGUE = [
    { id: "triage", title: "Slowness triage", script: "Invoke-NetTriage",
      description: "System baseline, performance, network, latency, proxy, Wi-Fi and VPN, wired 802.1X and NAC, the site's servers, and a destination if you give one. Changes nothing.",
      modules: ["system.info", "system.disk", "system.memory", "proc.top", "net.connectivity", "net.latency", "net.proxy", "net.target", "desk.wifi", "net.wired-auth", "site.checks"] },
    { id: "tuneup", title: "Tune-up", script: "Invoke-EndpointTuneUp",
      description: "DNS, address caches, TCP and adapter power, network stack and adapters, temp files, drive optimisation, Group Policy and Configuration Manager. Recycle Bin, system file repair and restart stay opt-in.",
      modules: ["fix.dns", "fix.netcache", "fix.tcp", "fix.netstack", "fix.adapters", "fix.temp", "fix.optimize", "fix.gpupdate", "fix.sccm"] },
    { id: "updates", title: "Drivers & firmware", script: "Invoke-UpdateSystem",
      description: "Identity and BIOS, what's pending, then drivers, BIOS and firmware through the manufacturer's tool and Windows Update.",
      modules: ["system.info", "update.scan", "update.firmware"] },
    { id: "lockout", title: "Account lockout", script: "",
      description: "Why an account keeps locking or can't sign in: its state on the domain controller, what on this PC still holds an old password, the domain connection, the clock and the network. Changes nothing.",
      modules: ["desk.account", "desk.domain", "desk.time", "net.connectivity"] },
    { id: "health", title: "Health check", script: "",
      description: "Is this PC sound: drive health and crashes, throttling and hardware errors, free space, security posture, battery wear, what's waiting to be installed and updates that keep failing. Changes nothing.",
      modules: ["system.info", "system.disk", "system.reliability", "system.hardware", "system.startup", "sec.posture", "desk.battery", "update.scan", "update.history"] },
  ];

  const CAT_ORDER = ["system", "processes", "network", "eventlog", "workstation", "security", "site", "repair", "fixes", "updates"];
  const CAT_LABEL = {
    system: "System",
    processes: "Processes & services",
    network: "Network",
    eventlog: "Event log",
    workstation: "Workstation",
    security: "Security",
    site: "Site & clinical",
    repair: "Network repair",
    fixes: "Cleanup & maintenance",
    updates: "Updates",
  };
  /** Short HUD codes shown next to each module title. */
  const CODES = {
    "system.info": "SYS-INF", "system.disk": "DSK-LAT", "system.memory": "MEM-USE",
    "proc.top": "PROC-TOP", "proc.services": "SVC-HLT", "net.connectivity": "NET-CON",
    "net.latency": "NET-LAT", "net.proxy": "NET-PRX", "net.target": "NET-DST",
    "eventlog.errors": "EVT-ERR", "desk.time": "CLK-SYN", "desk.domain": "DOM-GPO",
    "desk.printers": "PRN-QUE", "desk.devices": "DEV-MGR", "desk.wifi": "WLAN-VPN",
    "desk.certs": "CRT-EXP", "desk.battery": "BAT-HLT", "site.apps": "APP-REQ",
    "site.checks": "SITE-CHK", "fix.dns": "FIX-DNS", "fix.netcache": "FIX-ARP", "fix.tcp": "FIX-TCP",
    "fix.netstack": "FIX-STK", "fix.adapters": "FIX-NIC", "fix.temp": "FIX-TMP", "fix.recycle": "FIX-BIN",
    "fix.repair": "FIX-SFC", "fix.optimize": "FIX-OPT", "fix.gpupdate": "FIX-GPO", "fix.sccm": "FIX-CCM",
    "update.scan": "UPD-SCN", "update.apply": "UPD-INS", "update.firmware": "UPD-FRM", "fix.restart": "SYS-RST",
    "system.reliability": "DRV-HLT", "desk.account": "ACC-LCK", "sec.posture": "SEC-PST",
    "system.changes": "CHG-LOG", "net.applications": "APP-CON", "net.wifi-auth": "NET-AUT", "desk.identity": "ID-SSO",
    "system.storage": "DSK-USE", "system.startup": "SYS-BOOT",
    "sec.blocks": "SEC-BLK", "desk.logon": "LOG-GPO", "system.hardware": "HW-THR",
    "sec.signdrop": "SEC-SDX", "sec.signdrop-hunt": "SEC-SDH",
    "desk.m365": "M365-APP", "desk.browser": "EDGE-IEM", "net.wired-auth": "NAC-8021X",
    "site.rules": "SITE-RUL", "desk.profile": "USR-PRF", "desk.intune": "MDM-SYN", "update.history": "UPD-ERR",
  };
  /** Cards with a live mini-chart fed by the telemetry sampler. */
  const LIVE_GLYPH = { "system.info": "cpu", "system.disk": "disk", "system.memory": "mem", "proc.top": "cores" };
  const STATIC_GLYPH = {
    "net.connectivity": I.nodes, "net.latency": I.gauge, "net.proxy": I.globe, "net.target": I.aim,
    "proc.services": I.rack, "eventlog.errors": I.alert,
    "desk.time": I.clock, "desk.domain": I.domain, "desk.printers": I.printer, "desk.devices": I.plug,
    "desk.wifi": I.wifi, "desk.certs": I.cert, "desk.battery": I.battery,
    "site.apps": I.apps, "site.checks": I.target,
    "fix.dns": I.refresh, "fix.netcache": I.swap, "fix.tcp": I.sliders, "fix.netstack": I.layers, "fix.adapters": I.nic,
    "fix.temp": I.trash, "fix.recycle": I.trash, "fix.repair": I.wrench, "fix.optimize": I.bolt,
    "fix.gpupdate": I.domain, "fix.sccm": I.apps, "fix.restart": I.power,
    "update.scan": I.radar, "update.apply": I.download, "update.firmware": I.chip,
    "system.reliability": I.pulse, "desk.account": I.key, "sec.posture": I.shield,
    "system.changes": I.trend, "net.applications": I.globe, "net.wifi-auth": I.wifi, "desk.identity": I.key,
    "system.storage": I.layers, "system.startup": I.power,
    "sec.blocks": I.shield, "desk.logon": I.domain, "system.hardware": I.chip,
    "sec.signdrop": I.shield, "sec.signdrop-hunt": I.radar,
    "desk.m365": I.apps, "desk.browser": I.globe, "net.wired-auth": I.nic,
    "site.rules": I.okc, "desk.profile": I.layers, "desk.intune": I.refresh, "update.history": I.alert,
  };

  /** One-click fixes (mirrors itriage-core::actions::FIXES). */
  const FIX_CATALOGUE = [
    { id: "restart-spooler", label: "Restart Print Spooler", requires_admin: true, disruptive: false,
      description: "Restarts the print service (Print Spooler or CUPS). A job that is printing right now starts over." },
    { id: "clear-print-queue", label: "Clear print queue", requires_admin: true, disruptive: false,
      description: "Stops the print service, deletes every waiting print job, and starts it again. People will need to print those documents again." },
    { id: "resync-time", label: "Resync clock", requires_admin: true, disruptive: false,
      description: "Tells the time service to synchronise with its time source now." },
    { id: "gpupdate", label: "Refresh Group Policy", requires_admin: false, disruptive: true,
      description: "Runs gpupdate /force to reapply computer and user policy. It can take a minute, and network policies can blip connections." },
    { id: "start-service", label: "Start service", requires_admin: true, disruptive: false, description: "Starts the stopped service." },
    { id: "flush-dns", label: "Flush DNS cache", requires_admin: false, disruptive: false,
      description: "Clears cached DNS lookups so names are looked up fresh." },
    { id: "restart-computer", label: "Restart in 60 s", requires_admin: false, disruptive: true,
      description: "Restarts this PC in 60 seconds. The signed-in user is warned to save their work, and Cancel restart stops it." },
    { id: "cancel-restart", label: "Cancel restart", requires_admin: false, disruptive: false, description: "Cancels a scheduled restart." },
    { id: "install-oem-tool", label: "Install the OEM tool", requires_admin: true, disruptive: false, technician_only: true,
      description: "Installs the manufacturer's driver and BIOS tool with winget, so driver and firmware updates can go through it." },
    { id: "install-update", label: "Install this update", requires_admin: true, disruptive: false, technician_only: true,
      description: "Downloads and installs this one update from Windows Update. A restart may be needed afterwards." },
    { id: "clear-saved-credentials", label: "Remove saved credentials", requires_admin: false, disruptive: false,
      description: "Removes the credentials saved in Credential Manager under the signed-in account's name (file servers, Remote Desktop hosts, Office sign-ins). Windows asks for the password the next time each is used. Other accounts' saved credentials are left alone." },
    { id: "logoff-session", label: "Sign out the session", requires_admin: true, disruptive: false, technician_only: true,
      description: "Signs out this person's disconnected session on this PC. Programs still open in it are closed, and unsaved work in it is lost." },
    { id: "unlock-account", label: "Unlock the account", requires_admin: true, disruptive: false, technician_only: true,
      description: "Clears the account's lockout. It needs an account that's allowed to unlock users. If something is still using the old password, the account locks again." },
    { id: "purge-kerberos-tickets", label: "Clear Kerberos tickets", requires_admin: false, disruptive: false,
      description: "Removes the Kerberos tickets cached for this sign-in (klist purge). Windows gets new ones the next time each file share, intranet site or app is opened; nothing else changes. It acts on the account ITriage runs as, so run ITriage as the signed-in user, not elevated." },
    { id: "clear-teams-cache", label: "Clear Teams cache", requires_admin: false, disruptive: false,
      description: "Empties new Teams' cache folder for the signed-in person, as Microsoft's article on Teams that won't start or sign in describes. Teams has to be quit first; it rebuilds the cache when it next starts. It also deletes Teams' diagnostic logs, so don't use it for missing messages." },
    { id: "sync-intune", label: "Sync with Intune", requires_admin: true, disruptive: false,
      description: "Starts an Intune (MDM) sync through Windows' MDM session API, then restarts the Intune Management Extension service, which checks in for Win32 apps and scripts as it starts. If an app is installing right now, let it finish first." },
    { id: "keep-usb-awake", label: "Keep USB devices awake", requires_admin: true, disruptive: false, technician_only: true,
      description: "Turns USB selective suspend off in the active power plan, plugged in and on battery, so Windows stops powering down idle USB devices such as scanners and badge readers. It costs some battery. The old settings are saved first; Restore USB power puts them back. Only offered when the site profile's fixes list names it." },
    { id: "restore-usb-power", label: "Restore USB power", requires_admin: true, disruptive: false, technician_only: true,
      description: "Puts USB selective suspend back the way it was in the power plan before Keep USB devices awake changed it." },
    { id: "revert-tuneup", label: "Revert tune-up", requires_admin: true, disruptive: true, technician_only: true,
      description: "Puts TCP receive autotuning and the adapters' sleep settings back to what they were before TCP autotuning & NIC power last changed them. Adapter settings apply the next time each adapter restarts." },
  ];

  /** Self-service: the checks it runs, in plain words. */
  const SS_TITLES = {
    "system.info": "This computer", "system.disk": "Storage space", "system.memory": "Memory",
    "net.connectivity": "Internet & network", "net.latency": "Network speed", "desk.time": "Clock", "desk.domain": "Sign-in & policies",
    "desk.printers": "Printers", "desk.devices": "Devices", "desk.wifi": "Wi-Fi & VPN",
    "desk.battery": "Battery", "site.apps": "Required apps", "site.checks": "Work systems",
    "desk.account": "Your account", "system.reliability": "Drive & crashes",
  };
  const SOURCE = {
    managed: ["MANAGED", "Machine-wide, set by IT"],
    env: ["TEST", "From ITRIAGE_PROFILE (testing)"],
    user: ["PERSONAL", "This user's own profile"],
    "built-in": ["DEFAULT", "Built-in default (no profile file found)"],
  };
  const RANK = { ok: 0, info: 1, warning: 2, critical: 3 };
  /** Severity in words, for screen readers and anyone who can't tell the colours apart. */
  const SEV_WORD = { ok: "OK", info: "information", warning: "warning", critical: "critical" };

  /* --------------------- sample data for the preview ---------------- */
  const ADMIN_REQUIRED =
    'Administrator rights required. Use "Relaunch as admin" in the header (or right-click ITriage → Run as administrator).';
  const REMOTE_SAFE_REASON =
    "Remote-safe mode is on: this could drop the remote session or restart the PC. Switch remote-safe off to run it.";
  const MOCK_HOST = {
    hostname: "WS-FLINT-07",
    os: "Windows 11 Pro 24H2",
    platform: "windows",
    elevated: false,
    can_relaunch_elevated: true,
    elevation_note: "Install modules need administrator rights. Use Relaunch as admin.",
  };
  const MOCK_FIXES = ["restart-spooler", "clear-print-queue", "resync-time", "gpupdate", "flush-dns", "start-service:Spooler", "start-service:W32Time",
    "restart-computer", "cancel-restart", "install-oem-tool", "install-update",
    "clear-saved-credentials", "logoff-session:3", "unlock-account:CORP\\jparker", "revert-tuneup", "clear-teams-cache", "sync-intune", "keep-usb-awake"];
  const MOCK_PROFILE = {
    source: "managed",
    path: "C:\\ProgramData\\itriage\\profile.toml",
    error: null,
    name: "Clinical workstation (example)",
    description: "Shared nursing-unit PC: badge-tap sign-in, virtual desktop, label printer",
    policy: { allow_changes: true, allow_installs: true, fixes: MOCK_FIXES, start_in: "technician", technician_view: true, remote_safe: false },
    requirements: 8,
    kb_rules: 3,
    ui: { theme: null },
  };
  const A = (id, target, label) => {
    const spec = FIX_CATALOGUE.find((f) => f.id === id);
    const named = { "start-service": "Start ", "unlock-account": "Unlock ", "logoff-session": "Sign out session " }[id];
    const a = { id, label: label || (named && target ? named + target : spec.label), requires_admin: spec.requires_admin };
    if (target) a.target = target;
    return a;
  };
  const K = (title, url) => ({ title, url });
  const M = (value, unit, worse) => ({ value, unit, higher_is_worse: worse !== false });
  const F = (label, value, severity, detail, extra) => {
    const f = { label, value, severity: severity || "info" };
    if (detail) f.detail = detail;
    return Object.assign(f, extra || {});
  };
  const R = (module_id, title, category, summary, duration_ms, findings, extra) =>
    Object.assign({ module_id, title, category, findings, summary, error: null, duration_ms }, extra || {});
  const KB_QUEUE = K("Clear a stuck print queue", "https://kb.example.org/printing/stuck-queue");
  const KB_TIME = K("Clock drift and sign-in failures", "https://kb.example.org/windows/time-sync");
  const KB_WIFI = K("Report a Wi-Fi dead spot", "https://kb.example.org/network/wifi-coverage");
  const CU_TITLE = "2026-11 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems";
  const NET_TITLE = "2026-11 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 24H2";
  const DEF_TITLE = "Security Intelligence Update for Microsoft Defender Antivirus";
  const DRV_TITLE = "Intel Corporation - Net - 23.80.0.6";
  const UID = { cu: "8c1e5a71-2f0b-4b7e-9d0a-3c5f6e7a8b91", net: "1f4d2c3b-6a7e-4f80-8b9c-0d1e2f3a4b5c", def: "e2b9c4d1-7f3a-4e6b-a5c8-9d0f1e2a3b4c", drv: "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d" };
  const RESTART_MSG = "IT maintenance is complete. This PC will restart in 1 minute - please save your work.";
  const MOCK_RESULTS = {
    "system.changes": R("system.changes", "Recent changes timeline", "system", "41 change event(s) in the last 7 days", 310, [
      F("2026-11-10T16:55:12Z · Group Policy", "User policy applied at sign-in in 4 s", "info", "Microsoft-Windows-GroupPolicy/Operational · Microsoft-Windows-GroupPolicy event 8001"),
      F("2026-11-10T16:52:04Z · Driver or device", "Driver installed: Intel(R) Wi-Fi 6E AX211 160MHz 23.60.1.2", "info", "System · Microsoft-Windows-UserPnp event 20001 · DriverName: oem42.inf · DriverVersion: 23.60.1.2 · InstallStatus: 0x0"),
      F("2026-11-10T16:40:31Z · Restart", "Restart started by MoUsoCoreWorker.exe for NT AUTHORITY\\SYSTEM: Operating System: Service pack (Planned)", "info", "System · User32 event 1074"),
      F("2026-11-10T16:21:08Z · Windows update", "31 events until 2026-11-10T16:38:50Z: Package KB5046617: Installed; Package KB5046696: Installed; Installed: " + CU_TITLE + " (KB5046617); and 28 more", "info", "Setup · Events of one kind close together, shown as one row."),
      F("2026-11-08T13:05:44Z · Application installer", "Installed Cisco Secure Client - AnyConnect VPN 5.1.6.103", "info", "Application · MsiInstaller event 1033 · 1: Cisco Secure Client - AnyConnect VPN · 2: 5.1.6.103 · 4: 0"),
      F("2026-11-06T09:14:02Z · Service configuration", "Service Windows Search: start type changed from auto start to disabled", "info", "System · Service Control Manager event 7040"),
      F("Timeline coverage", "The last seven days, and the most recent 32 to 64 events of each kind; log retention and permissions can leave gaps. An installer event is evidence of activity, not proof an upgrade succeeded."),
      F("Interpretation", "A nearby change is a possible temporal link. Confirm the failure's onset and the affected component before deciding it caused the problem."),
    ]),
    "net.applications": R("net.applications", "Application connections", "network", "1 application (sample)", 15, [F("Clinical portal · DNS", "1 address", "ok"),F("Clinical portal · HTTP", "HTTP 401 · first response 142 ms", "ok", "Expected [200, 401]. Authentication response is expected for an unauthenticated health probe."),F("Clinical portal · TLS", "Certificate chain and host name accepted", "ok")]),
    "net.wired-auth": R("net.wired-auth", "Wired 802.1X & NAC", "network", "Wired 802.1X: authenticated as host/WS-07.corp.example.org 12m ago, after 2 failures in 24 h", 180, [
      F("Wired AutoConfig service", "running", "ok"),
      F("Wired 802.1X", "authenticated as host/WS-07.corp.example.org 12m ago, after 2 failures in 24 h", "warning",
        "Last failure: 2026-11-10T13:58:02Z UTC, The authenticator is no longer present.", { metric: M(2, "failures") }),
      F("Ethernet: 802.1X", "Authenticated"),
    ]),
    "net.wifi-auth": R("net.wifi-auth", "Wi-Fi roaming & network authentication", "network", "5 recent network-authentication event(s)", 240, [
      F("Wireless session history (collected events)", "2 successful association(s), 1 disconnect(s), 1 failure(s)", "warning", "An association or a disconnect alone does not prove a roam or a fault. Compare access-point identifiers and the problem's time."),
      F("2026-11-10T16:57:09Z · Wi-Fi 8001", "WLAN AutoConfig service has successfully connected to a wireless network.", "info", "Microsoft-Windows-WLAN-AutoConfig/Operational · ConnectionMode: Automatic connection with a profile · ProfileName: CORP · SSID: CORP"),
      F("2026-11-10T16:57:04Z · Wi-Fi 12013", "Wireless 802.1x authentication failed.", "warning", "Microsoft-Windows-WLAN-AutoConfig/Operational · SSID: CORP · ReasonCode: 327685 · EAPReasonCode: 2148074254"),
      F("2026-11-10T16:57:00Z · Wi-Fi 8003", "WLAN AutoConfig service has successfully disconnected from a wireless network.", "info", "Microsoft-Windows-WLAN-AutoConfig/Operational · ProfileName: CORP · SSID: CORP · Reason: The network is disconnected by the driver."),
      F("2026-11-10T14:02:41Z · Wi-Fi 8001", "WLAN AutoConfig service has successfully connected to a wireless network.", "info", "Microsoft-Windows-WLAN-AutoConfig/Operational · ProfileName: CORP · SSID: CORP"),
      F("Collection scope", "Up to 40 recent events per channel from the last 24 hours (certificate events: failures only); only 80 event rows are summarized. Existing logs only. A disabled or inaccessible channel is a gap, not a successful authentication check."),
    ]),
    "desk.identity": R("desk.identity", "Entra, Kerberos & SSO sign-in", "workstation", "Device identity and SSO diagnostic status · Kerberos TGT valid until 22:20 UTC", 10, [
      F("Device join", "Microsoft Entra hybrid joined"),
      F("Entra device authentication", "device is present and enabled", "ok"),
      F("User SSO checks", "not graded in an elevated or different-user context", "info", "Run without elevation as the affected user for PRT/WAM status."),
      F("Kerberos TGT", "valid until 22:20 UTC (another 7h)", "ok", "krbtgt/CORP.EXAMPLE.ORG for jparker@CORP.EXAMPLE.ORG · renewable until 2026-11-19T08:01:11Z UTC"),
      F("Kerberos service tickets", "9 cached", "info", "cifs/fs01.corp.example.org, HTTP/intranet.corp.example.org, LDAP/DC01.corp.example.org, MSSQLSvc/oldsql.corp.example.org:1433"),
      F("Kerberos RC4 tickets", "1 ticket: MSSQLSvc/oldsql.corp.example.org:1433", "warning", "Microsoft is removing RC4 from Kerberos on domain controllers; these services (or their accounts) still only offer it, and will stop working when it goes. Their owners need AES enabled on the service account (msDS-SupportedEncryptionTypes)."),
      F("Kerberos KDC", "DC01.corp.example.org"),
    ]),
    "system.storage": R("system.storage", "What's using the space", "system", "Biggest: C:\\Users\\jparker\\Downloads · 96.4 GB", 14180, [
      F("C:\\ in use", "469.7 GB of 476.9 GB (98%)"),
      F("C:\\Users\\jparker (whole profile)", "241.8 GB · 51% of what's in use"),
      F("C:\\Users\\jparker\\Downloads", "96.4 GB · 21% of what's in use", "warning", "Installers and files saved from the web: the first place to look with the person whose PC it is."),
      F("C:\\Users\\jparker\\AppData\\Local", "58.1 GB · 12% of what's in use"),
      F("C:\\Program Files", "44.0 GB · 9% of what's in use"),
      F("C:\\Windows.old", "27.3 GB · 6% of what's in use", "warning", "The previous Windows installation, kept after an upgrade. Disk Cleanup (Clean up system files → Previous Windows installations) removes it; there's no going back to the old version afterwards."),
      F("C:\\ProgramData", "at least 21.5 GB · 5% of what's in use", "info", "2 folders inside couldn't be read without more rights, so the real figure is higher."),
      F("C:\\hiberfil.sys", "12.7 GB · 3% of what's in use", "info", "Holds memory while the PC hibernates, and is as big as the memory in use. Turning hibernation off (powercfg /h off) removes it, and Fast Startup with it."),
      F("C:\\$Recycle.Bin", "8.9 GB · 2% of what's in use", "warning", "Deleted files that still take space. Empty Recycle Bin (in the Tune-up checks) clears it."),
      F("C:\\Windows\\Temp", "2.2 GB", "info", "Temporary files. Clear temp files (in the Tune-up checks) removes the ones nothing is using."),
      F("Couldn't look inside", "C:\\Users\\asmith", "info", "Run ITriage as administrator to measure other people's profiles and the system folders."),
      F("What this counts", "Folders are added up file by file; profiles appear whole and again by folder, so rows overlap. Links aren't followed, other drives aren't entered, and cloud files that aren't downloaded count as nothing. The Windows folder itself and installed apps' own data aren't broken down."),
    ]),
    "system.startup": R("system.startup", "Startup & sign-in speed", "system", "94.0 s to the desktop · 14 startup apps", 2140, [
      F("Last start", "94.0 s to the desktop · 15d ago · usually 41.0 s", "warning", "Then 38.0 s more until the PC went quiet. The 6 starts before it took 41.0 s (middle value), from 36.0 s to 52.0 s.", { metric: M(94, "s") }),
      F("Slowed startup: Microsoft OneDrive", "Application · 4 times in 30 days · about 12.4 s extra each time", "warning", "Recorded by Windows when something takes longer than it usually does while the PC starts."),
      F("Slowed startup: Windows Search", "Service · 1 time in 30 days · about 3.1 s extra each time", "info", "Recorded by Windows when something takes longer than it usually does while the PC starts."),
      F("Startup apps", "14 start with the PC (3 switched off): Cisco Secure Client, Citrix Workspace, Dell Peripheral Manager, Epic Warp Drive, Imprivata Agent, Microsoft Edge, Microsoft OneDrive, Microsoft Teams, RtkAudUService, SecurityHealth, Spotify, Zoom, and 2 more", "info", "Task Manager → Startup apps switches one off without uninstalling it. Sync clients, chat apps and updaters are the usual ones nobody would miss at sign-in."),
    ]),
    "system.info": R("system.info", "System information", "system", "WS-FLINT-07, up 15d 4h 12m; restart pending", 41, [
      F("Hostname", "WS-FLINT-07"), F("OS", "Windows 11 Pro 24H2 (build 26100.2314)"), F("Kernel", "26100"),
      F("Architecture", "x86_64"), F("CPU", "Intel(R) Core(TM) Ultra 7 165U (14 logical cores)"),
      F("Total memory", "16.0 GB"),
      F("Model", "Dell Inc. Latitude 7450", "info", "Latitude · Notebook"),
      F("Serial number", "7FHXW37"),
      F("BIOS", "1.21.0 · released 2026-05-14", "info", "Dell Inc."),
      F("Motherboard", "Dell Inc. 0K0X5C"),
      F("Signed-in user", "CORP\\jparker"),
      F("Uptime", "15d 4h 12m", "warning", "Up 15.2 days: consider a restart.", { metric: M(15.2, "days") }),
      F("Restart pending", "yes: Windows Update", "warning", null, { action: A("restart-computer") }),
    ]),
    "system.disk": R("system.disk", "Disk space & latency", "system", "Critically low free space · disk latency 23 ms", 1018, [
      F("C:\\", "7.2 GB free of 476.9 GB (98% used) · NTFS", "critical", null, { metric: M(2, "% free", false) }),
      F("D:\\", "812.4 GB free of 1.8 TB (56% used) · NTFS", "ok", null, { metric: M(44, "% free", false) }),
      F("Disk latency", "23.4 ms per transfer · queue 1.8", "warning",
        "Slow storage makes everything feel slow: check for a failing drive, full disk, or heavy background I/O (indexing, scans, updates).", { metric: M(23.4, "ms") }),
    ]),
    "system.memory": R("system.memory", "Memory usage", "system", "62% RAM in use", 6, [
      F("RAM", "9.9 GB used of 16.0 GB (62%), 6.1 GB available", "ok", null, { metric: M(62, "%") }),
      F("Swap / page file", "1.2 GB used of 9.0 GB (13%)", "ok"),
    ]),
    "system.reliability": R("system.reliability", "Drive health & reliability", "system", "Blue screens: 2 · App crashes: 11 crashes and 3 hangs across 3 apps", 3410, [
      F("Drive (PM9A1 NVMe Samsung 512GB)", "healthy · SSD · NVMe · 476.9 GB", "ok"),
      F("Drive counters", "wear, temperature and error counts are only reported to an administrator"),
      F("Blue screens (30 days)", "2 · last 6d ago", "warning", "0x0000009F DRIVER_POWER_STATE_FAILURE ×2 (usually a driver that mishandles sleep)", { metric: M(2, "") }),
      F("Unexpected shutdowns (30 days)", "none", "ok", null, { metric: M(0, "") }),
      F("Disk errors (30 days)", "none logged", "ok", null, { metric: M(0, "") }),
      F("App crashes (30 days)", "11 crashes and 3 hangs across 3 apps", "warning",
        "CDViewer.exe crashed 8×, hung 2×, last 1d ago; OUTLOOK.EXE crashed 2×, hung 1×, last 3d ago; msedge.exe crashed 1×, last 9d ago", { metric: M(14, "") }),
    ]),
    "proc.top": R("proc.top", "Top processes", "processes", "CPU 87% · 214 processes running · 1 using heavy CPU or memory", 1012, [
      F("CPU load", "87%", "warning", "Busiest: MsMpEng (31%), CDViewer (9%), chrome (4%)", { metric: M(87, "%") }),
      F("MsMpEng.exe (pid 2680)", "640.0 MB RAM · 31.2% CPU", "warning"),
      F("CDViewer.exe (pid 8124)", "2.1 GB RAM · 9.4% CPU"),
      F("chrome.exe (pid 4410)", "1.4 GB RAM · 4.1% CPU"),
      F("Teams.exe (pid 9332)", "402.0 MB RAM · 0.9% CPU"),
      F("explorer.exe (pid 5120)", "188.0 MB RAM · 0.2% CPU"),
    ]),
    "proc.services": R("proc.services", "Services", "processes", "187 running · 1 automatic service not running", 96, [
      F("Running services", "187", "ok"),
      F("Windows Defender Firewall (mpssvc)", "stopped · Automatic", "warning"),
      F("Windows Search (WSearch)", "stopped · Automatic (delayed)", "info"),
      F("Stopped by design (skipped)", "41 trigger-start/per-user, 3 self-stopping updaters"),
    ]),
    "net.connectivity": R("net.connectivity", "Network connectivity", "network", "Connectivity OK", 1840, [
      F("Interface Wi-Fi", "10.20.33.118/22, fe80::1a2b:3c4d/64", "info", "Intel(R) Wi-Fi 6E AX211 160MHz"),
      F("Default route", "via 10.20.32.1 on Wi-Fi (from 10.20.33.118)", "ok"),
      F("DNS servers", "10.20.0.53, 10.20.0.54"),
      F("DNS lookup (www.microsoft.com)", "resolved in 23 ms · 4 addresses", "ok", null, { metric: M(23, "ms") }),
      F("DNS server 10.20.0.53", "answers in 11 ms", "ok", null, { metric: M(11, "ms") }),
      F("DNS server 10.20.0.54", "answers in 14 ms", "ok", null, { metric: M(14, "ms") }),
      F("Outbound TCP (8.8.8.8:53)", "connected in 19 ms", "ok", null, { metric: M(19, "ms") }),
      F("Public IP", "203.0.113.47"),
    ]),
    "net.latency": R("net.latency", "Latency & packet loss", "network", "Gateway 38 ms, 0% loss · DNS server 12 ms, 0% loss", 4120, [
      F("Gateway 10.20.32.1 round trip", "avg 38 ms (min 4 ms / max 121 ms)", "warning", null, { metric: M(38, "ms") }),
      F("Gateway 10.20.32.1 packet loss", "0% (4 of 4 replies)", "ok", null, { metric: M(0, "%") }),
      F("DNS server 10.20.0.53 round trip", "avg 12 ms (min 9 ms / max 16 ms)", "ok", null, { metric: M(12, "ms") }),
      F("DNS server 10.20.0.53 packet loss", "0% (4 of 4 replies)", "ok", null, { metric: M(0, "%") }),
    ]),
    "net.proxy": R("net.proxy", "Proxy settings", "network", "User via PAC", 28, [
      F("WinHTTP proxy (machine)", "Direct (no proxy)"),
      F("User proxy (CORP\\jparker)", "PAC: http://pac.example.org/proxy.pac", "info", "auto-detect is also on"),
    ]),
    "eventlog.errors": R("eventlog.errors", "Recent errors", "eventlog", "1 critical, 11 errors in the last 24h (4 sources)", 380, [
      F("Kernel-Power 41 · System", "1× · last 5h ago", "critical",
        "The system has rebooted without cleanly shutting down first. This error could be caused if the system stopped responding, crashed, or lost power unexpectedly."),
      F("Service Control Manager 7031 · System", "2× · last 3h ago", "warning",
        "The Print Spooler service terminated unexpectedly. It has done this 2 time(s). The following corrective action will be taken in 60000 milliseconds: Restart the service."),
      F("Application Error 1000 · Application", "3× · last 47m ago", "warning",
        "Faulting application name: Teams.exe, version: 24295.605.3225.8804, time stamp: 0x6720a1b3 Faulting module name: KERNELBASE.dll, version: 10.0.26100.2314"),
      F("DistributedCOM 10016 · System", "6× · last 12m ago", "info",
        "The application-specific permission settings do not grant Local Activation permission for the COM Server application (known DCOM noise, safe to ignore)"),
    ]),
    "desk.time": R("desk.time", "Clock & time sync", "workstation", "Clock is 41.6 s slow against DC01", 64, [
      F("Time source", "domain hierarchy (signed in via DC01)", "ok"),
      F("Offset vs DC01", "41.6 s slow", "warning", "round trip 3 ms · server stratum 2", { action: A("resync-time"), kb: KB_TIME }),
      F("Time zone", "Eastern Standard Time"),
      F("Windows Time service", "running", "ok"),
    ]),
    "desk.domain": R("desk.domain", "Domain & Group Policy", "workstation", "Joined to CORP.EXAMPLE.ORG · policy applied 3d ago", 22, [
      F("Domain", "CORP.EXAMPLE.ORG", "ok"),
      F("Signed in via", "DC01", "ok"),
      F("AD site", "Main-Campus"),
      F("Group Policy (computer)", "applied 3d ago · 2026-11-03 07:14:02 UTC", "warning", null, { action: A("gpupdate") }),
    ]),
    "desk.account": R("desk.account", "Sign-in & account lockouts", "workstation", "Locked out · 2 possible lockout source(s) on this PC · 1 mapped drive unreachable", 2890, [
      F("Account", "CORP\\jparker · domain account", "info", "Checked on DC01."),
      F("Account status", "locked out", "critical",
        "Unlocking it doesn't stop whatever is using the old password: clear the sources below first, or it locks again. It unlocks by itself 30 minutes after the last wrong password.",
        { action: A("unlock-account", "CORP\\jparker") }),
      F("Password", "expires in 88 days · changed 2 days ago", "ok", null, { metric: M(88, "days", false) }),
      F("Lockout policy", "locks after 5 wrong passwords within 30 minutes; unlocks by itself after 30 minutes"),
      F("Lockout sources on this PC", "2 possible: 2 saved credentials, 1 disconnected session", "warning",
        "Each one can hold the old password and keep trying it. Clear them before unlocking the account, or it locks again."),
      F("Saved credentials", "2 saved under this account", "warning",
        "fs01 (Windows credential, saved 41d ago); TERMSRV/rds-clin01 (app credential, saved 97d ago). Each holds a copy of the password and keeps using it after the password changes.",
        { action: A("clear-saved-credentials") }),
      F("Disconnected session 3", "CORP\\jparker is still signed in", "warning",
        "A session left behind keeps the password it signed in with. After a password change, everything in it that reaches the network uses the old one. Signing it out closes its programs; unsaved work in it is lost.",
        { action: A("logoff-session", "3") }),
      F("Failed sign-ins on this PC (24 h)", "not checked: reading the Security log needs administrator rights"),
      F("Mapped drive H:", "\\\\fs01\\home$\\jparker · fs01 answers", "ok"),
      F("Mapped drive S:", "\\\\scan01\\inbox · can't reach scan01 (10.20.8.31 timed out)", "warning"),
    ]),
    "desk.printers": R("desk.printers", "Printers & print queue", "workstation", "2 printers · 1 needs attention", 48, [
      F("Print Spooler", "running", "ok"),
      F("Ward 4 LaserJet (default)", "in an error state · 3 jobs stuck", "warning", "HP Universal Printing PCL 6 · port IP_10.20.30.40",
        { action: A("clear-print-queue"), kb: KB_QUEUE }),
      F("Specimen labels (label printer)", "ready", "ok", "ZDesigner ZD421-203dpi ZPL · port USB001"),
      F("Default printer", "Ward 4 LaserJet"),
      F("Software printers (PDF, XPS, OneNote, fax)", "3"),
      F("Printer driver installs", "administrators only (Windows' default since 2021)", "info", "Standard users can connect to a shared printer only if its driver is already installed or comes from an approved package server."),
      F("Approved package print servers", "prn01.corp.example.org"),
      F("Print server PRN09.corp.example.org", "not on the approved list", "warning", "Ward 4 LaserJet comes from PRN09.corp.example.org. A standard user connecting to it needs an administrator to install its driver."),
    ]),
    "desk.devices": R("desk.devices", "Devices & peripherals", "workstation", "214 devices · 1 with driver problem", 310, [
      F("USB Composite Device (USB)", "Code 43: stopped after reporting problems (Code 43)", "warning"),
      F("Badge reader", "detected: RFIDeas pcProx USB", "ok"),
      F("Dictation microphone", "detected: Microphone (Nuance PowerMic III)", "ok"),
      F("Microphones", "Microphone (Nuance PowerMic III), Microphone (Realtek(R) Audio)"),
      F("Cameras", "Integrated Webcam"),
      F("Smart card readers", "Microsoft Usbccid Smartcard Reader (WUDF)"),
      F("USB selective suspend", "on plugged in · on on battery", "info", "Windows powers down an idle USB device to save energy. When a scanner or badge reader stops responding after sitting idle and works again once replugged, this is the usual cause; a Record capture marks each drop.",
        { action: A("keep-usb-awake") }),
      F("Badge reader: USB power", "selective suspend on · idle power-down (D3) on", "info", "RFIDeas pcProx USB's own settings, from its driver (Device Parameters)."),
    ]),
    "desk.wifi": R("desk.wifi", "Wi-Fi & VPN", "workstation", "Wi-Fi Clinical-Secure, signal weak · VPN: Client running - tunnel unverified - Zscaler", 35, [
      F("Network", "Clinical-Secure", "ok", "Intel(R) Wi-Fi 6E AX211 160MHz"),
      F("Signal", "34% · weak", "critical", "Weak signal drops remote sessions as the device moves. Note where it happens for the network team.",
        { kb: KB_WIFI, metric: M(34, "%", false) }),
      F("Security", "WPA2-Enterprise · 802.1X", "ok"),
      F("Radio", "Wi-Fi 6 (802.11ax) · channel 149"),
      F("Link rate", "receive 144 Mbps · send 86 Mbps"),
      F("VPN (Cisco Secure Client)", "installed, not connected", "info", "Ethernet 3 · Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter for Windows x64"),
      F("VPN (Zscaler)", "client running, tunnel unverified", "info",
        "The client is running but no tunnel adapter is up: a cloud-proxy client (Zscaler) works this way, a full-tunnel VPN shouldn't."),
    ]),
    "desk.certs": R("desk.certs", "Machine certificates", "workstation", "1 machine certificate expired or expiring within 14 days", 12, [
      F("WS-FLINT-07.corp.example.org", "expires in 9 days · 2026-11-15", "warning", "Issued by Example Issuing CA 2 · has a private key"),
      F("WS-FLINT-07", "valid for 301 more days · 2027-09-03", "ok", "Issued by Example Device CA · has a private key"),
      F("Revocation: WS-FLINT-07.corp.example.org", "CRL current until 2026-11-13 09:00 UTC · chain check: passed", "ok",
        "CRL http://pki.corp.example.org/CertEnroll/Example%20Issuing%20CA%202.crl: fetched; issued 2026-11-10 09:00 UTC, next update 2026-11-13 09:00 UTC · CRL ldap:///CN=Example%20Issuing%20CA%202,CN=PKI01,CN=CDP: LDAP, checked by the chain build only · OCSP http://ocsp.corp.example.org/ocsp: listed, not queried"),
    ]),
    "desk.battery": R("desk.battery", "Battery health", "workstation", "Battery wearing: 76% of design capacity left", 1840, [
      F("Charge", "86% · on AC power", "ok"),
      F("Health (SMP DELL 7FHXW37)", "76% of design · 48.1 of 63.0 Wh", "warning", "Plan a battery replacement; runtime is noticeably shorter than new."),
      F("Charge cycles (SMP DELL 7FHXW37)", "311"),
    ]),
    "system.hardware": R("system.hardware", "Throttling & hardware errors", "system", "1 hardware finding needs attention", 1240, [
      F("Processor clock", "97% of its maximum · processor 12% busy", "ok", null, { metric: M(97, "% of max clock", false) }),
      F("Firmware speed limits (7 days)", "26 reports · limited for 3h 10m in total · last 4h ago", "warning",
        "Windows event 37: the firmware capped the processor's speed, usually for heat or power. It's on mains power and still being limited: check the adapter's wattage against what the laptop needs, and the dock.",
        { metric: M(190, "min") }),
      F("Corrected PCI Express errors", "3 in 30 days · last 6d ago", "info", "A PCI Express link corrected an error. A few are common with link power saving; many point at the device, its slot or the dock.", { metric: M(3, "errors") }),
    ]),
    "desk.logon": R("desk.logon", "Sign-in speed (Group Policy)", "workstation", "Last sign-in: 63.0 s", 380, [
      F("Last sign-in (profile + Group Policy)", "63.0 s · 1h ago", "warning",
        "Profile 8.0 s + Group Policy 55.0 s for CORP\\jparker, started 2026-11-10T15:01:13Z UTC. The desktop (Explorer and startup apps) comes after this and isn't counted.",
        { metric: M(63, "s") }),
      F("User profile load", "8.0 s", "ok", null, { metric: M(8, "s") }),
      F("Policy step: Folder Redirection", "41.0 s · 65% of the sign-in", "warning", null, { metric: M(41, "s") }),
      F("Policy step: Scripts", "5.1 s · 8% of the sign-in", "info", null, { metric: M(5.1, "s") }),
      F("Policy step: Group Policy Drive Maps", "2.0 s · 3% of the sign-in", "info", null, { metric: M(2, "s") }),
      F("Policy step failed: Group Policy Drive Maps", "error 2 · 2.0 s", "critical", "Event 7016 (failed) or 6016 (warning) in the Group Policy log. Run gpresult /h on this PC for that extension's details."),
      F("Group Policy objects", "12 applied · 3 filtered out"),
      F("Computer policy at startup", "12.0 s · 2d ago", "info", null, { metric: M(12, "s") }),
    ]),
    "desk.m365": R("desk.m365", "Outlook, Teams & OneDrive", "workstation", "2 Microsoft 365 findings need attention", 2140, [
      F("Outlook data file: jparker@corp.example.org.ost", "48.6 GB · 97% of the 50.0 GB limit: past Outlook's warning size", "warning",
        "C:\\Users\\jparker\\AppData\\Local\\Microsoft\\Outlook\\jparker@corp.example.org.ost · limit 51200 MB, warning at 48640 MB (Outlook's defaults)", { metric: M(48.6, "GB") }),
      F("Microsoft 365 Apps", "16.0.19127.20264 · Monthly Enterprise Channel · x64"),
      F("OneDrive folder backup", "Desktop, Documents are in OneDrive, but OneDrive isn't running", "warning",
        "Nothing in them is syncing, so it isn't backed up and other devices don't see it. Start OneDrive from the Start menu and sign in. OneDrive folder: C:\\Users\\jparker\\OneDrive - Contoso Health"),
      F("Teams cache", "612 MB", "info", "Clearing it is Microsoft's fix when Teams won't start, sign in or update. It's not for missing messages or chats: it deletes the logs needed to find out why.",
        { action: A("clear-teams-cache"), metric: M(612, "MB") }),
      F("Entra sign-in errors (24 h)", "3 errors · last 2h ago", "info",
        "Most common: 0xCAA2000C The request requires user interaction.. Microsoft-Windows-AAD/Operational, last at 2026-11-10T14:12:40Z UTC. A few a day is normal; many in a row, with Outlook or Teams asking for the password again and again, is the broken sign-in token Microsoft's article covers.",
        { kb: K("Troubleshoot primary refresh token issues (Microsoft)", "https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-primary-refresh-token") }),
    ]),
    "desk.profile": R("desk.profile", "User profile & FSLogix", "workstation", "3 profile findings need attention", 520, [
      F("Signed-in profile", "CORP\\jparker · C:\\Users\\jparker", "ok"),
      F("Profiles set aside (.bak)", "nurse2", "warning",
        "1 profile failed to load and is kept under ProfileList as <SID>.bak. Each account gets a temporary profile until Windows can use its own again: nurse2 (S-1-5-21-1004336348-1177238915-682003330-1104.bak)."),
      F("Temporary-profile sign-ins (7 days)", "twice · last 2d ago", "warning", "Event 1511 for nurse2. Each of those sign-ins lost its changes at sign-out."),
      F("Program holding a profile's registry file", "BackupAgent.exe", "warning",
        "Events 1545/1552, twice in 7 days, last 2d ago: Windows found C:\\Program Files\\Contoso Backup\\BackupAgent.exe open while loading a profile, and the profile couldn't load. Stop that program from opening users' NTUSER.DAT (an exclusion in it, or a fix from its vendor)."),
      F("FSLogix Profile Container", "3.26.826.17182 · on · VHD locations: \\\\fs01\\profiles$"),
      F("FSLogix container for this sign-in", "attached · Profile_jparker.VHDX", "ok", "\\\\fs01\\profiles$\\jparker_S-1-5-21-1004336348-1177238915-682003330-1187\\Profile_jparker.VHDX"),
      F("FSLogix container space", "21.8 GB free of 30.0 GB · 73%", "ok", "Sign-in fails when the container fills up. Raising SizeInMBs extends existing containers at the person's next sign-in; otherwise clear space in the profile.", { metric: M(73, "%", false) }),
    ]),
    "desk.intune": R("desk.intune", "Intune enrollment & apps", "workstation", "1 Intune app failed to install", 410, [
      F("Intune enrollment", "enrolled · jparker@corp.example.org", "ok"),
      F("Last Intune sync", "succeeded 3h ago", "ok", "Intune normally syncs about every 8 hours."),
      F("MDM errors (7 days)", "4 · most often event 404 (3×)", "info",
        "From the DeviceManagement Admin log. Some appear on every managed PC; they matter when they name the policy or app that isn't applying. Newest, event 404 5h ago: MDM ConfigurationManager: Command failure status. Configuration Source ID: (C2F3...), Enrollment Name: (MDMDeviceWithAAD), Provider Name: (Policy), Command Type: (Add: from Replace or Add), CSP URI: (./Device/Vendor/MSFT/Policy/Config/Experience/AllowCortana), Result: (The system cannot find the file specified.)."),
      F("Intune Management Extension", "running", "ok"),
      F("Intune Win32 apps", "11 installed · 1 failed", "info"),
      F("Intune app failed: 7d1c6e2a-3b4f-4a8e-9c2d-5e6f7a8b9c0d", "the install failed · error 0x87D1041C", "warning",
        "The install finished but Intune didn't detect the app afterwards: the detection rule doesn't match what was installed, or it was uninstalled. Assigned to the device. EnforcementState 5000. Find the app by this ID in the Intune admin center; this PC's install log is AppWorkload.log in C:\\ProgramData\\Microsoft\\IntuneManagementExtension\\Logs. Sync with Intune retries it at the next check-in.",
        { action: A("sync-intune") }),
    ]),
    "desk.browser": R("desk.browser", "Edge IE mode site list", "workstation", "1 IE mode finding needs attention", 640, [
      F("IE integration", "Internet Explorer mode (computer policy)", "ok"),
      F("Enterprise site list", "can't be fetched: intranet.example.org answered HTTP 404", "warning",
        "https://intranet.example.org/edge/sites.xml (computer policy). Edge keeps using the copy it downloaded last, so sites that already worked still do, but changes to the list won't arrive. edge://compat/enterprise shows what Edge itself has."),
      F("Microsoft Edge", "142.0.3595.53"),
    ]),
    "sec.posture": R("sec.posture", "Security posture", "security", "1 to look at: antivirus definitions", 4180, [
      F("Disk encryption", "C: BitLocker is on (XtsAes256)", "ok"),
      F("Antivirus", "Microsoft Defender: real-time protection on · tamper protection on", "ok"),
      F("Antivirus definitions", "version 1.421.33.0 · updated 5 days ago", "warning", null, { metric: M(5, "days") }),
      F("EDR sensor (CrowdStrike Falcon)", "running", "ok"),
      F("Firewall", "Windows Firewall is on for Domain, Private and Public", "ok", "In use now: Domain."),
      F("Secure Boot", "on", "ok"),
      F("TPM", "Trusted Platform Module 2.0", "ok"),
      F("User Account Control", "on", "ok"),
      F("Administrators of this PC", "3: Administrator, CORP\\Domain Admins, CORP\\Workstation Admins"),
    ]),
    "sec.blocks": R("sec.blocks", "Policy blocks", "security", "1 program or file blocked by policy in the last 7 days", 610, [
      F("ASR rule: Block all Office applications from creating child processes · natspeak.exe", "blocked 3 times · last 1h ago", "critical",
        "Blocked: C:\\Program Files (x86)\\Nuance\\Dragon\\natspeak.exe · Started by: C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE · Account: CORP\\jparker · First 2026-11-10T14:02:11Z · last 2026-11-10T15:58:40Z UTC · This is the site's required app Dragon Medical One. · If it's legitimate, ask security for an exclusion; don't turn the rule off.",
        { metric: M(3, "blocks") }),
      F("ASR rule: Block JavaScript or VBScript from launching downloaded executable content · invoice.js", "audit mode: would have blocked it once · last 2d ago", "info",
        "Blocked: C:\\Users\\jparker\\Downloads\\invoice.js · At 2026-11-08T09:14:02Z UTC", { metric: M(1, "blocks") }),
      F("Coverage", "Up to 300 events from each log. A block shows here only if the policy logs it, and a third-party antivirus or app-control product keeps its own records."),
    ]),
    // The sample PC runs 24H2 and the preview runs unelevated. Microsoft lists
    // CLFS logfile authentication for 25H2 and later, so both read as they
    // would there.
    "sec.signdrop": R("sec.signdrop", "SignDrop exposure", "security", "Not in scope: this Windows build doesn't have CLFS logfile authentication", 60, [
      F("CLFS logfile authentication", "not on this Windows build", "ok",
        "SignDrop needs CLFS logfile authentication, which Microsoft lists for Windows 11 25H2 and later and Windows Server 2025. Nothing to do for SignDrop here; the monthly updates cover the older CLFS flaws."),
      F("Windows", "24H2 (build 26100.2314)"),
    ]),
    "sec.signdrop-hunt": R("sec.signdrop-hunt", "SignDrop hunt", "security", "No signs of SignDrop in what could be read", 930, [
      F("The ink folder", "no hid.dll or CLFS authentication file", "ok",
        "The public code deletes its DLL afterwards, so an empty folder doesn't clear the PC on its own; the events below are what last."),
      F("SYSTEM consoles", "not checked: which programs run as SYSTEM can only be seen as administrator"),
      F("Coverage", "Not running as administrator: other people's temp folders, the Security and Sysmon logs, and programs running as SYSTEM can't be read. Run elevated for the full hunt."),
      F("Coverage", "Sysmon isn't installed, or its log needs administrator rights. Without it (or an EDR), the ink-folder write can't be seen after the exploit deletes its DLL. detections/signdrop has a Sysmon config for these events."),
    ]),
    "site.apps": R("site.apps", "Required & clinical apps", "site", "1 of 2 required apps missing or out of date", 140, [
      F("Citrix Workspace", "23.11.1.45 · needs 24.2 or later", "warning", "Citrix Workspace 2311"),
      F("Badge-tap SSO agent", "7.11.0", "ok", "Imprivata OneSign Agent"),
      F("Dictation", "Dragon Medical One 2024.1"),
      F("Endpoint security", "CrowdStrike Windows Sensor 7.18.18604.0"),
    ]),
    "site.checks": R("site.checks", "Site services & endpoints", "site", "3 of 4 site requirements met", 1520, [
      F("Print Spooler", "running", "ok"),
      F("Windows Time", "running", "ok"),
      F("EHR gateway", "ehr-gateway.example.org:443 reachable · 18 ms", "ok", "connected to 10.40.2.15", { metric: M(18, "ms") }),
      F("Print server", "print01.example.org:445 unreachable (10.40.8.20 timed out)", "critical"),
    ]),
    "site.rules": R("site.rules", "Site custom checks", "site", "2 of 3 custom checks passed", 210, [
      F("Badge-tap agent points at production", "IPTXPrimServer = \"imprivata-test.example.org\" · expected \"imprivata.example.org\"", "critical",
        "This PC is pointed at another appliance. Reinstall the agent from Software Center."),
      F("Badge-tap agent running", "running", "ok"),
      F("Temporary-profile sign-ins", "none in the last day", "ok"),
    ]),
    "fix.dns": R("fix.dns", "Flush & re-register DNS", "repair", "DNS cache flushed and records re-registered", 1240, [
      F("ipconfig /flushdns", "Successfully flushed the DNS Resolver Cache.", "ok"),
      F("ipconfig /registerdns", "Registration of the DNS resource records for all adapters of this computer has been initiated.", "ok"),
    ]),
    "fix.netcache": R("fix.netcache", "Purge ARP & NetBIOS caches", "repair", "ARP and NetBIOS caches purged", 2210, [
      F("ARP cache", "Ok.", "ok"),
      F("NetBIOS name cache (purge)", "Successful purge and preload of the NBT Remote Cache Name Table.", "ok"),
      F("NetBIOS names (re-register)", "The NETBIOS names registered by this computer have been refreshed.", "ok"),
    ]),
    "fix.tcp": R("fix.tcp", "TCP autotuning & NIC power", "repair", "TCP autotuning normal; NIC sleep settings off (3 steps)", 6120, [
      F("TCP receive autotuning", "Ok.", "ok"),
      F("Wi-Fi", "DeviceSleepOnDisconnect, SelectiveSuspend turned off (applies at the next adapter restart)", "ok"),
      F("Ethernet", "sleep settings were already off", "ok"),
      F("Undo", "the settings from 2026-11-09 14:02:11 UTC are saved", "info", "Revert would set DeviceSleepOnDisconnect and SelectiveSuspend on Wi-Fi.", { action: A("revert-tuneup") }),
    ]),
    "fix.netstack": R("fix.netstack", "Reset network stack", "repair", "Network stack reset; restart to apply", 7410, [
      F("Static address check", "every address is from DHCP or autoconfiguration", "ok"),
      F("netsh winsock reset", "Sucessfully reset the Winsock Catalog. You must restart the computer in order to complete the reset.", "ok"),
      F("netsh int ip reset", "Restart the computer to complete this action.", "ok"),
      F("netsh int ipv6 reset", "Restart the computer to complete this action.", "ok"),
    ], { restart_required: true }),
    "fix.adapters": R("fix.adapters", "Restart adapters & renew DHCP", "repair", "Adapters restarted and addresses renewed", 21_400, [
      F("Wi-Fi", "restarted and back up", "ok"),
      F("DHCP release", "exit 1: An error occurred while releasing interface Loopback Pseudo-Interface 1 : The system cannot find the file specified.", "warning"),
      F("DHCP renew", "Wireless LAN adapter Wi-Fi: Connection-specific DNS Suffix  . : corp.example.org", "ok"),
      F("Wi-Fi now", "10.20.33.140/22, fe80::1a2b:3c4d/64"),
    ]),
    "fix.temp": R("fix.temp", "Clear temp files", "fixes", "Freed 2.3 GB from 4 temp folders (5214 files removed)", 9820, [
      F("C:\\Windows\\Temp", "deleted 1204 files (412.0 MB) · 88 recent kept · 3 in use", "ok"),
      F("C:\\Users\\jparker\\AppData\\Local\\Temp", "deleted 3880 files (1.8 GB) and 42 empty folders · 340 recent kept · 7 in use", "ok"),
      F("C:\\Users\\nurse.station\\AppData\\Local\\Temp", "deleted 130 files (96.4 MB) · 12 recent kept", "ok"),
      F("C:\\Users\\Default\\AppData\\Local\\Temp", "deleted 0 files (0 B)", "ok"),
      F("Free space (C:\\)", "7.2 GB → 9.5 GB"),
    ]),
    "fix.recycle": R("fix.recycle", "Empty Recycle Bin", "fixes", "Freed 640.2 MB from the Recycle Bin", 1210, [
      F("Recycle Bin", "emptied: 37 items (640.2 MB)", "ok"),
    ]),
    "fix.repair": R("fix.repair", "Clean up & check system files", "fixes", "Component store cleaned; system files checked", 1_820_000, [
      F("DISM component-store cleanup", "The operation completed successfully.", "ok"),
      F("System File Checker", "Windows Resource Protection did not find any integrity violations.", "ok"),
    ]),
    "fix.optimize": R("fix.optimize", "Optimize system drive", "fixes", "C: optimised", 48_000, [
      F("Optimize C:", "Retrim: 100% complete.", "ok"),
    ]),
    "fix.gpupdate": R("fix.gpupdate", "Refresh Group Policy", "fixes", "Group Policy refreshed", 14_200, [
      F("gpupdate /force", "User Policy update has completed successfully.", "ok"),
    ]),
    "fix.sccm": R("fix.sccm", "Run Configuration Manager actions", "fixes", "Triggered 3 Configuration Manager actions", 3100, [
      F("Machine policy retrieval & evaluation", "triggered", "ok"),
      F("Application deployment evaluation", "triggered", "ok"),
      F("Hardware inventory", "triggered", "ok"),
    ]),
    "fix.restart": R("fix.restart", "Restart the PC", "fixes", "Restarting in 60 seconds", 120, [
      F("Restart", "scheduled in 60 seconds; the signed-in user was warned", "warning", null, { action: A("cancel-restart") }),
    ]),
    "update.history": R("update.history", "Why updates fail", "updates", "KB5070001 keeps failing (0x800F0831)", 180, [
      F("Installs in the last 90 days", "41 installed · 3 failed", "info"),
      F("Failing update: KB5070001", "failed 3 times · last 1d ago · 0x800F0831", "critical",
        CU_TITLE + " (KB5070001). Last error 0x800F0831 (CBS_E_STORE_CORRUPTION): the component store is corrupted. Next: Run Clean up & check system files (DISM /RestoreHealth, then SFC), restart, then install the update again.",
        { metric: M(3, "failures") }),
    ]),
    "update.scan": R("update.scan", "Available updates", "updates", "3 Windows updates · 1 driver update · restart pending · 4 app upgrades", 41_380, [
      F("Windows Update", "3 important · 1 optional", "warning"),
      F("KB5070001", CU_TITLE, "critical", "MSRC severity: Critical", { action: A("install-update", UID.cu) }),
      F("KB5070002", NET_TITLE, "warning", "MSRC severity: Important", { action: A("install-update", UID.net) }),
      F("KB2267602", DEF_TITLE, "info", null, { action: A("install-update", UID.def) }),
      F("Windows Update drivers", "1 offered", "info"),
      F("Driver", DRV_TITLE, "info", null, { action: A("install-update", UID.drv) }),
      F("Restart pending", "yes; restart to finish earlier updates", "warning", null, { action: A("restart-computer") }),
      F("winget apps", "4 upgradable", "warning"),
      F("Google Chrome (Google.Chrome)", "130.0.6723.92 → 131.0.6778.70"),
      F("Mozilla Firefox (Mozilla.Firefox)", "131.0.3 → 132.0.1"),
      F("7-Zip 23.01 (x64) (7zip.7zip)", "23.01 → 24.08"),
      F("Microsoft Visual Studio Code (Microsoft.VisualStudioCode)", "1.94.2 → 1.95.1"),
      F("Current BIOS", "1.21.0 · released 2026-05-14"),
      F("Driver/BIOS tool (Dell Inc.)", "Dell Command | Update isn't installed; install Dell Command | Update from Dell's support site to get BIOS and firmware updates", "info",
        null, { action: A("install-oem-tool", "Dell.CommandUpdate", "Install Dell Command | Update") }),
    ]),
    "update.apply": R("update.apply", "Install OS & app updates", "updates", "Installed 3 Windows updates and 4 app upgrades; restart required", 1_412_000, [
      F("Windows Update", "3 installed, 0 failed", "ok"),
      F("KB5070001", "installed", "ok", CU_TITLE),
      F("KB5070002", "installed", "ok", NET_TITLE),
      F("KB2267602", "installed", "ok", DEF_TITLE),
      F("winget apps", "4 upgraded, 0 failed", "ok"),
      F("Restart required", "yes", "warning", null, { action: A("restart-computer") }),
    ], { restart_required: true }),
    "update.firmware": R("update.firmware", "Install drivers & firmware", "updates", "Dell Command | Update: updates applied; restart required", 486_000, [
      F("Model", "Dell Inc. Latitude 7450"),
      F("Current BIOS", "1.21.0 · released 2026-05-14"),
      F("Motherboard", "Dell Inc. 0K0X5C"),
      F("Power", "on AC power", "ok"),
      F("OEM tool (Dell Command | Update)", "Dell Command | Update is installed", "ok", "C:\\Program Files\\Dell\\CommandUpdate\\dcu-cli.exe · matched on the manufacturer"),
      F("Dell Command | Update", "updates applied; restart required (exit 1)", "warning", "Logs and reports: C:\\ProgramData\\itriage"),
      F("Windows Update drivers", "skipped: the OEM tool handles drivers"),
      F("Restart required", "yes", "warning", null, { action: A("restart-computer") }),
    ], { restart_required: true }),
  };
  /** What each module that changes the machine says in a preview. */
  const MOCK_PREVIEW = {
    "fix.dns": ["would flush the DNS cache", [["Would run", "ipconfig /flushdns"], ["Would skip", "ipconfig /registerdns (needs administrator rights)"]]],
    "fix.netcache": ["would purge the address caches", [["Would run", "netsh interface ip delete arpcache"], ["Would run", "nbtstat -R"], ["Would run", "nbtstat -RR"]]],
    "fix.tcp": ["would normalise TCP and adapter power settings", [["Would run", "netsh int tcp set global autotuninglevel=normal"],
      ["Wi-Fi", "would turn off DeviceSleepOnDisconnect, SelectiveSuspend"], ["Ethernet", "sleep settings already off"],
      ["Undo", "the current settings would be saved first, so Revert tune-up can set DeviceSleepOnDisconnect and SelectiveSuspend on Wi-Fi"]]],
    "fix.netstack": ["would reset Winsock and TCP/IP; a restart would be needed", [["Static address check", "every address is from DHCP or autoconfiguration", "ok"],
      ["Would run", "netsh winsock reset"], ["Would run", "netsh int ip reset"], ["Would run", "netsh int ipv6 reset"]]],
    "fix.adapters": ["would restart these adapters and renew DHCP", [["Would restart Wi-Fi", "10.20.33.118/22, fe80::1a2b:3c4d/64"],
      ["Would run", "ipconfig /release"], ["Would run", "ipconfig /renew"]]],
    "fix.temp": ["would delete 5214 files (2.3 GB) from 4 folders", [["C:\\Windows\\Temp", "would delete 1204 files (412.0 MB) · 88 recent kept"],
      ["C:\\Users\\jparker\\AppData\\Local\\Temp", "would delete 3880 files (1.8 GB) · 340 recent kept"],
      ["C:\\Users\\nurse.station\\AppData\\Local\\Temp", "would delete 130 files (96.4 MB) · 12 recent kept"],
      ["C:\\Users\\Default\\AppData\\Local\\Temp", "would delete 0 files (0 B)"]]],
    "fix.recycle": ["nothing was deleted", [["Would delete", "37 items (640.2 MB)"]]],
    "fix.repair": ["would clean the component store and check system files (15–45 minutes)",
      [["Would run", "dism /Online /Cleanup-Image /StartComponentCleanup /NoRestart"], ["Would run", "sfc /scannow"]]],
    "fix.optimize": ["would optimise the system drive", [["Would run", "defrag C: /O /U"]]],
    "fix.gpupdate": ["would reapply Group Policy", [["Would run", "gpupdate /force"]]],
    "fix.sccm": ["would trigger the client's policy, deployment and inventory cycles", [["Configuration Manager client", "running", "ok"],
      ["Would run", "Machine policy retrieval & evaluation"], ["Would run", "Application deployment evaluation"], ["Would run", "Hardware inventory"]]],
    "fix.restart": ["would restart in 60 seconds", [["Would tell the user", RESTART_MSG]]],
    "update.apply": ["would install 3 Windows updates and 4 app upgrades", [["Windows Update", "would install 3 updates"], ["KB5070001", CU_TITLE],
      ["KB5070002", NET_TITLE], ["KB2267602", DEF_TITLE], ["winget apps", "would upgrade 4 apps"],
      ["Google Chrome (Google.Chrome)", "130.0.6723.92 → 131.0.6778.70"], ["Mozilla Firefox (Mozilla.Firefox)", "131.0.3 → 132.0.1"],
      ["7-Zip 23.01 (x64) (7zip.7zip)", "23.01 → 24.08"], ["Microsoft Visual Studio Code (Microsoft.VisualStudioCode)", "1.94.2 → 1.95.1"]]],
    "update.firmware": ["nothing was installed", [["Model", "Dell Inc. Latitude 7450"], ["Current BIOS", "1.21.0 · released 2026-05-14"], ["Power", "on AC power", "ok"],
      ["OEM tool (Dell Command | Update)", "Dell Command | Update is installed and will run", "ok"],
      ["Would run", "C:\\Program Files\\Dell\\CommandUpdate\\dcu-cli.exe /applyUpdates -silent -reboot=disable"]]],
  };
  const MOCK_LOGS = {
    "system.disk": ["Measuring disk latency for a second…"],
    "net.connectivity": ["Reading network adapters…", "Resolving www.microsoft.com…", "Asking 2 DNS server(s) directly…", "Connecting to 8.8.8.8:53…", "Looking up the public IP…"],
    "net.latency": ["Pinging 10.20.32.1 and 10.20.0.53 (4 echoes each)…"],
    "eventlog.errors": ["Reading the System log…", "Reading the Application log…"],
    "desk.time": ["Measuring the clock against DC01 (SNTP, UDP 123)…"],
    "desk.account": ["Checking CORP\\jparker…"],
    "desk.battery": ["Running powercfg /batteryreport…"],
    "site.apps": ["Reading the installed-programs list…"],
    "site.checks": ["Checking 2 endpoint(s)…"],
    "site.rules": ["Checking Badge-tap agent points at production…", "Checking Badge-tap agent running…", "Checking Temporary-profile sign-ins…"],
    "fix.dns": ["› ipconfig /registerdns", "Registration of the DNS resource records for all adapters of this computer has been initiated."],
    "fix.netstack": ["› netsh winsock reset", "Sucessfully reset the Winsock Catalog.", "› netsh int ip reset", "Resetting Interface, OK!", "› netsh int ipv6 reset"],
    "fix.adapters": ["Before: Wi-Fi: 10.20.33.118/22", "Restarting physical adapters; the connection will drop for a moment…", "› ipconfig /release", "› ipconfig /renew", "After: Wi-Fi: 10.20.33.140/22"],
    "fix.temp": ["Clearing C:\\Windows\\Temp", "Clearing C:\\Users\\jparker\\AppData\\Local\\Temp", "Clearing C:\\Users\\nurse.station\\AppData\\Local\\Temp", "Clearing C:\\Users\\Default\\AppData\\Local\\Temp"],
    "update.scan": ["Searching Windows Update…", "Searching Windows Update for drivers…", "Checking winget for app upgrades…"],
    "update.firmware": ["Running Dell Command | Update…", "Checking for updates...", "Installing: Intel Wi-Fi 6E AX211 driver (1 of 2)", "Installing: Dell BIOS 1.22.0 (2 of 2)"],
  };
  /** What a finding looks like once its fix has worked (preview only). */
  const FIXED_VALUE = {
    "clear-print-queue": "ready", "restart-spooler": "running", "resync-time": "4 ms slow",
    gpupdate: "applied just now", "start-service": "running", "flush-dns": "resolved",
    "install-update": "installed", "install-oem-tool": "Dell Command | Update is installed",
    "clear-saved-credentials": "none saved under this account", "logoff-session": "signed out",
    "unlock-account": "active", "revert-tuneup": "put back",
  };
  const FIX_MESSAGES = {
    "restart-spooler": () => "Print Spooler restarted.",
    "clear-print-queue": () => "Removed 6 spooled files and restarted the Print Spooler.",
    "resync-time": () => "Clock resynchronised with its time source.",
    gpupdate: () => "Group Policy refreshed.",
    "start-service": (t) => `${t} started.`,
    "flush-dns": () => "Successfully flushed the DNS Resolver Cache.",
    "restart-computer": () => "Restart scheduled in 60 seconds; the signed-in user was warned.",
    "cancel-restart": () => "Restart cancelled.",
    "install-oem-tool": () => "Dell Command | Update installed. Run Install drivers & firmware to use it.",
    "install-update": () => "KB5070001: installed. Restart to finish.",
    "clear-saved-credentials": () => "Removed 2 saved credentials: fs01, TERMSRV/rds-clin01. Windows asks for the password the next time each is used.",
    "logoff-session": (t) => `Asked Windows to sign out CORP\\jparker's disconnected session ${t}.`,
    "unlock-account": (t) => `${t} is unlocked. If something is still using the old password, it will lock again: clear the sources the report lists.`,
    "purge-kerberos-tickets": () => "Cleared 14 Kerberos tickets for this sign-in. New ones are fetched as each server is used.",
    "sync-intune": () => "Synced with Intune (MDM session completed). Restarted the Intune Management Extension, which checks in for Win32 apps and scripts as it starts.",
    "clear-teams-cache": () => "Cleared 612 MB of CORP\\jparker's Teams cache. Teams rebuilds it the next time it starts, which takes a little longer than usual.",
    "keep-usb-awake": () => "Turned USB selective suspend off in the active power plan (it was selective suspend on plugged in, on on battery). USB devices stay powered while idle; Restore USB power puts the old settings back.",
    "restore-usb-power": () => "Put back selective suspend on plugged in, on on battery in the power plan.",
    "revert-tuneup": () => "Put back the settings from before the tune-up. Wi-Fi: DeviceSleepOnDisconnect, SelectiveSuspend turned back on (applies at the next adapter restart).",
  };
  const MOCK_DIFF = {
    against: "2026-11-05T19:02:11Z",
    changes: [
      { module_id: "desk.printers", module: "Printers & print queue", label: "Ward 4 LaserJet (default)", kind: "new", before: "ok", after: "warning", value: "in an error state · 3 jobs stuck", was: "ready" },
      { module_id: "desk.time", module: "Clock & time sync", label: "Offset vs DC01", kind: "new", before: "ok", after: "warning", value: "41.6 s slow", was: "412 ms slow" },
      { module_id: "system.disk", module: "Disk space & latency", label: "C:\\", kind: "changed", before: "warning", after: "critical", value: "7.2 GB free of 476.9 GB (98% used) · NTFS", was: "38.1 GB free of 476.9 GB (92% used) · NTFS" },
      { module_id: "desk.wifi", module: "Wi-Fi & VPN", label: "Signal", kind: "changed", before: "warning", after: "critical", value: "34% · weak", was: "61% · good" },
      { module_id: "site.apps", module: "Required & clinical apps", label: "Citrix Workspace", kind: "ongoing", before: "warning", after: "warning", value: "23.11.1.45 · needs 24.2 or later" },
      { module_id: "proc.services", module: "Services", label: "Print Spooler (Spooler)", kind: "resolved", before: "critical", after: null, value: "stopped · exit 1067 · Automatic" },
    ],
    metrics: [
      { module_id: "net.latency", module: "Latency & packet loss", label: "Gateway 10.20.32.1 round trip", unit: "ms", before: 12, after: 38, delta: 26, trend: "worse" },
      { module_id: "desk.wifi", module: "Wi-Fi & VPN", label: "Signal", unit: "%", before: 61, after: 34, delta: -27, trend: "worse" },
      { module_id: "system.disk", module: "Disk space & latency", label: "C:\\", unit: "% free", before: 8, after: 2, delta: -6, trend: "worse" },
      { module_id: "system.disk", module: "Disk space & latency", label: "Disk latency", unit: "ms", before: 31.2, after: 23.4, delta: -7.8, trend: "better" },
      { module_id: "net.connectivity", module: "Network connectivity", label: "DNS lookup (www.microsoft.com)", unit: "ms", before: 25, after: 23, delta: -2, trend: "same" },
      { module_id: "site.checks", module: "Site services & endpoints", label: "EHR gateway", unit: "ms", before: 21, after: 18, delta: -3, trend: "same" },
    ],
    added: [],
    removed: [],
    gaps: [],
  };
  const HIST_DIR = "C:\\Users\\jparker\\AppData\\Local\\itriage\\history\\";
  const MOCK_HISTORY = [
    { path: HIST_DIR + "20261105T190211Z_WS-FLINT-07_INC0048213.json", generated: "2026-11-05T19:02:11Z", hostname: "WS-FLINT-07", modules: 16, worst: "critical", cancelled: false, ticket: "INC0048213" },
    { path: HIST_DIR + "20261103T141530Z_WS-FLINT-07.json", generated: "2026-11-03T14:15:30Z", hostname: "WS-FLINT-07", modules: 9, worst: "warning", cancelled: false },
    { path: HIST_DIR + "20261102T091044Z_WS-ED-12.json", generated: "2026-11-02T09:10:44Z", hostname: "WS-ED-12", modules: 12, worst: "critical", cancelled: false },
    { path: HIST_DIR + "20261029T162201Z_WS-FLINT-07.json", generated: "2026-10-29T16:22:01Z", hostname: "WS-FLINT-07", modules: 4, worst: "ok", cancelled: true },
  ];

  /* --------------------------- state ------------------------------- */
  const STORE_KEY = "itriage.selection.v4";
  const HISTORY = 90; // telemetry samples kept (one per second)
  let catalogue = CATALOGUE;
  let fixCatalogue = FIX_CATALOGUE;
  let profile = isTauri ? null : MOCK_PROFILE;
  let host = isTauri ? null : Object.assign({}, MOCK_HOST);
  let mode = "tech";
  const selected = new Set(loadSelection());
  let running = false;
  let cancelRequested = false;
  let fixBusy = false;
  /** The latest run in this session (both views render from it). */
  let live = { results: [], report: null, diff: null };
  /** A saved or opened report being looked at instead of the live run. */
  let viewing = null;
  let diffIndex = new Map();
  const logs = new Map(); // module id → output lines
  const liveCards = new Map(); // module id → running card element
  const lastSev = new Map(); // module id → severity of its last result (rail LEDs)
  const dirty = new Set(); // module ids whose live log needs repainting
  let flushQueued = false;
  const hist = { cpu: [], mem: [], net: [], disk: [] };
  let tele = null;
  let teleBusy = false;
  let presets = PRESET_CATALOGUE;
  /** Preview (what-if): modules that change the machine only say what they'd do. */
  let previewMode = false;
  /** Remote-safe: anything that could drop the session or restart the PC is locked. */
  let remoteSafe = false;
  let destination = loadDest();
  let metricIndex = new Map();
  /** "scheduled" once a restart has been scheduled in this session. */
  let restartState = null;
  /** The ticket this visit is for. Typed per run; never remembered. */
  let ticket = "";

  const mockSample = isTauri ? null : mockTelemetry();
  const api = isTauri ? realApi() : window.ITriageCases.mockBridge(mockApi(), () => host, () => mockSample());
  const cases = window.ITriageCases.create({
    api, modal, toast, currentReport, startRun, recordCase, fmtLocal,
    collectCase: (ids) => startRun(ids, null, true),
    cancel: requestCancel,
    busy: () => running || fixBusy,
    // A check's name, for tables that only have its id.
    titleOf: (id) => (catalogue.find((m) => m.id === id) || {}).title || id,
    attach: (report) => { if (viewing) viewing.report = report; else live.report = report; },
  });

  /* ---------------------------- themes ----------------------------- */
  // How the technician console looks: html[data-skin] picks a token set in
  // styles.css. A technician's own choice is remembered on this computer;
  // without one, the site profile's [ui] theme; without that, Critical Red.
  const SKINS = [
    { id: "red", name: "Critical Red Alert", note: "High-contrast tactical console. The default." },
    { id: "amber", name: "Wasteland Amber", note: "Old-school amber terminal with scanlines." },
    { id: "phosphor", name: "Atomic Phosphor", note: "Classic green phosphor CRT." },
    { id: "radar", name: "Sub Radar", note: "Cold blue sonar screen, easy on the eyes at night." },
    { id: "cyber", name: "Cyber-Tactical", note: "Slate dashboard with cyan, amber and red signals." },
    { id: "holo", name: "Holographic HUD", note: "Cyan glass panels with a holographic glow." },
    { id: "tactical", name: "Tactical", note: "Armored charcoal and red, with cut corners." },
    { id: "minimal", name: "Sleek Minimalist", note: "Flat and quiet: no glow, no scanlines." },
    { id: "glass", name: "Enterprise Glass", note: "Frosted panels over a soft gradient." },
  ];
  const SKIN_KEY = "itriage.skin.v1";
  const MOTION_KEY = "itriage.motion.v1";
  /** The site profile's theme at the last start, so a site default doesn't flash red. */
  const SITE_SKIN_KEY = "itriage.skin.site.v1";
  /** Canvas colours read from the theme (see pal()); cleared when it changes. */
  let PAL = null;
  setSkin(savedSkin() || storedSkin(SITE_SKIN_KEY) || "red");
  setMotion(savedMotion());

  /* --------------------------- mount ------------------------------- */
  const root = document.getElementById("app");
  root.innerHTML = `
    <a class="skip" id="skipChecks" href="#modules">Skip to the checks</a>
    <a class="skip" id="skipResults" href="#results">Skip to the results</a>
    <div class="sr-only" id="srStatus" role="status" aria-live="polite" aria-atomic="true"></div>
    <section class="hud brackets" id="hud" aria-label="Live telemetry">
      <div class="hud-main">
        <div class="hud-title">TELEMETRY: <span class="v">${isTauri ? "LIVE" : "SIMULATED"}</span>
          <span class="hud-state" id="hudState">[READY]</span></div>
        <div class="scope big" data-scope="cpu"><canvas></canvas>
          <span class="scope-label"><b>CPU</b><span id="lblCpu">—</span></span></div>
      </div>
      <div class="hud-grid">
        <div class="scope" data-scope="net"><canvas></canvas><span class="scope-label"><b>NET</b><span id="lblNet">—</span></span></div>
        <div class="scope" data-scope="cores"><canvas></canvas><span class="scope-label"><b>CORES</b><span id="lblCores">—</span></span></div>
        <div class="scope" data-scope="mem"><canvas></canvas><span class="scope-label"><b>MEM</b><span id="lblMem">—</span></span></div>
        <div class="scope" data-scope="disk"><canvas></canvas><span class="scope-label"><b>DISK</b><span id="lblDisk">—</span></span></div>
      </div>
    </section>
    <header class="brandbar" id="brandbar">
      <h1 class="sr-only">ITriage technician console</h1>
      <div class="brand">
        <span class="logo">${I.logo}</span>
        <span class="name">ITriage</span>
        <span class="brk">${VERSION}</span>
        ${isTauri ? "" : '<span class="tag preview">PREVIEW · SAMPLE DATA</span><a class="tag getapp" href="https://github.com/jp101216/ITriage/releases/latest" target="_blank" rel="noopener" title="Download ITriage for Windows or Linux">GET THE APP ↗</a>'}
        <button class="tag profile" id="profileTag" type="button" title="Site profile"><span id="profileIcon">${I.shield}</span><span id="profileName">PROFILE —</span></button>
        <button class="tag update" id="updateTag" type="button" hidden></button>
        <span class="tag mode-tag pv" id="tagPreview" hidden title="Preview (what-if) is on: nothing will be changed">${I.eye}PREVIEW</span>
        <span class="tag mode-tag safe" id="tagSafe" hidden title="Remote-safe is on: nothing that could drop the session or restart the PC can run">${I.shield}REMOTE-SAFE</span>
        <button class="bk-btn xs view-switch" id="toSelf" type="button" title="The simple view end users see">${I.swap}Self-service view</button>
        <button class="bk-btn xs" id="skinBtn" type="button" title="Change how the console looks">${I.palette}Theme</button>
      </div>
      <dl class="stats">
        <div><dt>TARGET:</dt><dd class="hot" id="stTarget">—</dd></div>
        <div><dt>PRIV</dt><dd id="stPriv">—</dd></div>
        <div><dt>OS:</dt><dd id="stOs">—</dd></div>
        <div><dt>STATUS</dt><dd class="hot" id="stStatus">[READY]</dd></div>
      </dl>
    </header>
    <div class="profile-warn" id="profileWarn" hidden>${I.warn}<span id="profileWarnText"></span></div>
    <div class="workspace" id="workspace">
      <aside class="rail">
        <div class="rail-head">
          <h2>MODULES <span id="modTotal">[00]</span></h2>
          <span class="sel-count" id="count" title="Selected">0</span>
        </div>
        <div class="rail-actions">
          <button class="bk-btn hot" id="allChecks" type="button" title="Selects every read-only check. Modules that change the system stay off.">All checks</button>
          <button class="bk-btn" id="none" type="button">Clear</button>
          <input class="mod-filter" id="modFilter" type="search" spellcheck="false" autocomplete="off" placeholder="FILTER" aria-label="Filter the list of checks"
            title="Type part of a check's name or what it looks at. Press / to jump here, Esc to clear.">
        </div>
        <div class="presets" id="presets" role="group" aria-label="Presets"></div>
        <div class="modules" id="modules" tabindex="-1" role="group" aria-label="Checks"></div>
        <div class="run-dock">
          <div class="run-opts">
            <label class="opt" title="Modules that change the machine only say what they would do. Nothing is changed.">
              <input type="checkbox" id="optPreview"><span class="sw" aria-hidden="true"></span><span class="ol">PREVIEW<small>WHAT-IF</small></span></label>
            <label class="opt" title="Locks anything that could drop a remote session or restart the PC.">
              <input type="checkbox" id="optSafe"><span class="sw" aria-hidden="true"></span><span class="ol">REMOTE-SAFE<small>KEEP SESSION</small></span></label>
            <input class="ticket" id="ticket" type="text" maxlength="40" spellcheck="false" autocomplete="off" placeholder="TICKET" aria-label="Ticket number"
              title="The ticket this visit is for. It goes on the report, into its file name and into the audit log with every change. It isn't remembered.">
          </div>
          <button class="run-btn" id="run" type="button"><span class="plate"><span id="runIcon">${I.play}</span><span id="runLabel">RUN DIAGNOSTIC SEQUENCE</span><span id="runk">[00]</span></span></button>
          <div class="micro"><span>ITRIAGE // DIAGNOSTIC CORE ${VERSION}</span><span id="microPlat"></span></div>
        </div>
      </aside>
      <main class="report">
        <div class="report-bar">
          <span class="status" id="status"><span class="dot"></span><span id="statusText">Idle</span></span>
          <span class="elapsed" id="elapsed"></span>
          <div class="spacer"></div>
          <div class="bar-actions">
            <button class="bk-btn sm" id="historyBtn" type="button" title="Saved runs on this machine">History</button>
            <button class="bk-btn sm" id="openBtn" type="button" title="Open an exported or remote report (.json)">Open</button>
            <div class="menu-wrap">
              <button class="bk-btn sm hot" id="exportBtn" type="button" aria-haspopup="menu" aria-expanded="false" disabled>Export</button>
              <div class="menu" id="exportMenu" role="menu" hidden>
                <button type="button" role="menuitem" data-fmt="plain">${I.term}<span>Ticket text<small>Plain text · key findings first · ServiceNow, email, work notes</small></span></button>
                <button type="button" role="menuitem" data-fmt="transcript">${I.copy}<span>Full transcript<small>Every module's log too · for an escalation</small></span></button>
                <button type="button" role="menuitem" data-fmt="rich">${I.export}<span>Rich text<small>Formatted table · TeamDynamix, Outlook</small></span></button>
                <button type="button" role="menuitem" data-fmt="md">${I.book}<span>Markdown<small>Teams, GitHub, wikis</small></span></button>
                <button type="button" role="menuitem" data-fmt="json">${I.download}<span>JSON report<small>Re-open in ITriage, or attach to the ticket</small></span></button>
              </div>
            </div>
          </div>
          <input type="file" id="fileInput" accept=".json,application/json" hidden>
        </div>
        <div class="case-toolbar" role="group" aria-label="Investigation tools">
          <button class="bk-btn sm" id="guidedBtn" type="button">Troubleshoot</button>
          <button class="bk-btn sm" id="recordBtn" type="button">Record issue</button>
          <button class="bk-btn sm" id="timelineBtn" type="button">Timeline</button>
          <button class="bk-btn sm" id="baselineBtn" type="button">Working PC</button>
          <button class="bk-btn sm" id="bundleBtn" type="button">Case bundle</button>
        </div>
        <div class="progress-wrap" id="progressWrap" role="progressbar" aria-label="Run progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><div class="progress-bar" id="progress"></div></div>
        <div class="results" id="results" tabindex="-1" role="region" aria-label="Results"></div>
      </main>
    </div>
    <div class="ss" id="ss" hidden></div>`;

  const el = (id) => document.getElementById(id);
  const modulesEl = el("modules"), countEl = el("count"), modTotal = el("modTotal"),
    runBtn = el("run"), runIcon = el("runIcon"), runLabel = el("runLabel"), runK = el("runk"),
    statusEl = el("status"), statusText = el("statusText"), elapsedEl = el("elapsed"),
    progressEl = el("progress"), resultsEl = el("results"),
    exportBtn = el("exportBtn"), exportMenu = el("exportMenu"), fileInput = el("fileInput"),
    stTarget = el("stTarget"), stPriv = el("stPriv"), stOs = el("stOs"), stStatus = el("stStatus"),
    hudState = el("hudState"), microPlat = el("microPlat"),
    hudEl = el("hud"), brandEl = el("brandbar"), workspaceEl = el("workspace"), ssEl = el("ss"),
    profileTag = el("profileTag"), profileName = el("profileName"), profileIcon = el("profileIcon"),
    profileWarn = el("profileWarn"), profileWarnText = el("profileWarnText");
  const scope = (name) => document.querySelector(`[data-scope="${name}"] canvas`);
  const scopes = { cpu: scope("cpu"), net: scope("net"), cores: scope("cores"), mem: scope("mem"), disk: scope("disk") };
  const lbl = { cpu: el("lblCpu"), net: el("lblNet"), cores: el("lblCores"), mem: el("lblMem"), disk: el("lblDisk") };

  el("allChecks").onclick = () => {
    if (running) return;
    catalogue.forEach((m) => {
      if (!m.mutating && !m.locked && (!m.takes_target || destination.trim())) selected.add(m.id);
    });
    syncRows();
  };
  el("ticket").oninput = (e) => { ticket = e.target.value; };
  el("optPreview").onchange = (e) => setPreview(e.target.checked);
  el("optSafe").onchange = (e) => setRemoteSafe(e.target.checked);
  el("none").onclick = () => { if (!running) { selected.clear(); syncRows(); } };
  runBtn.onclick = () => (running ? requestCancel() : onRun());
  ["skipChecks", "skipResults"].forEach((id) => {
    el(id).onclick = (e) => {
      e.preventDefault();
      const target = el(el(id).getAttribute("href").slice(1));
      if (target) target.focus();
    };
  });
  el("modFilter").oninput = applyModFilter;
  el("modFilter").onkeydown = (e) => {
    if (e.key === "Escape" && e.target.value) {
      e.stopPropagation();
      e.target.value = "";
      applyModFilter();
    }
  };
  // "/" jumps to the filter, as it does in most lists, unless something is being typed.
  document.addEventListener("keydown", (e) => {
    if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey || mode !== "tech" || document.querySelector(".scrim")) return;
    const t = e.target;
    if (t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable)) return;
    e.preventDefault();
    el("modFilter").focus();
    el("modFilter").select();
  });
  el("historyBtn").onclick = openHistory;
  el("guidedBtn").onclick = cases.guided;
  el("recordBtn").onclick = cases.record;
  el("timelineBtn").onclick = cases.timeline;
  el("baselineBtn").onclick = cases.baseline;
  el("bundleBtn").onclick = cases.bundle;
  el("openBtn").onclick = () => fileInput.click();
  fileInput.onchange = onFilePicked;
  el("toSelf").onclick = () => setMode("self");
  el("skinBtn").onclick = openSkins;
  profileTag.onclick = showProfile;
  exportBtn.onclick = (e) => { e.stopPropagation(); toggleMenu(); };
  exportMenu.querySelectorAll("[data-fmt]").forEach((b) => {
    b.onclick = () => { toggleMenu(false); doExport(b.dataset.fmt); };
  });
  document.addEventListener("click", (e) => { if (!exportMenu.hidden && !exportMenu.contains(e.target)) toggleMenu(false); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !exportMenu.hidden) { toggleMenu(false); exportBtn.focus(); } });
  // The menu pattern: arrows move between the items, Home and End jump,
  // Tab leaves (and closes it).
  exportMenu.addEventListener("keydown", (e) => {
    const items = [...exportMenu.querySelectorAll('[role="menuitem"]')];
    const at = items.indexOf(document.activeElement);
    const go = (i) => { e.preventDefault(); items[(i + items.length) % items.length].focus(); };
    if (e.key === "ArrowDown") go(at + 1);
    else if (e.key === "ArrowUp") go(at - 1);
    else if (e.key === "Home") go(0);
    else if (e.key === "End") go(items.length - 1);
    else if (e.key === "Tab") toggleMenu(false);
  });
  exportBtn.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" && exportMenu.hidden) { e.preventDefault(); toggleMenu(true); }
  });

  // Paint immediately from the bundled catalogue so the first frame is
  // complete, then refresh from the live source (Rust, in the Tauri app).
  if (mockSample) for (let i = 0; i < HISTORY; i++) ingest(mockSample());
  renderHost();
  renderProfile();
  renderPresets();
  renderModules();
  syncRows();
  setPhase("ready");
  showEmpty();
  boot();

  if (api.onCloseRequested) api.onCloseRequested(askBeforeClosing);

  pollTelemetry();
  setInterval(pollTelemetry, 1000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) pollTelemetry(); });
  window.addEventListener("resize", () => requestAnimationFrame(() => { paintTelemetry(); tipClipped(); }));

  async function boot() {
    try { profile = await api.getProfile(); } catch (_) { /* no profile info */ }
    applyProfileSkin();
    remoteSafe = !!(profile && profile.policy && profile.policy.remote_safe);
    el("optSafe").checked = remoteSafe;
    el("tagSafe").hidden = !remoteSafe;
    try {
      const list = await api.listModules(remoteSafe);
      if (Array.isArray(list) && list.length) catalogue = list;
    } catch (_) { /* keep the bundled catalogue */ }
    try { fixCatalogue = (await api.listFixes()) || fixCatalogue; } catch (_) { /* keep the bundled list */ }
    try { presets = (await api.listPresets()) || presets; } catch (_) { /* keep the bundled presets */ }
    dropLocked();
    try { host = await api.hostContext(); } catch (_) { /* stats stay minimal */ }
    renderHost();
    renderProfile();
    renderPresets();
    renderModules(); // re-render so WIN/LIN chips and locks reflect this host
    syncRows();
    const pol = profile && profile.policy;
    if (pol && (pol.technician_view === false || pol.start_in === "self-service")) setMode("self");
    checkForUpdate();
  }

  /** Show a tag when a newer release exists. It links to the release page;
   *  nothing is downloaded or installed from here. The engine asks at most
   *  once a day, and not at all when the site profile says not to. */
  function checkForUpdate() {
    if (!api.checkUpdate) return;
    Promise.resolve(api.checkUpdate())
      .then((n) => {
        const tag = el("updateTag");
        if (!n || !n.newer) { tag.hidden = true; return; }
        tag.hidden = false;
        tag.innerHTML = `${I.download}<span></span>`;
        tag.querySelector("span").textContent = `UPDATE v${n.latest}`;
        tag.title = `ITriage ${n.latest} is out; this is ${n.current}. Opens the release page. Nothing is downloaded or installed from here.`;
        tag.onclick = () => Promise.resolve(api.openLink(n.url)).catch((e) => toast(errText(e)));
      })
      .catch(() => { /* no notice */ });
  }

  /** The typed ticket, or null, read from the field itself so a paste or an
   *  autofill counts too. The engine cleans it up. */
  function ticketValue() {
    const field = el("ticket");
    if (field) ticket = field.value;
    return ticket.trim() || null;
  }

  /** Drop selections the catalogue no longer offers (locked, or not on this OS). */
  function dropLocked() {
    const usable = new Set(catalogue.filter((m) => !m.locked).map((m) => m.id));
    [...selected].forEach((id) => { if (!usable.has(id)) selected.delete(id); });
  }

  /* ------------------------ presets & modes ------------------------- */
  function renderPresets() {
    const box = el("presets");
    box.innerHTML = '<span class="pl">PRESETS</span>' + presets
      .map((p) => `<button class="preset" type="button" data-p="${esc(p.id)}" title="${esc((p.script ? p.script + ": " : "") + p.description)}">${esc(p.title)}</button>`)
      .join("");
    box.querySelectorAll("[data-p]").forEach((b) => { b.onclick = () => applyPreset(b.dataset.p); });
    // The presets sit on one line and scroll sideways when the rail is
    // narrower than they are; let an ordinary mouse wheel do that.
    if (!box.dataset.wheel) {
      box.dataset.wheel = "1";
      box.addEventListener("wheel", (e) => {
        if (box.scrollWidth <= box.clientWidth || Math.abs(e.deltaY) <= Math.abs(e.deltaX)) return;
        box.scrollLeft += e.deltaY;
        e.preventDefault();
      }, { passive: false });
    }
  }

  function applyPreset(id) {
    if (running) return;
    const p = presets.find((x) => x.id === id);
    if (!p) return;
    selected.clear();
    let locked = 0;
    p.modules.forEach((mid) => {
      const m = catalogue.find((x) => x.id === mid);
      if (!m) return; // not on this OS
      if (m.locked) { locked++; return; }
      if (m.takes_target && !destination.trim()) return;
      selected.add(mid);
    });
    syncRows();
    const changes = [...selected].some((mid) => (catalogue.find((x) => x.id === mid) || {}).mutating);
    toast(`${p.title}${p.script ? ` (${p.script})` : ""}: ${selected.size} selected` +
      (locked ? ` · ${locked} locked` : "") +
      (changes && !previewMode ? " · turn on PREVIEW to see the changes first" : ""));
  }

  function setPreview(on) {
    previewMode = !!on;
    el("tagPreview").hidden = !previewMode;
    document.body.classList.toggle("previewing", previewMode);
    syncRows();
  }

  async function setRemoteSafe(on) {
    remoteSafe = !!on;
    el("tagSafe").hidden = !remoteSafe;
    try {
      const list = await api.listModules(remoteSafe);
      if (Array.isArray(list) && list.length) catalogue = list;
    } catch (_) { /* keep the current list */ }
    dropLocked();
    renderModules();
    syncRows();
    toast(remoteSafe
      ? "Remote-safe on: anything that could drop the session or restart the PC is locked"
      : "Remote-safe off: network repairs and restarts can run");
  }

  function idleLabel() {
    return previewMode ? "RUN PREVIEW (WHAT-IF)" : "RUN DIAGNOSTIC SEQUENCE";
  }

  async function validateDest(input) {
    const err = input.parentElement.querySelector(".dest-err");
    if (!destination.trim()) { err.hidden = true; return false; }
    try {
      await api.checkTarget(destination);
      err.hidden = true;
      input.classList.remove("bad");
      return true;
    } catch (e) {
      err.textContent = errText(e);
      err.hidden = false;
      input.classList.add("bad");
      return false;
    }
  }

  /* ------------------------- view switch --------------------------- */
  function canTech() {
    return !profile || !profile.policy || profile.policy.technician_view !== false;
  }

  function setMode(next) {
    if (running || fixBusy) return;
    if (next === "tech" && !canTech()) return;
    mode = next;
    const self = mode === "self";
    document.body.classList.toggle("calm", self);
    hudEl.hidden = brandEl.hidden = workspaceEl.hidden = self;
    el("skipChecks").hidden = el("skipResults").hidden = self;
    profileWarn.hidden = self || !(profile && profile.error);
    ssEl.hidden = !self;
    toggleMenu(false);
    if (self) {
      renderSelf();
    } else {
      if (!viewing) renderLive();
      requestAnimationFrame(paintTelemetry);
    }
  }

  /* ------------------------- telemetry ----------------------------- */
  function ingest(t) {
    tele = t;
    const push = (arr, v) => { arr.push(v); if (arr.length > HISTORY) arr.shift(); };
    push(hist.cpu, t.cpu);
    push(hist.mem, t.mem_pct);
    push(hist.net, t.net_rx + t.net_tx);
    push(hist.disk, t.disk_read + t.disk_write);
  }

  async function pollTelemetry() {
    if (teleBusy || document.hidden || mode === "self") return;
    teleBusy = true;
    try {
      ingest(await api.telemetry());
      paintTelemetry();
    } catch (_) {
      /* keep the last frame */
    } finally {
      teleBusy = false;
    }
  }

  function paintTelemetry() {
    if (!tele || mode === "self") return;
    const t = tele;
    drawTrace(scopes.cpu, hist.cpu, { max: 100, fill: true, head: true, top: 16 });
    drawTrace(scopes.net, hist.net, { max: autoMax(hist.net), top: 15 });
    drawBars(scopes.cores, t.cores, { top: 15, tone: "action" });
    drawTrace(scopes.mem, hist.mem, { max: 100, top: 15, tone: "action" });
    drawTrace(scopes.disk, hist.disk, { max: autoMax(hist.disk), fill: true, top: 15 });

    const peak = t.cores.length ? Math.round(Math.max(...t.cores)) : 0;
    lbl.cpu.textContent = `${Math.round(t.cpu)}%`;
    lbl.net.textContent = `↓${rate(t.net_rx)} ↑${rate(t.net_tx)}`;
    lbl.cores.textContent = `${t.cores.length} · PEAK ${peak}%`;
    lbl.mem.textContent = `${Math.round(t.mem_pct)}% · ${gb(t.mem_used)}/${gb(t.mem_total)} GB`;
    lbl.disk.textContent = `R ${rate(t.disk_read)} · W ${rate(t.disk_write)}`;

    modulesEl.querySelectorAll("canvas[data-mini]").forEach((c) => {
      const kind = c.dataset.mini;
      if (kind === "cpu") drawTrace(c, hist.cpu.slice(-40), { max: 100, cap: 40, fill: true, glow: 4, width: 1.3 });
      else if (kind === "mem") drawTrace(c, hist.mem.slice(-40), { max: 100, cap: 40, glow: 4, width: 1.3 });
      else if (kind === "cores") drawBars(c, t.cores, { glow: 2 });
      else if (kind === "disk") drawGauge(c, t.fullest_pct);
    });
  }

  /** Size a canvas to its box at device resolution and clear it. */
  function fit(c) {
    if (!c) return null;
    const w = c.clientWidth, h = c.clientHeight;
    if (!w || !h) return null;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const W = Math.round(w * dpr), H = Math.round(h * dpr);
    if (c.width !== W || c.height !== H) { c.width = W; c.height = H; }
    const ctx = c.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    return { ctx, w, h };
  }

  /** The theme's canvas colours, read from its tokens once per theme. */
  function pal() {
    if (PAL) return PAL;
    const cs = getComputedStyle(document.documentElement);
    const trip = (name, fallback) => {
      const v = cs.getPropertyValue(name).trim().split(/\s+/).map(Number);
      return v.length === 3 && v.every(Number.isFinite) ? v : fallback;
    };
    const fx = parseFloat(cs.getPropertyValue("--fx"));
    PAL = {
      fx: Number.isFinite(fx) ? fx : 1,
      accent: trip("--accent-rgb", [255, 59, 54]),
      glow: trip("--glow-rgb", [255, 40, 34]),
      action: trip("--action-rgb", [255, 59, 54]),
      crit: trip("--crit-rgb", [255, 46, 85]),
      bg: trip("--bg-rgb", [10, 4, 5]),
    };
    return PAL;
  }
  /** rgba() for an [r, g, b] triplet, lifted toward white by `lift` (0–1). */
  function col(c, a = 1, lift = 0) {
    const m = (x) => Math.round(x + (255 - x) * lift);
    return `rgba(${m(c[0])}, ${m(c[1])}, ${m(c[2])}, ${a})`;
  }
  /** A scope's colour and glow: the theme's accent, or its action colour. */
  function tone(name) {
    const p = pal();
    return name === "action" ? { c: p.action, g: p.action } : { c: p.accent, g: p.glow };
  }
  /** Glow alpha and blur, scaled by the theme's --fx (0 turns glow off). */
  function glowA(a) {
    return Math.min(1, a * pal().fx);
  }
  function blur(px) {
    return pal().fx > 0 ? px : 0;
  }

  /** A glowing oscilloscope trace, newest sample at the right edge. */
  function drawTrace(c, data, o) {
    const f = fit(c);
    if (!f || !data.length) return;
    const { ctx, w, h } = f;
    const t = tone(o.tone);
    const cap = o.cap || HISTORY;
    const top = o.top ?? 3, bottom = h - 3;
    const span = w - 4;
    const step = span / Math.max(cap - 1, 1);
    const x0 = span - (data.length - 1) * step;
    const y = (v) => bottom - (clamp(v, 0, o.max) / o.max) * (bottom - top);
    const path = () => {
      ctx.beginPath();
      data.forEach((v, i) => (i ? ctx.lineTo(x0 + i * step, y(v)) : ctx.moveTo(x0, y(v))));
    };
    if (o.fill) {
      path();
      ctx.lineTo(span, h);
      ctx.lineTo(x0, h);
      ctx.closePath();
      const g = ctx.createLinearGradient(0, top, 0, h);
      g.addColorStop(0, col(t.c, 0.3));
      g.addColorStop(1, col(t.c, 0));
      ctx.fillStyle = g;
      ctx.fill();
    }
    path();
    ctx.lineJoin = "round";
    ctx.lineWidth = o.width || 1.6;
    ctx.strokeStyle = col(t.c, 1, 0.07);
    ctx.shadowColor = col(t.g, glowA(0.95));
    ctx.shadowBlur = blur(o.glow ?? 8);
    ctx.stroke();
    if (o.head) {
      ctx.beginPath();
      ctx.arc(span, y(data[data.length - 1]), 2.6, 0, Math.PI * 2);
      ctx.fillStyle = col(t.c, 1, 0.8);
      ctx.shadowBlur = blur(12);
      ctx.fill();
    }
    ctx.shadowBlur = 0;
  }

  /** One bar per logical core; hot cores glow brighter. */
  function drawBars(c, values, o) {
    const f = fit(c);
    if (!f || !values || !values.length) return;
    const { ctx, w, h } = f;
    const top = (o && o.top) ?? 3;
    const t = tone(o && o.tone);
    const n = values.length, gap = n > 32 ? 1 : 2;
    const bw = Math.max(1, (w - 4 - gap * (n - 1)) / n);
    values.forEach((v, i) => {
      const bh = Math.max(1.5, (clamp(v, 0, 100) / 100) * (h - top - 3));
      const hot = v >= 85;
      ctx.fillStyle = hot ? col(t.c, 1, 0.3) : col(t.c, 0.85);
      ctx.shadowColor = col(t.g, glowA(0.9));
      ctx.shadowBlur = blur(hot ? 8 : ((o && o.glow) ?? 3));
      ctx.fillRect(2 + i * (bw + gap), h - 3 - bh, bw, bh);
    });
    ctx.shadowBlur = 0;
  }

  /** Segmented fill gauge for the fullest volume, with a hazard mark ≥ 90%. */
  function drawGauge(c, pct) {
    const f = fit(c);
    if (!f) return;
    const { ctx, w, h } = f;
    const warn = pct >= 90;
    const p = pal(), t = tone("accent");
    let x = 0;
    if (warn) {
      const s = Math.min(h - 6, 16), ty = (h - s) / 2;
      ctx.fillStyle = col(p.crit);
      ctx.shadowColor = col(p.crit, glowA(0.9));
      ctx.shadowBlur = blur(6);
      ctx.beginPath();
      ctx.moveTo(s / 2, ty);
      ctx.lineTo(s, ty + s);
      ctx.lineTo(0, ty + s);
      ctx.closePath();
      ctx.fill();
      ctx.shadowBlur = 0;
      ctx.fillStyle = col(p.bg);
      ctx.fillRect(s / 2 - 0.9, ty + s * 0.36, 1.8, s * 0.32);
      ctx.fillRect(s / 2 - 0.9, ty + s * 0.76, 1.8, 1.8);
      x = s + 6;
    }
    const segs = 16, gap = 2;
    const sw = (w - x - gap * (segs - 1)) / segs;
    const sh = Math.min(10, h - 8), sy = (h - sh) / 2;
    const lit = Math.round((clamp(pct, 0, 100) / 100) * segs);
    for (let i = 0; i < segs; i++) {
      const on = i < lit, hot = on && warn && i >= segs - 3;
      ctx.fillStyle = hot ? col(p.crit) : on ? col(t.c) : col(t.c, 0.16);
      ctx.shadowColor = col(hot ? p.crit : t.g, glowA(0.8));
      ctx.shadowBlur = on ? blur(4) : 0;
      ctx.fillRect(x + i * (sw + gap), sy, sw, sh);
    }
    ctx.shadowBlur = 0;
  }

  function autoMax(series) {
    return Math.max(65536, ...series) * 1.2; // floor keeps idle noise from filling the scope
  }
  function rate(b) {
    if (b < 1024) return `${Math.round(b)} B/s`;
    if (b < 1048576) return `${(b / 1024).toFixed(b < 10240 ? 1 : 0)} KB/s`;
    if (b < 1073741824) return `${(b / 1048576).toFixed(1)} MB/s`;
    return `${(b / 1073741824).toFixed(2)} GB/s`;
  }
  function gb(b) {
    return (b / 1073741824).toFixed(1);
  }

  /* ---------------------- header & status ------------------------- */
  function renderHost() {
    stTarget.textContent = host ? host.hostname : "—";
    stOs.textContent = host ? host.os : "—";
    stOs.title = host ? host.os : "";
    if (!host) {
      stPriv.textContent = "—";
    } else {
      const label = host.elevated ? (host.platform === "windows" ? "[ADMIN]" : "[ROOT]") : "[USER]";
      stPriv.innerHTML =
        `<span class="${host.elevated ? "good" : ""}" title="${esc(host.elevation_note)}">${label}</span>` +
        (!host.elevated && host.can_relaunch_elevated
          ? ' <button class="bk-btn xs hot" id="relaunch" type="button" title="Relaunch as administrator">Elevate</button>'
          : "");
      const btn = document.getElementById("relaunch");
      if (btn) btn.onclick = relaunch;
    }
    microPlat.textContent = host ? `${host.platform.toUpperCase()} // ${host.hostname}` : "";
    if (mode === "self") renderSelf();
  }

  function renderProfile() {
    const p = profile;
    if (!p) {
      profileName.textContent = "PROFILE —";
      return;
    }
    const [tag] = SOURCE[p.source] || [p.source.toUpperCase()];
    profileName.innerHTML = `<b>${esc(tag)}</b> ${esc(p.name)}`;
    profileIcon.innerHTML = p.source === "managed" ? I.lock : I.shield;
    profileTag.classList.toggle("err", !!p.error);
    profileTag.title = `Site profile: ${p.name}. Click for details.`;
    profileWarnText.textContent = p.error ? `Site profile problem: ${p.error}` : "";
    profileWarn.hidden = mode === "self" || !p.error;
  }

  function showProfile() {
    const p = profile;
    if (!p) return;
    const pol = p.policy || {};
    const fixes = pol.fixes == null ? "every built-in fix" : pol.fixes.length ? pol.fixes.join(", ") : "none";
    const where = host && host.platform === "linux" ? "/etc/itriage/profile.toml" : "%ProgramData%\\itriage\\profile.toml";
    const [, sourceText] = SOURCE[p.source] || ["", p.source];
    modal({
      title: `${I.shield} Site profile`,
      body: `
        ${p.error ? `<div class="errbox">${esc(p.error)}</div>` : ""}
        <dl class="kv">
          <dt>Name</dt><dd>${esc(p.name)}</dd>
          ${p.description ? `<dt>About</dt><dd>${esc(p.description)}</dd>` : ""}
          <dt>Source</dt><dd>${esc(sourceText)}${p.path ? `<br><code>${esc(p.path)}</code>` : ""}</dd>
          <dt>Changes</dt><dd>${pol.allow_changes ? "allowed" : "blocked: read-only"}</dd>
          <dt>Installs</dt><dd>${pol.allow_changes && pol.allow_installs ? "allowed" : "blocked: updates are deployed centrally"}</dd>
          <dt>Fixes</dt><dd>${esc(pol.allow_changes ? fixes : "none (read-only)")}</dd>
          <dt>Requirements</dt><dd>${p.requirements} (services, apps, endpoints, devices)</dd>
          <dt>KB links</dt><dd>${p.kb_rules} rule${p.kb_rules === 1 ? "" : "s"}</dd>
          <dt>Opens in</dt><dd>${pol.start_in === "self-service" ? "self-service view" : "technician view"}${pol.technician_view === false ? " · technician view turned off" : ""}</dd>
          ${profileSkin() ? `<dt>Theme</dt><dd>${esc(profileSkin().name)} by default</dd>` : ""}
        </dl>
        <p>A machine-wide profile at <code>${esc(where)}</code> wins over a personal one, and a broken one locks ITriage to read-only.</p>`,
      actions: [{ label: "Close", hot: true, value: true }],
    });
  }

  async function relaunch() {
    // Relaunching closes this copy, and with it whatever it's in the middle of.
    if (running || fixBusy) {
      toast("Something is still running. Wait for it to finish, or cancel it, before relaunching as administrator.");
      return;
    }
    try {
      await api.relaunchElevated(); // the Tauri app exits when this succeeds
    } catch (e) {
      toast(errText(e) || "Elevation was cancelled");
    }
  }

  /** The window was asked to close while a run or a fix is going. */
  let closeAsking = false;
  async function askBeforeClosing() {
    if (closeAsking) return;
    closeAsking = true;
    const what = fixBusy && !running
      ? "<p>A fix is running. ITriage can close as soon as it finishes; stopping it part-way isn't safe.</p>"
      : `<p>A run is in progress. Closing now would cut off whatever it's doing.</p>
         <ul><li><b>Keep running</b> leaves it alone.</li>
         <li><b>Stop and close</b> stops at the next safe point (an install that has started always finishes), saves what ran, then closes.</li></ul>`;
    const stop = await modal({
      title: `${I.warn} ITriage is still working`,
      body: what,
      actions: [
        { label: "Keep running", value: false, focus: true },
        { label: fixBusy && !running ? "Close when it finishes" : "Stop and close", hot: true, value: true },
      ],
    });
    closeAsking = false;
    try {
      if (stop) {
        if (running && !cancelRequested) {
          cancelRequested = true;
          runLabel.textContent = "STOPPING, THEN CLOSING";
          statusText.textContent = "Stopping at the next safe point, then closing…";
          syncRows();
        }
        await api.closeWhenDone();
      } else {
        await api.keepRunning();
      }
    } catch (e) {
      toast(errText(e));
    }
  }

  /** ready | running | done(worst) → the STATUS word, the HUD tag and the report bar. */
  function setPhase(phase, worst) {
    let word = "READY", tone = "hot", bar = "";
    if (phase === "running") {
      word = "RUNNING";
      bar = "running";
    } else if (phase === "done") {
      if (worst === "critical") { word = "ALERT"; tone = "crit"; bar = "alert"; }
      else if (worst === "warning") { word = "CAUTION"; tone = "warn"; bar = "caution"; }
      else { word = "COMPLETE"; tone = "good"; bar = "complete"; }
    } else if (phase === "cancelled") {
      word = "CANCELLED";
      tone = "warn";
      bar = "caution";
    }
    stStatus.textContent = `[${word}]`;
    stStatus.className = tone;
    hudState.textContent = `[${word}]`;
    hudState.className = `hud-state ${tone}`;
    statusEl.className = `status ${bar}`.trim();
    return word;
  }

  /* ----------------------- render checklist ------------------------ */
  function renderModules() {
    const byCat = {};
    catalogue.forEach((m) => { (byCat[m.category] = byCat[m.category] || []).push(m); });
    let html = "";
    CAT_ORDER.forEach((cat) => {
      const mods = byCat[cat];
      if (!mods || !mods.length) return;
      html += `<div class="cat">${CAT_LABEL[cat] || cat}</div>`;
      mods.forEach((m) => {
        const plats = ["windows", "linux"]
          .filter((p) => (m.platforms || []).includes(p))
          .map((p) => `<span class="plat${host && host.platform === p ? " on" : ""}">${p === "windows" ? "WIN" : "LIN"}</span>`)
          .join("");
        const badges =
          (m.locked ? `<span class="badge lock" title="${esc(m.locked)}">${I.lock}LOCKED</span>` : "") +
          (m.mutating && !m.locked ? '<span class="badge mut">CHANGES SYSTEM</span>' : "") +
          (m.disruptive && !m.locked ? '<span class="badge drop" title="Can drop network connections or restart the PC; remote-safe mode locks it">DISRUPTIVE</span>' : "") +
          (m.requires_admin && !m.locked ? '<span class="badge admin">ADMIN</span>' : "");
        const dest = m.takes_target && !m.locked
          ? `<span class="dest-wrap"><input class="dest" type="text" spellcheck="false" autocomplete="off" aria-label="Destination to test"
               placeholder="host or IP, ports optional (fileserver01:445,3389)" value="${esc(destination)}"><span class="dest-err" hidden></span></span>`
          : "";
        const live = LIVE_GLYPH[m.id];
        const glyph = live ? `<canvas data-mini="${live}"></canvas>` : STATIC_GLYPH[m.id] || "";
        html += `
          <div class="mod${m.locked ? " locked" : ""}" data-id="${esc(m.id)}">
            <span class="box" role="checkbox" tabindex="0" aria-checked="false" aria-labelledby="mt-${esc(m.id)}"
              aria-describedby="md-${esc(m.id)} ml-${esc(m.id)}"${m.locked ? ' aria-disabled="true"' : ""}><span class="plus" aria-hidden="true">+</span>${I.check}</span>
            <span class="body">
              <span class="t">
                <span class="title" id="mt-${esc(m.id)}">${esc(m.title)}</span>
                <span class="code" aria-hidden="true">[${esc(CODES[m.id] || m.id.toUpperCase().replace(/\./g, "-"))}]</span>
                <span class="led" id="ml-${esc(m.id)}" title="Last result"></span>
                <span class="chips">${plats}${badges}</span>
              </span>
              <span class="d" id="md-${esc(m.id)}">${esc(m.locked || m.description)}</span>
              ${dest}
            </span>
            <span class="glyph" aria-hidden="true">${glyph}</span>
          </div>`;
      });
    });
    modulesEl.innerHTML = html;
    modTotal.textContent = `[${pad2(catalogue.length)}]`;
    applyModFilter();
    modulesEl.querySelectorAll(".mod").forEach((row) => {
      const id = row.dataset.id;
      const m = catalogue.find((x) => x.id === id);
      if (lastSev.has(id)) setRowSev(row, lastSev.get(id));
      const toggle = () => {
        if (running) return;
        if (m && m.locked) { toast(m.locked); return; }
        selected.has(id) ? selected.delete(id) : selected.add(id);
        syncRows();
      };
      row.addEventListener("click", toggle);
      row.querySelector(".box").addEventListener("keydown", (e) => {
        if (e.key === " " || e.key === "Enter") { e.preventDefault(); toggle(); }
      });
      const input = row.querySelector("input.dest");
      if (input) {
        ["click", "keydown", "mousedown"].forEach((ev) => input.addEventListener(ev, (e) => e.stopPropagation()));
        input.addEventListener("input", () => {
          destination = input.value;
          saveDest();
          input.classList.remove("bad");
          if (destination.trim() && !selected.has(id) && !running) { selected.add(id); syncRows(); }
        });
        input.addEventListener("change", () => validateDest(input));
      }
    });
    paintTelemetry(); // fresh canvases need a frame
    tipClipped();
  }

  /** In a short window a description shows two lines; the rest goes in its tooltip. */
  function tipClipped() {
    modulesEl.querySelectorAll(".mod .d").forEach((d) => {
      if (d.scrollHeight > d.clientHeight + 1) d.title = d.textContent;
      else d.removeAttribute("title");
    });
  }

  /** Show only the checks that match every word typed in the filter (name,
   *  what it looks at, group or short code). Selection isn't touched: a
   *  ticked check stays ticked while it is out of sight. */
  function applyModFilter() {
    const box = el("modFilter");
    const words = (box ? box.value : "").trim().toLowerCase().split(/\s+/).filter(Boolean);
    let shown = 0;
    modulesEl.querySelectorAll(".mod").forEach((row) => {
      const m = catalogue.find((x) => x.id === row.dataset.id);
      const text = m ? `${m.title} ${m.id} ${m.description} ${CAT_LABEL[m.category] || m.category} ${CODES[m.id] || ""}`.toLowerCase() : "";
      row.hidden = !words.every((w) => text.includes(w));
      if (!row.hidden) shown++;
    });
    // A heading with nothing left under it goes too.
    modulesEl.querySelectorAll(".cat").forEach((cat) => {
      let any = false;
      for (let n = cat.nextElementSibling; n && !n.classList.contains("cat"); n = n.nextElementSibling) {
        if (n.classList.contains("mod") && !n.hidden) any = true;
      }
      cat.hidden = !any;
    });
    let none = modulesEl.querySelector(".no-match");
    if (!shown && words.length) {
      if (!none) {
        none = document.createElement("p");
        none.className = "no-match";
        modulesEl.appendChild(none);
      }
      none.textContent = `No check matches "${box.value.trim()}". Esc clears the filter.`;
    } else if (none) {
      none.remove();
    }
  }

  /** A row's last result: its coloured light, and the same in words. */
  function setRowSev(row, sev) {
    const led = row.querySelector(".led");
    if (!sev) {
      row.removeAttribute("data-sev");
      if (led) led.textContent = "";
      return;
    }
    row.dataset.sev = sev;
    if (led) led.innerHTML = `<span class="sr-only">Last result: ${esc(SEV_WORD[sev] || sev)}</span>`;
  }

  function syncRows() {
    document.querySelectorAll(".case-toolbar button").forEach((b)=>{b.disabled=running||fixBusy;});
    modulesEl.querySelectorAll(".mod").forEach((row) => {
      const on = selected.has(row.dataset.id);
      row.classList.toggle("on", on);
      row.querySelector(".box").setAttribute("aria-checked", on ? "true" : "false");
    });
    const n = selected.size;
    countEl.textContent = n;
    if (!running) {
      runK.textContent = `[${pad2(n)}]`;
      runLabel.textContent = idleLabel();
    }
    runBtn.disabled = fixBusy || (running ? cancelRequested : n === 0);
    saveSelection();
  }

  /* ----------------------------- run ------------------------------- */
  async function onRun() {
    if (running || fixBusy || selected.size === 0) return;
    const chosen = catalogue.filter((m) => selected.has(m.id) && !m.locked);
    if (!chosen.length) return;
    if (chosen.some((m) => m.takes_target)) {
      const input = modulesEl.querySelector("input.dest");
      if (!destination.trim()) {
        toast("Type a destination for the Destination test first");
        if (input) input.focus();
        return;
      }
      if (input && !(await validateDest(input))) { input.focus(); return; }
    }
    const mutating = chosen.filter((m) => m.mutating);
    if (mutating.length && !previewMode && !(await confirmRun(mutating))) return;
    await startRun(chosen.map((m) => m.id));
  }

  function requestCancel() {
    if (!running || cancelRequested) return;
    cancelRequested = true;
    Promise.resolve(api.cancel()).catch(() => {});
    runLabel.textContent = "STOPPING AFTER THIS STEP";
    statusText.textContent = "Stopping at the next safe point…";
    announce("Stopping at the next safe point.");
    syncRows();
  }

  async function startRun(ids, runbook, append) {
    // A destination validation or confirmation may have yielded meanwhile.
    if (running || fixBusy) return;
    const baseReport = append ? currentReport().report : null;
    if (baseReport && baseReport.host.hostname.toLowerCase() !== host.hostname.toLowerCase()) { toast("Local timeline evidence can only be appended to this PC's report."); return; }
    let total = ids.length;
    viewing = null;
    running = true;
    cancelRequested = false;
    live = { results: [], report: null, diff: null };
    setDiff(null);
    logs.clear();
    liveCards.clear();
    lastSev.clear();
    modulesEl.querySelectorAll(".mod[data-sev]").forEach((r) => setRowSev(r, null));
    syncRows();
    el("toSelf").disabled = true;
    runBtn.classList.add("running");
    runIcon.innerHTML = I.stop;
    runLabel.textContent = "ABORT SEQUENCE";
    runK.textContent = `[00/${pad2(total)}]`;
    exportBtn.disabled = true;
    setPhase("running");
    statusText.textContent = previewMode ? "Running preview: nothing will be changed" : "Running sequence";
    announce(`Running ${total} check${total === 1 ? "" : "s"}${previewMode ? " in preview: nothing will be changed" : ""}.`);
    resultsEl.innerHTML = "";
    if (!isTauri) {
      const note = document.createElement("div");
      note.className = "sample-note";
      note.innerHTML = `${I.warn}<span>Preview: these are sample results, not a real scan of this machine.</span>`;
      resultsEl.appendChild(note);
    }
    setProgress(0);

    const t0 = performance.now();
    const timer = setInterval(() => {
      elapsedEl.textContent = "T+ " + fmtSecs((performance.now() - t0) / 1000);
      const now = Date.now();
      liveCards.forEach((card) => {
        const dur = card.querySelector(".dur");
        dur.textContent = fmtSecs((now - Number(dur.dataset.started)) / 1000);
      });
    }, 200);

    try {
      const outcome = await api.run(ids, {
        preview: previewMode,
        remoteSafe,
        target: destination.trim() || null,
        ticket: ticketValue(),
        runbook,
        baseReport,
        onStart: ({ id, title, index, total: n, reason }) => {
          total = n;
          setProgress(index / Math.max(n, 1));
          if (!cancelRequested) statusText.textContent = `Running · ${index + 1}/${n}${reason ? " · " + reason : ""}`;
          runK.textContent = `[${pad2(index + 1)}/${pad2(n)}]`;
          startCard(id, title);
        },
        onLog: ({ id, line }) => appendLog(id, line),
        onDone: (res) => {
          live.results.push(res);
          finishCard(res);
          setProgress(live.results.length / Math.max(total, 1));
        },
      });
      if (outcome && outcome.report) {
        live.report = outcome.report;
        live.results = outcome.report.results;
        live.diff = outcome.diff || null;
        if (outcome.save_error) toast("Couldn't save this run to history: " + outcome.save_error);
      }
    } catch (e) {
      if (append && baseReport) live = { report: baseReport, results: baseReport.results, diff: null };
      toast("The run stopped: " + errText(e));
    } finally {
      clearInterval(timer);
      elapsedEl.textContent = "T+ " + fmtSecs((performance.now() - t0) / 1000);
      running = false;
      const cancelled = cancelRequested || !!(live.report && live.report.cancelled);
      cancelRequested = false;
      el("toSelf").disabled = false;
      runBtn.classList.remove("running");
      runIcon.innerHTML = I.play;
      runLabel.textContent = idleLabel();
      liveCards.forEach((card) => card.remove());
      liveCards.clear();
      syncRows();
      setDiff(live.diff);
      const first = resultsEl.querySelector(".card");
      const banners = topBanners(live.results, live.diff, "Since last run", true, live.report && live.report.likely, live.report && live.report.known_incidents);
      banners.forEach((b) => resultsEl.insertBefore(b, first));
      cases.decorate(live.report,resultsEl);
      if (live.diff) applyBadges();
      // A restart or preview notice needs reading before the cards, so bring it into view.
      if (banners.some((b) => b.matches(".banner.restart, .banner.preview"))) resultsEl.scrollTo({ top: 0, behavior: "smooth" });
      statusText.textContent = runSummary(live.results, cancelled, total);
      announce(`Finished: ${statusText.textContent}.`);
      exportBtn.disabled = live.results.length === 0;
      setProgress(1);
      setTimeout(() => setProgress(0), 600);
      if (append) renderLive();
    }
  }

  async function recordCase(config,target,onSample) {
    if(running||fixBusy)throw "An operation is already running.";
    const base = currentReport().report;
    if(base.results.length && base.host.hostname.toLowerCase() !== host.hostname.toLowerCase())throw "Return to this PC's live report before recording local measurements.";
    running=true;cancelRequested=false;el("toSelf").disabled=true;syncRows();
    runBtn.classList.add("running");runIcon.innerHTML=I.stop;runLabel.textContent="STOP RECORDING";setPhase("running");statusText.textContent="Recording intermittent issue…";
    try {
      const outcome=await api.recordProblem(config,target,ticketValue(),(sample)=>{statusText.textContent=`Recording · CPU ${sample.cpu_pct.toFixed(1)}% · RAM ${sample.memory_pct.toFixed(1)}%`;onSample(sample);},base.results.length?base:null);
      live={report:outcome.report,results:outcome.report.results,diff:null};viewing=null;
      if(outcome.save_error)toast("Couldn't save recording: "+outcome.save_error);
    } finally {
      running=false;cancelRequested=false;el("toSelf").disabled=false;runBtn.classList.remove("running");runIcon.innerHTML=I.play;syncRows();renderLive();
    }
  }

  function runSummary(results, cancelled, total) {
    const n = results.length;
    if (cancelled) {
      setPhase("cancelled");
      return `Cancelled · ${n} of ${total} module${total === 1 ? "" : "s"} ran`;
    }
    const worst = worstOf(results);
    const word = setPhase("done", worst);
    const notes = [];
    if (results.some((r) => r.preview)) notes.push("preview, nothing changed");
    if (results.some((r) => r.restart_required && !r.preview)) notes.push("restart needed");
    return `${word} · ${n} module${n === 1 ? "" : "s"}` + (worst ? ` · worst: ${worst}` : "") + notes.map((t) => " · " + t).join("");
  }

  function setProgress(fraction) {
    const pct = Math.round(clamp(fraction, 0, 1) * 100);
    progressEl.style.width = pct + "%";
    el("progressWrap").setAttribute("aria-valuenow", String(pct));
  }

  /** Tell screen readers about the start and end of something, not every step. */
  function announce(text) {
    const box = el("srStatus");
    if (!box) return;
    box.textContent = "";
    // A new node each time, so the same words twice are still read.
    setTimeout(() => { box.textContent = text; }, 60);
  }

  /** Keep the newest output in view, unless the user has scrolled up to read. */
  function sticky(fn) {
    const atBottom = resultsEl.scrollHeight - resultsEl.scrollTop - resultsEl.clientHeight < 80;
    fn();
    if (atBottom) resultsEl.scrollTop = resultsEl.scrollHeight;
  }

  function startCard(id, title) {
    sticky(() => {
      const card = document.createElement("div");
      card.className = "card running open";
      card.innerHTML = `
        <div class="card-head">
          <span class="chip run"><span class="spin"></span>running</span>
          <span class="meta"><span class="ct">${esc(title)}</span><span class="cs">Working…</span></span>
          <span class="dur" data-started="${Date.now()}">0.0 s</span>
        </div>
        <pre class="log live" hidden></pre>`;
      resultsEl.appendChild(card);
      liveCards.set(id, card);
    });
  }

  function appendLog(id, line) {
    const arr = logs.get(id) || [];
    arr.push(line);
    if (arr.length > 800) arr.shift();
    logs.set(id, arr);
    dirty.add(id);
    if (!flushQueued) {
      flushQueued = true;
      requestAnimationFrame(flushLogs); // repaint at most once per frame
    }
  }

  function flushLogs() {
    flushQueued = false;
    sticky(() => {
      dirty.forEach((id) => {
        const card = liveCards.get(id);
        const lines = logs.get(id);
        if (!card || !lines) return;
        const pre = card.querySelector(".log");
        pre.hidden = false;
        pre.textContent = lines.slice(-8).join("\n");
        card.querySelector(".cs").textContent = lines[lines.length - 1];
      });
    });
    dirty.clear();
  }

  function finishCard(res) {
    const sev = statusOf(res);
    lastSev.set(res.module_id, sev);
    const row = modulesEl.querySelector(`.mod[data-id="${CSS.escape(res.module_id)}"]`);
    if (row) setRowSev(row, sev);
    sticky(() => {
      const done = buildCard(res, { live: true });
      const card = liveCards.get(res.module_id);
      if (card) card.replaceWith(done);
      else resultsEl.appendChild(done);
      liveCards.delete(res.module_id);
    });
  }

  /** A finished module's card. `live` cards offer fixes; saved ones don't. */
  function buildCard(res, opts) {
    const o = opts || {};
    const sev = statusOf(res);
    const lines = logs.get(res.module_id) || res.log || [];
    const card = document.createElement("div");
    card.className = `card sev-${sev} open`;
    card.dataset.mod = res.module_id;
    const note = o.note
      ? `<div class="fr"><span class="fdot sev-ok"></span><span class="fl">Fix applied</span><span class="fv">${esc(o.note)} · re-checked</span></div>`
      : "";
    // A history check can hold a couple of hundred event rows: the newest
    // (and anything flagged) show, the rest are one click away.
    let events = 0, folded = 0;
    const rows = res.error
      ? `<div class="fr err"><span class="fdot sev-critical"></span><span class="fl">Couldn't run</span><span class="fv">${esc(res.error)}</span></div>`
      : res.findings.map((f, i) => {
          const row = findingRow(res, f, i, o.live);
          if (!isEventRow(res.module_id, f) || RANK[f.severity] >= 2 || ++events <= EVENT_ROWS_IN_CARD) return row;
          folded++;
          return row.replace('<div class="fr"', '<div class="fr" hidden')
            .replace(/^/, folded === 1 ? '<button class="more-rows" type="button"></button>' : "");
        }).join("");
    const logLabel = (shown) => `${shown ? "Hide" : "Show"} log · ${lines.length} line${lines.length === 1 ? "" : "s"}`;
    const logBlock = lines.length
      ? `<button class="log-toggle" type="button" aria-expanded="false">${I.term}<span>${logLabel(false)}</span></button>
         <pre class="log" hidden>${esc(lines.join("\n"))}</pre>`
      : "";
    card.innerHTML = `
      <div class="card-head" role="button" tabindex="0" aria-expanded="true">
        <span class="chip sev-${sev}">${res.error ? "failed" : sev}</span>
        ${res.preview ? '<span class="chip pv" title="Preview: nothing was changed">preview</span>' : ""}
        ${res.restart_required && !res.preview ? '<span class="chip rs" title="A restart is needed to finish this">restart</span>' : ""}
        <span class="meta"><span class="ct">${esc(res.title)}</span>
          <span class="cs">${esc(res.error ? "Couldn't run" : res.summary)}</span></span>
        <span class="dur">${fmtMs(res.duration_ms)}</span>
        <span class="caret">${I.caret}</span>
      </div>
      <div class="findings">${note}${rows}${logBlock}</div>`;

    const head = card.querySelector(".card-head");
    const toggle = () => head.setAttribute("aria-expanded", card.classList.toggle("open") ? "true" : "false");
    head.onclick = toggle;
    head.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } };
    const more = card.querySelector(".more-rows");
    if (more) {
      more.innerHTML = `${I.caret}<span>Show ${folded} older event row${folded === 1 ? "" : "s"}</span>`;
      more.onclick = () => {
        card.querySelectorAll(".fr[hidden]").forEach((r) => { r.hidden = false; });
        more.remove();
      };
    }
    const lt = card.querySelector(".log-toggle");
    if (lt) {
      lt.onclick = () => {
        const pre = card.querySelector("pre.log");
        pre.hidden = !pre.hidden;
        lt.setAttribute("aria-expanded", pre.hidden ? "false" : "true");
        lt.querySelector("span").textContent = logLabel(!pre.hidden);
      };
    }
    card.querySelectorAll("[data-fix]").forEach((btn) => {
      const f = res.findings[Number(btn.dataset.fix)];
      btn.onclick = () => onFix(btn, f, res);
    });
    card.querySelectorAll("[data-kb]").forEach((a) => wireKb(a));
    return card;
  }

  function findingRow(res, f, i, liveCard) {
    // A re-check after a fix can move a finding on; only badge what still holds.
    const c = changeFor(res.module_id, f.label);
    const change = c && c.after === f.severity ? c : null;
    const mc = metricFor(res.module_id, f.label);
    // After a fix re-checks a finding its value moves on, so only tag what still holds.
    const delta = mc && mc.trend !== "same" && f.metric && f.metric.value === mc.after ? deltaHtml(mc) : "";
    const admin = f.action && f.action.requires_admin && host && !host.elevated;
    const fix = f.action && liveCard
      ? `<button class="fix-btn" type="button" data-fix="${i}" title="${esc(fixDescription(f.action))}">${I.bolt}${esc(f.action.label)}${admin ? '<span class="adm">ADMIN</span>' : ""}</button>`
      : "";
    const kb = f.kb ? `<a class="kb-link" data-kb href="${esc(f.kb.url)}" target="_blank" rel="noopener noreferrer">${I.book}${esc(f.kb.title)}</a>` : "";
    const fx = fix || kb ? `<div class="fx">${fix}${kb}<span class="fix-slot"></span></div>` : "";
    return `
      <div class="fr" data-label="${esc(f.label)}"><span class="fdot sev-${esc(f.severity)}" title="${esc(SEV_WORD[f.severity] || f.severity)}"></span>
        <span class="sr-only">${esc(SEV_WORD[f.severity] || f.severity)}:</span>
        <span class="fl">${esc(f.label)}${change ? badgeHtml(change) : ""}${delta}</span>
        <span class="fv">${esc(f.value)}</span>
        ${f.detail ? `<span class="fd">${esc(f.detail)}</span>` : ""}
        ${fx}
      </div>`;
  }

  function wireKb(a) {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      Promise.resolve(api.openLink(a.getAttribute("href"))).catch((err) => toast(errText(err)));
    });
  }

  function fixDescription(action) {
    const spec = fixCatalogue.find((x) => x.id === action.id);
    return spec ? spec.description : action.label;
  }

  function showEmpty() {
    resultsEl.innerHTML = `
      <div class="empty">
        ${I.radarBig}
        <h3>AWAITING SEQUENCE</h3>
        <p>Select modules on the left (or a preset), then run the sequence. Results stream in as each module finishes.
           Turn on PREVIEW to see what the repair and update modules would change first. Every run is saved to History
           with its log, and the next run on this machine shows what changed.</p>
      </div>`;
  }

  /** Repaint the report pane from the live run (after viewing a saved one). */
  function renderLive() {
    viewing = null;
    resultsEl.innerHTML = "";
    setDiff(live.diff);
    if (!live.results.length) {
      setPhase("ready");
      statusText.textContent = "Idle";
      exportBtn.disabled = true;
      showEmpty();
      return;
    }
    topBanners(live.results, live.diff, "Since last run", true, live.report && live.report.likely, live.report && live.report.known_incidents).forEach((b) => resultsEl.appendChild(b));
    live.results.forEach((r) => {
      resultsEl.appendChild(buildCard(r, { live: true }));
      lastSev.set(r.module_id, statusOf(r));
    });
    cases.decorate(live.report,resultsEl);
    modulesEl.querySelectorAll(".mod").forEach((row) => {
      if (lastSev.has(row.dataset.id)) setRowSev(row, lastSev.get(row.dataset.id));
    });
    statusText.textContent = runSummary(live.results, !!(live.report && live.report.cancelled), live.results.length);
    exportBtn.disabled = false;
  }

  /* -------------------------- one-click fixes -------------------------- */
  async function onFix(btn, f, res) {
    if (running) { toast("Wait for the run to finish first."); return; }
    if (fixBusy) return;
    if (!(await confirmFix(f.action, f))) return;
    if (running || fixBusy) return;
    const slot = btn.parentElement.querySelector(".fix-slot");
    setFixBusy(true);
    slot.innerHTML = '<span class="fix-note busy"><span class="spin"></span>Running fix…</span>';
    const again = !["restart-computer", "cancel-restart"].includes(f.action.id) && recheckMode(res) !== null;
    let message = null;
    try {
      message = await api.runFix(f.action.id, f.action.target || null, remoteSafe, ticketValue());
      slot.innerHTML = `<span class="fix-note ok">${I.okc}${esc(message)}</span>` + (again ? '<span class="fix-note busy">Re-checking…</span>' : "");
    } catch (e) {
      slot.innerHTML = `<span class="fix-note err">${I.xc}${esc(errText(e))}</span>`;
    }
    try {
      if (message != null) {
        toast(message);
        if (f.action.id === "restart-computer") restartState = "scheduled";
        if (f.action.id === "cancel-restart") restartState = null;
        if (again && !(await recheck(res, message))) {
          slot.querySelectorAll(".fix-note.busy").forEach((n) => n.remove());
          const warning = document.createElement("span");
          warning.className = "fix-note err";
          warning.textContent = "The fix finished, but the re-check couldn't finish. Run the check again.";
          slot.appendChild(warning);
        }
      }
    } finally {
      setFixBusy(false);
    }
  }

  /** The fix and its re-check form one operation: a new run must not clear
   *  the live report while either is still using it. */
  function setFixBusy(on) {
    fixBusy = on;
    setFixButtons(!on);
    syncRows();
    el("toSelf").disabled = on || running;
    for (const id of ["ssGo", "ssTech"]) {
      const button = el(id);
      if (button) button.disabled = on || running;
    }
  }

  function setFixButtons(on) {
    document.querySelectorAll(".fix-btn, .ss-fix").forEach((b) => { b.disabled = !on; });
  }

  /** How a result may be re-checked after a fix. A check just runs again. A
   *  module that changes the machine never does: nobody confirmed a second
   *  run, so its preview is refreshed as a preview, and the record of a real
   *  run is left as it is (null). */
  function recheckMode(res) {
    const m = catalogue.find((x) => x.id === res.module_id);
    if (m && !m.mutating) return "check";
    return res.preview ? "preview" : null;
  }

  /** Run one module again (not saved to history) and swap its result in. */
  async function recheck(old, note) {
    const moduleId = old.module_id;
    const how = recheckMode(old);
    if (!how) return null;
    let res;
    try {
      res = await api.recheck(moduleId, { preview: how === "preview", remoteSafe, target: destination.trim() || null });
    } catch (e) {
      toast("Re-check failed: " + errText(e));
      return null;
    }
    if (!res) return null;
    logs.set(moduleId, res.log || []);
    const i = live.results.findIndex((r) => r.module_id === moduleId);
    if (i >= 0) live.results[i] = res;
    if (live.report) {
      const j = live.report.results.findIndex((r) => r.module_id === moduleId);
      if (j >= 0) live.report.results[j] = res;
      // Never export the old diagnosis or verdict if refreshing fails.
      live.report.likely = [];
      delete live.report.exit_code;
      live.diff = null;
      try {
        const updated = await api.refreshReport(live.report);
        live.report = updated.report;
        live.results = updated.report.results;
        live.diff = updated.diff || null;
      } catch (e) {
        toast("The check finished, but the report couldn't be refreshed: " + errText(e));
      }
    }
    setDiff(live.diff);
    lastSev.set(moduleId, statusOf(res));
    const row = modulesEl.querySelector(`.mod[data-id="${CSS.escape(moduleId)}"]`);
    if (row) setRowSev(row, statusOf(res));
    if (mode === "tech" && !viewing) {
      const old = resultsEl.querySelector(`.card[data-mod="${CSS.escape(moduleId)}"]`);
      const fresh = buildCard(res, { live: true, note });
      fresh.classList.add("flash");
      if (old) old.replaceWith(fresh);
      else resultsEl.appendChild(fresh);
      statusText.textContent = runSummary(live.results, !!(live.report && live.report.cancelled), live.results.length);
      refreshLiveBanners();
      applyBadges();
    }
    return res;
  }

  async function confirmFix(action, f) {
    // What it would do on this PC, when the engine can say (a preview
    // changes nothing). A shell without previews just shows the description.
    let would = "";
    if (api.previewFix) {
      try { would = String(await api.previewFix(action.id, action.target || null, remoteSafe) || ""); } catch (_) { would = ""; }
    }
    let notice = "";
    if (action.requires_admin && host && !host.elevated) {
      notice = host.platform === "windows"
        ? `<div class="warnbox">${I.shield}<div><p><b>Needs administrator rights.</b> It will stop with an error until ITriage runs elevated.</p>
             ${host.can_relaunch_elevated ? '<button class="bk-btn xs" data-x="relaunch" type="button">Relaunch as admin</button>' : ""}</div></div>`
        : `<div class="notebox">${I.shield}<p>Needs root: you'll be asked for your password.</p></div>`;
    }
    const spec = fixCatalogue.find((x) => x.id === action.id) || {};
    if (spec.disruptive && remoteSafe) {
      notice += `<div class="warnbox">${I.shield}<div><p><b>Remote-safe mode is on.</b> This fix could drop the session or restart the PC, so it will be refused. Switch REMOTE-SAFE off first.</p></div></div>`;
    } else if (spec.disruptive) {
      notice += `<div class="notebox">${I.warn}<p>This can drop a remote session or restart the PC.</p></div>`;
    }
    const log = host && host.platform === "linux" ? "syslog" : "the Windows Application event log";
    return modal({
      title: `${I.bolt} ${esc(action.label)}`,
      body: `
        <p>${esc(fixDescription(action))}</p>
        ${would && would !== "Preview: " + fixDescription(action).replace(/\.$/, "") + ". Nothing was changed." ? `<p class="fix-preview">${esc(would)}</p>` : ""}
        <ul><li><b>${esc(f.label)}</b>: ${esc(f.value)}</li></ul>
        ${notice}
        <p>It's recorded in the audit log and in ${log}.</p>`,
      actions: [
        { label: "Cancel", value: false, focus: true },
        { label: notice && host.platform === "windows" ? "Run anyway" : "Run fix", hot: true, value: true },
      ],
      onMount: (scrim, close) => {
        const rl = scrim.querySelector('[data-x="relaunch"]');
        if (rl) rl.onclick = () => { close(false); relaunch(); };
      },
    });
  }

  /* -------------------------- compare ---------------------------- */
  function setDiff(diff) {
    diffIndex = new Map((diff ? diff.changes : []).map((c) => [c.module_id + "\n" + c.label, c]));
    metricIndex = new Map((diff && diff.metrics ? diff.metrics : []).map((m) => [m.module_id + "\n" + m.label, m]));
  }
  function changeFor(moduleId, label) {
    return diffIndex.get(moduleId + "\n" + label);
  }
  function metricFor(moduleId, label) {
    return metricIndex.get(moduleId + "\n" + label);
  }
  /** "38 ms", "34%", "2% free", "15.2 days" (mirrors report::metric_text). */
  function metricText(value, unit) {
    const v = Math.abs(value - Math.round(value)) < 0.05 ? String(Math.round(value)) : value.toFixed(1);
    if (unit === "%") return `${v}%`;
    if (unit === "% free") return `${v}% free`;
    if (unit === "days" && v === "1") return "1 day";
    return unit ? `${v} ${unit}` : v;
  }
  function badgeHtml(c) {
    if (c.kind === "new") return '<span class="dbadge new" title="Not a problem last run">NEW</span>';
    if (c.kind === "changed") {
      return RANK[c.after] > RANK[c.before]
        ? '<span class="dbadge worse" title="Worse than last run">WORSE</span>'
        : '<span class="dbadge better" title="Better than last run">BETTER</span>';
    }
    if (c.kind === "ongoing") return '<span class="dbadge still" title="A problem last run too">STILL</span>';
    if (c.kind === "resolved" && c.after) return '<span class="dbadge better" title="A problem last run">BETTER</span>';
    return "";
  }
  function deltaHtml(mc) {
    return `<span class="mdelta ${esc(mc.trend)}" title="Was ${esc(metricText(mc.before, mc.unit))} last run">${mc.delta > 0 ? "+" : ""}${esc(metricText(mc.delta, mc.unit))}</span>`;
  }
  /** Badge the cards already on screen once the comparison arrives. */
  function applyBadges() {
    resultsEl.querySelectorAll(".card[data-mod]").forEach((card) => {
      card.querySelectorAll(".fr[data-label]").forEach((row) => {
        const fl = row.querySelector(".fl");
        if (!fl) return;
        fl.querySelectorAll(".dbadge, .mdelta").forEach((b) => b.remove());
        const c = changeFor(card.dataset.mod, row.dataset.label);
        if (c) fl.insertAdjacentHTML("beforeend", badgeHtml(c));
        const mc = metricFor(card.dataset.mod, row.dataset.label);
        if (mc && mc.trend !== "same") fl.insertAdjacentHTML("beforeend", deltaHtml(mc));
      });
    });
  }

  const KIND_WORD = { new: "new", resolved: "resolved", changed: "changed", ongoing: "still failing" };

  /** The banners above the cards: restart needed, preview, and what changed. */
  function topBanners(results, diff, label, liveRun, likely, incidents) {
    return [incidentBanner(incidents), liveRun ? restartBanner(results) : null, previewBanner(results, liveRun), likelyBanner(likely), diff ? diffBanner(diff, label) : null].filter(Boolean);
  }

  /** "Matches a known incident": the site's incident feed names an outage
   *  this run's findings (or this PC's subnet) fit. It goes first. */
  function incidentBanner(incidents) {
    if (!incidents || !incidents.length) return null;
    const box = document.createElement("div");
    box.className = "banner incident";
    box.innerHTML = `
      <div class="banner-row">
        <span class="ttl">${I.alert}Matches a known incident</span>
        <span class="sub">Attach this report to it and stop troubleshooting this PC on its own.</span>
      </div>
      <ol class="likely-list">${incidents
        .map((k) => `
          <li>
            <p class="cause"><b>${esc(k.id)}</b> ${esc(k.title)}${k.url ? ` <a class="kb-link" data-kb href="${esc(k.url)}" target="_blank" rel="noopener noreferrer">${I.book}Status page</a>` : ""}</p>
            <p class="why"><b>Because</b>${esc(k.because)}</p>
          </li>`)
        .join("")}</ol>`;
    return box;
  }

  /** "Likely cause": what the engine's rules make of the findings, each
   *  with the findings it rests on and what to do next. */
  function likelyBanner(insights) {
    if (!insights || !insights.length) return null;
    const box = document.createElement("div");
    box.className = "banner likely";
    box.innerHTML = `
      <div class="banner-row">
        <span class="ttl">${I.bulb}Likely cause</span>
        <span class="sub">Worked out from the findings below, which it names so you can check it.</span>
      </div>
      <ol class="likely-list">${insights
        .map((i) => `
          <li class="sev-${esc(i.severity)}">
            <p class="cause"><span class="fdot sev-${esc(i.severity)}"></span>${esc(i.cause)}</p>
            ${(i.evidence || []).length ? `<p class="why"><b>Because</b>${i.evidence.map(esc).join("; ")}</p>` : ""}
            <p class="next"><b>Next</b>${esc(i.next)}</p>
          </li>`)
        .join("")}</ol>`;
    return box;
  }

  /** Refresh every derived banner after a re-check, including comparison. */
  function refreshLiveBanners() {
    if (mode !== "tech" || viewing) return;
    resultsEl.querySelectorAll(":scope > .banner").forEach((b) => b.remove());
    const first = resultsEl.querySelector(".card");
    topBanners(live.results, live.diff, "Since last run", true, live.report && live.report.likely, live.report && live.report.known_incidents)
      .forEach((b) => resultsEl.insertBefore(b, first));
  }

  function diffBanner(diff, label) {
    const box = document.createElement("div");
    box.className = "banner diff";
    const metrics = diff.metrics || [];
    const better = metrics.filter((m) => m.trend === "better").length;
    const worse = metrics.filter((m) => m.trend === "worse").length;
    const ongoing = diff.ongoing || 0;
    const counts = [
      diff.new_issues ? `<span class="count new">${diff.new_issues} new</span>` : "",
      diff.resolved ? `<span class="count resolved">${diff.resolved} resolved</span>` : "",
      diff.changed ? `<span class="count changed">${diff.changed} changed</span>` : "",
      ongoing ? `<span class="count ongoing">${ongoing} still failing</span>` : "",
      worse ? `<span class="count worse">${worse} measurement${worse === 1 ? "" : "s"} worse</span>` : "",
      better ? `<span class="count better">${better} better</span>` : "",
    ].join("") || '<span class="count none">no change in problems</span>';
    const changes = (diff.changes || [])
      .map((c) => `
        <li><span class="k ${esc(c.kind)}">${esc(KIND_WORD[c.kind] || c.kind)}</span>
          <span class="w">${esc(c.label)} · ${esc(c.value)}<small>${esc(c.module)} · ${sevWord(c.before)} → ${sevWord(c.after)}${c.was ? " · was: " + esc(c.was) : ""}</small></span></li>`)
      .join("");
    const moved = metrics.filter((m) => m.trend !== "same");
    const same = metrics.length - moved.length;
    const mrows = moved
      .map((m) => `
        <tr><td>${esc(m.label)}<small>${esc(m.module)}</small></td>
          <td class="num">${esc(metricText(m.before, m.unit))}</td><td class="num">${esc(metricText(m.after, m.unit))}</td>
          <td class="num ${esc(m.trend)}">${m.delta > 0 ? "+" : ""}${esc(metricText(m.delta, m.unit))} · ${m.trend}</td></tr>`)
      .join("");
    const section = (title, body) => (body ? `<div class="dsec"><h4>${title}</h4>${body}</div>` : "");
    const added = diff.added || [], removed = diff.removed || [], gaps = diff.gaps || [];
    const details =
      section("Problems", changes ? `<ul class="diff-list">${changes}</ul>` : "") +
      section("Measurements",
        (mrows ? `<div class="mwrap"><table class="mtable"><thead><tr><th>Measurement</th><th>Before</th><th>After</th><th>Change</th></tr></thead><tbody>${mrows}</tbody></table></div>` : "") +
        (same ? `<p class="dnote">${same} measurement${same === 1 ? "" : "s"} about the same.</p>` : "")) +
      section("Checks",
        (added.length ? `<p class="dnote">Only this time: ${esc(added.join(", "))}</p>` : "") +
        (removed.length ? `<p class="dnote">Only last time: ${esc(removed.join(", "))}</p>` : "")) +
      section("Gaps", gaps.length ? `<ul class="gap-list">${gaps.map((g) => `<li>${esc(g)}</li>`).join("")}</ul>` : "");
    box.innerHTML = `
      <div class="banner-row">
        <span class="ttl">${esc(label || "Since last run")}</span>
        <span class="sub">${esc(fmtLocal(diff.against))}</span>
        <span class="counts">${counts}</span>
        <span class="grow"></span>
        ${details ? '<button class="bk-btn xs" type="button" data-x="toggle" aria-expanded="false">Details</button>' : ""}
      </div>
      <div class="diff-details" hidden>${details}</div>`;
    const t = box.querySelector('[data-x="toggle"]');
    if (t) {
      t.onclick = () => {
        const d = box.querySelector(".diff-details");
        d.hidden = !d.hidden;
        t.setAttribute("aria-expanded", d.hidden ? "false" : "true");
        t.textContent = d.hidden ? "Details" : "Hide";
      };
    }
    return box;
  }
  function sevWord(s) {
    return s ? s : "gone";
  }

  function previewBanner(results, liveRun) {
    const n = results.filter((r) => r.preview).length;
    if (!n) return null;
    const box = document.createElement("div");
    box.className = "banner preview";
    box.innerHTML = `
      <div class="banner-row">
        <span class="ttl">${I.eye}Preview</span>
        <span class="sub">${n} module${n === 1 ? "" : "s"} said what ${n === 1 ? "it" : "they"} would change. Nothing was changed.</span>
        <span class="grow"></span>
        ${liveRun && previewMode ? '<button class="bk-btn xs hot" type="button" data-x="real">Turn preview off</button>' : ""}
      </div>`;
    const b = box.querySelector('[data-x="real"]');
    if (b) {
      b.onclick = () => {
        el("optPreview").checked = false;
        setPreview(false);
        b.remove();
        toast("Preview is off: the next run makes the changes");
      };
    }
    return box;
  }

  function restartBanner(results) {
    const need = results.filter((r) => r.restart_required && !r.preview);
    if (!need.length) return null;
    const box = document.createElement("div");
    box.className = "banner restart";
    const render = () => {
      const scheduled = restartState === "scheduled";
      box.innerHTML = `
        <div class="banner-row">
          <span class="ttl">${I.power}${scheduled ? "Restart scheduled" : "Restart needed"}</span>
          <span class="sub">${scheduled
            ? "This PC restarts within a minute. The signed-in user was warned to save their work."
            : "To finish: " + esc(need.map((r) => r.title).join(", "))}</span>
          <span class="grow"></span>
          ${scheduled
            ? '<button class="bk-btn xs" type="button" data-x="cancel">Cancel restart</button>'
            : `<button class="bk-btn xs hot" type="button" data-x="restart"${remoteSafe ? ' disabled title="Remote-safe mode is on"' : ""}>Restart in 60 s</button>
               <button class="bk-btn xs" type="button" data-x="later">Later</button>`}
        </div>`;
      const go = box.querySelector('[data-x="restart"]');
      if (go) {
        go.onclick = async () => {
          if (running || fixBusy) return;
          const ok = await modal({
            title: `${I.power} Restart this PC`,
            body: `<p>Restarts in 60 seconds. The signed-in user sees this message:</p>
              <ul><li>${esc(RESTART_MSG)}</li></ul>
              <div class="notebox">${I.warn}<p>A remote session will disconnect. Cancel restart stops it within the minute.</p></div>`,
            actions: [{ label: "Not now", value: false, focus: true }, { label: "Restart in 60 s", hot: true, value: true }],
          });
          if (!ok || running || fixBusy) return;
          setFixBusy(true);
          try {
            toast(await api.runFix("restart-computer", null, remoteSafe, ticketValue()));
            restartState = "scheduled";
            render();
          } catch (e) {
            toast(errText(e));
          } finally {
            setFixBusy(false);
          }
        };
      }
      const cancel = box.querySelector('[data-x="cancel"]');
      if (cancel) {
        cancel.onclick = async () => {
          if (running || fixBusy) return;
          setFixBusy(true);
          try {
            toast(await api.runFix("cancel-restart", null, remoteSafe, ticketValue()));
            restartState = null;
            render();
          } catch (e) {
            toast(errText(e));
          } finally {
            setFixBusy(false);
          }
        };
      }
      const later = box.querySelector('[data-x="later"]');
      if (later) later.onclick = () => box.remove();
    };
    render();
    return box;
  }

  /* ------------------------ report viewer ------------------------ */
  function showReport(report, diff, source, path) {
    if (running) { toast("Wait for the run to finish first."); return; }
    if (mode === "self") setMode("tech");
    viewing = { report, diff, source, path };
    resultsEl.innerHTML = "";
    setDiff(diff);
    logs.clear();
    const box = document.createElement("div");
    box.className = "banner viewing";
    const h = report.host || {};
    box.innerHTML = `
      <div class="banner-row">
        <span class="ttl">${source === "file" ? "Opened report" : source === "compare" ? "Comparison" : "Saved run"}</span>
        <span class="sub">${esc(h.hostname || "unknown host")} · ${esc(fmtLocal(report.generated))} · ${report.results.length} module${report.results.length === 1 ? "" : "s"}${report.profile ? " · " + esc(report.profile) : ""}${report.ticket ? " · ticket " + esc(report.ticket) : ""}${report.watch ? " · saved by watch mode: " + esc(report.watch) : ""}${report.cancelled ? " · cancelled" : ""}</span>
        <span class="grow"></span>
        <button class="bk-btn xs" type="button" data-x="back">${live.results.length ? "Back to this run" : "Close"}</button>
      </div>`;
    box.querySelector('[data-x="back"]').onclick = renderLive;
    resultsEl.appendChild(box);
    topBanners(report.results, diff, source === "compare" ? "Compared with" : "Since the run before", false, report.likely, report.known_incidents).forEach((b) => resultsEl.appendChild(b));
    report.results.forEach((r) => resultsEl.appendChild(buildCard(r, { live: false })));
    cases.decorate(report,resultsEl);
    if (diff) applyBadges();
    const worst = worstOf(report.results);
    statusEl.className = "status";
    statusText.textContent = `Viewing · ${report.results.length} module${report.results.length === 1 ? "" : "s"}` + (worst ? ` · worst: ${worst}` : "");
    announce(`Opened a saved report: ${statusText.textContent}.`);
    exportBtn.disabled = report.results.length === 0;
    resultsEl.scrollTop = 0;
  }

  async function openHistory() {
    const scrim = document.createElement("div");
    scrim.className = "drawer-scrim";
    const d = document.createElement("div");
    d.className = "drawer";
    d.setAttribute("role", "dialog");
    d.setAttribute("aria-modal", "true");
    d.setAttribute("aria-label", "Run history");
    d.innerHTML = `
      <div class="drawer-head"><h3>RUN HISTORY</h3><button class="bk-btn xs" data-x="close" type="button">Close</button></div>
      <p class="drawer-hint">Open a run, or tick two runs of the same PC to compare them (before and after a fix).</p>
      <div class="drawer-body"><div class="empty-note">Loading…</div></div>
      <div class="drawer-foot">
        <button class="bk-btn sm hot" data-x="compare" type="button" disabled>Compare 2 ticked</button>
        <button class="bk-btn sm" data-x="trends" type="button" title="How each measurement has moved over this PC's saved runs">${I.trend}Trends</button>
        <button class="bk-btn sm" data-x="open" type="button">${I.open}Open report</button>
        <button class="bk-btn sm" data-x="folder" type="button">Show folder</button>
      </div>`;
    let unlayer = () => {};
    const close = () => { scrim.remove(); d.remove(); document.removeEventListener("keydown", onKey); unlayer(); };
    const onKey = (e) => { if (e.key === "Escape") close(); };
    scrim.onclick = close;
    d.querySelector('[data-x="close"]').onclick = close;
    d.querySelector('[data-x="open"]').onclick = () => { close(); fileInput.click(); };
    d.querySelector('[data-x="trends"]').onclick = () => { close(); openTrends(); };
    d.querySelector('[data-x="folder"]').onclick = () => Promise.resolve(api.openHistoryFolder()).catch((e) => toast(errText(e)));
    document.addEventListener("keydown", onKey);
    document.body.append(scrim, d);
    unlayer = openLayer([scrim, d]);
    d.querySelector('[data-x="close"]').focus();

    let list = [];
    try { list = await api.listHistory(); } catch (e) { toast(errText(e)); }
    const body = d.querySelector(".drawer-body");
    if (!list.length) {
      body.innerHTML = '<div class="empty-note">No saved runs yet. Every run is saved here automatically.</div>';
      return;
    }
    const current = viewing && viewing.path;
    body.innerHTML = list
      .map((m, i) => `
        <div class="hist-row">
          <input class="pick" type="checkbox" data-pick="${i}" aria-label="Tick to compare">
          <button class="hist${current === m.path ? " current" : ""}" type="button" data-i="${i}">
            <span class="when">${esc(fmtLocal(m.evidence_updated || m.generated))}${m.evidence_updated ? " · case updated" : ""}</span>
            <span class="chip sev-${esc(m.worst)}">${esc(m.worst)}</span>
            <span class="what">${esc(m.hostname)} · ${m.modules} module${m.modules === 1 ? "" : "s"}${m.ticket ? " · " + esc(m.ticket) : ""}${m.watch ? " · watch: " + esc(m.watch) : ""}${m.cancelled ? " · cancelled" : ""}</span>
          </button>
        </div>`)
      .join("");
    body.querySelectorAll(".hist").forEach((b) => {
      b.onclick = async () => {
        const m = list[Number(b.dataset.i)];
        try {
          const report = await api.loadReport(m.path);
          const diff = await api.compareWithPrevious(report);
          close();
          showReport(report, diff, "history", m.path);
        } catch (e) {
          toast(errText(e));
        }
      };
    });
    const picks = [];
    const compareBtn = d.querySelector('[data-x="compare"]');
    body.querySelectorAll(".pick").forEach((c) => {
      c.onchange = () => {
        const i = Number(c.dataset.pick);
        if (c.checked) {
          picks.push(i);
          if (picks.length > 2) {
            const drop = picks.shift();
            const old = body.querySelector(`.pick[data-pick="${drop}"]`);
            if (old) old.checked = false;
          }
        } else {
          picks.splice(picks.indexOf(i), 1);
        }
        compareBtn.disabled = picks.length !== 2;
      };
    });
    compareBtn.onclick = async () => {
      if (picks.length !== 2) return;
      try {
        const [a, b] = await Promise.all(picks.map((i) => api.loadReport(list[i].path)));
        const diff = await api.compareReports(a, b);
        const newer = a.generated >= b.generated ? a : b;
        const path = list[picks[a.generated >= b.generated ? 0 : 1]].path;
        close();
        showReport(newer, diff, "compare", path);
      } catch (e) {
        toast(errText(e));
      }
    };
  }

  /* ---------------------------- trends ----------------------------- */
  /** Better, worse or the same from the first point to the last. */
  function trendWord(s) {
    const first = s.points[0].value, last = s.points[s.points.length - 1].value;
    const moved = last - first;
    const floor = { ms: 2, "%": 1, "% free": 1, days: 0.5 }[s.unit] || 0;
    if (Math.abs(moved) <= Math.max(floor, Math.abs(first) * 0.1)) return "about the same";
    return (moved > 0) === s.higher_is_worse ? "worse" : "better";
  }

  function trendNote(s) {
    const first = s.points[0], last = s.points[s.points.length - 1];
    return `${metricText(last.value, s.unit)} now, ${metricText(first.value, s.unit)} on ${fmtLocal(first.generated)}: ${trendWord(s)} over ${s.points.length} runs.`;
  }

  /** One measurement over this PC's saved runs: a picker, a line chart with
   *  a crosshair readout, and the same numbers as a table. */
  async function openTrends() {
    let series = [];
    try { series = (await api.trends()) || []; } catch (e) { toast(errText(e)); return; }
    series = series.filter((s) => s.points && s.points.length >= 2);
    if (!series.length) {
      toast("No trends yet: a measurement needs at least two saved runs of this PC.");
      return;
    }
    const options = series.map((s, i) => `<option value="${i}">${esc(s.module)} · ${esc(s.label)}</option>`).join("");
    modal({
      title: `${I.trend} Trends`,
      cls: "wide",
      body: `
        <p>How one measurement has moved over the saved runs of ${esc(host ? host.hostname : "this PC")}.</p>
        <select class="trend-pick" aria-label="Measurement">${options}</select>
        <p class="trend-note" aria-live="polite"></p>
        <div class="trend-chart" tabindex="0" role="img"></div>
        <details class="trend-table"><summary>The same numbers as a table</summary><div class="mwrap"></div></details>`,
      actions: [{ label: "Close", value: true, focus: true }],
      onMount: (scrim) => {
        const pick = scrim.querySelector(".trend-pick");
        const show = () => {
          const s = series[Number(pick.value)];
          scrim.querySelector(".trend-note").textContent = trendNote(s);
          drawTrend(scrim.querySelector(".trend-chart"), s);
          trendTable(scrim.querySelector(".trend-table .mwrap"), s);
        };
        // Open on what got worse, if anything did.
        const worse = series.findIndex((s) => trendWord(s) === "worse");
        if (worse > 0) pick.value = String(worse);
        pick.onchange = show;
        requestAnimationFrame(show);
      },
    });
  }

  function trendTable(box, s) {
    const table = document.createElement("table");
    table.className = "mtable";
    table.innerHTML = "<thead><tr><th>Run</th><th>Value</th><th>Result</th></tr></thead>";
    const body = document.createElement("tbody");
    s.points.slice().reverse().forEach((p) => {
      const tr = document.createElement("tr");
      [fmtLocal(p.generated), metricText(p.value, s.unit), p.severity].forEach((text, i) => {
        const td = document.createElement("td");
        td.textContent = text;
        if (i === 1) td.className = "num";
        tr.appendChild(td);
      });
      body.appendChild(tr);
    });
    table.appendChild(body);
    box.replaceChildren(table);
  }

  /** A single-series line over time. The line wears the theme's accent; a
   *  run that was a warning or worse is marked in that colour, and says so
   *  in the readout and the table, never by colour alone. */
  function drawTrend(box, s) {
    const NS = "http://www.w3.org/2000/svg";
    const W = Math.max(320, box.clientWidth || 640), H = 230;
    const pad = { l: 52, r: 20, t: 16, b: 30 };
    const svg = (tag, attrs, parent) => {
      const n = document.createElementNS(NS, tag);
      Object.keys(attrs || {}).forEach((k) => n.setAttribute(k, attrs[k]));
      if (parent) parent.appendChild(n);
      return n;
    };
    const pts = s.points.map((p) => ({ t: Date.parse(p.generated), v: p.value, sev: p.severity, when: p.generated }));
    const t0 = pts[0].t, t1 = pts[pts.length - 1].t;
    const byTime = Number.isFinite(t0) && Number.isFinite(t1) && t1 > t0;
    // Round numbers on the axis: a step of 1, 2 or 5 times a power of ten.
    let min = Math.min(...pts.map((p) => p.v)), max = Math.max(...pts.map((p) => p.v));
    // A flat line still needs a scale; a count or a share doesn't go below zero.
    if (min === max) { max += 1; if (min >= 1 || min < 0) min -= 1; }
    const raw = (max - min) / 3, mag = Math.pow(10, Math.floor(Math.log10(raw))), n = raw / mag;
    const step = (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * mag;
    let lo = Math.floor(min / step) * step;
    const hi = Math.ceil(max / step) * step;
    if (min >= 0) lo = Math.max(0, lo);
    const ticks = [];
    for (let t = lo; t <= hi + step / 1000; t += step) ticks.push(Math.round(t / step) * step);
    const x = (p, i) => pad.l + (byTime ? (p.t - t0) / (t1 - t0) : i / (pts.length - 1)) * (W - pad.l - pad.r);
    const y = (v) => pad.t + (1 - (v - lo) / (hi - lo)) * (H - pad.t - pad.b);

    const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, class: "trend-svg", "aria-hidden": "true" });
    // Recessive grid: a hairline per step, with the value it stands for.
    ticks.forEach((v) => {
      const gy = y(v);
      svg("line", { x1: pad.l, x2: W - pad.r, y1: gy, y2: gy, class: "grid" }, root);
      svg("text", { x: pad.l - 8, y: gy + 4, class: "axis", "text-anchor": "end" }, root).textContent = metricText(v, s.unit === "% free" ? "%" : s.unit);
    });
    const day = (iso) => { const d = new Date(iso); return Number.isNaN(d.getTime()) ? "" : `${d.getMonth() + 1}/${d.getDate()}`; };
    svg("text", { x: pad.l, y: H - 8, class: "axis" }, root).textContent = day(pts[0].when);
    svg("text", { x: W - pad.r, y: H - 8, class: "axis", "text-anchor": "end" }, root).textContent = day(pts[pts.length - 1].when);

    svg("path", { d: pts.map((p, i) => `${i ? "L" : "M"}${x(p, i).toFixed(1)} ${y(p.v).toFixed(1)}`).join(" "), class: "line" }, root);
    const cross = svg("line", { y1: pad.t, y2: H - pad.b, class: "cross", visibility: "hidden" }, root);
    const dots = pts.map((p, i) => svg("circle", { cx: x(p, i), cy: y(p.v), r: 4, class: `dot sev-${p.sev}` }, root));
    // The latest value is the one people came for: label it on the chart.
    const last = pts[pts.length - 1];
    svg("text", { x: W - pad.r, y: Math.max(pad.t + 10, y(last.v) - 10), class: "value", "text-anchor": "end" }, root).textContent = metricText(last.v, s.unit);

    const tip = document.createElement("div");
    tip.className = "trend-tip";
    tip.hidden = true;
    box.replaceChildren(root, tip);
    box.setAttribute("aria-label", `${s.module}, ${s.label}: ${trendNote(s)} Use the left and right arrow keys to read each run.`);

    let at = -1;
    const point = (i) => {
      at = i;
      dots.forEach((d, j) => d.setAttribute("r", j === i ? 6 : 4));
      if (i < 0) { cross.setAttribute("visibility", "hidden"); tip.hidden = true; return; }
      const p = pts[i], px = x(p, i);
      cross.setAttribute("x1", px); cross.setAttribute("x2", px);
      cross.setAttribute("visibility", "visible");
      tip.replaceChildren();
      const value = document.createElement("b");
      value.textContent = metricText(p.v, s.unit);
      const rest = document.createElement("span");
      rest.textContent = `${fmtLocal(p.when)} · ${p.sev}`;
      tip.append(value, rest);
      tip.hidden = false;
      const scale = (box.clientWidth || W) / W;
      const left = clamp(px * scale - tip.offsetWidth / 2, 0, Math.max(0, (box.clientWidth || W) - tip.offsetWidth));
      tip.style.left = `${left}px`;
      tip.style.top = `${Math.max(0, y(p.v) * scale - tip.offsetHeight - 12)}px`;
    };
    // The pointer only has to be nearest in time, never on the line.
    box.onpointermove = (e) => {
      const r = box.getBoundingClientRect();
      const px = ((e.clientX - r.left) / r.width) * W;
      let best = 0;
      pts.forEach((p, i) => { if (Math.abs(x(p, i) - px) < Math.abs(x(pts[best], best) - px)) best = i; });
      point(best);
    };
    box.onpointerleave = () => point(-1);
    box.onblur = () => point(-1);
    box.onkeydown = (e) => {
      if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
      e.preventDefault();
      const next = at < 0 ? pts.length - 1 : at + (e.key === "ArrowRight" ? 1 : -1);
      point(clamp(next, 0, pts.length - 1));
    };
  }

  async function onFilePicked() {
    const file = fileInput.files && fileInput.files[0];
    fileInput.value = "";
    if (!file) return;
    if (file.size > 20 * 1024 * 1024) { toast("That file is too big to be an ITriage report."); return; }
    try {
      const text = await file.text();
      const r = await api.importReport(text);
      showReport(r.report, r.diff, "file");
      toast(r.saved ? "Report opened and added to history" : "Report opened");
    } catch (e) {
      toast(errText(e));
    }
  }

  /* --------------------------- export ------------------------------ */
  function toggleMenu(force) {
    const open = force === undefined ? exportMenu.hidden : force;
    if (open && exportBtn.disabled) return;
    exportMenu.hidden = !open;
    exportBtn.setAttribute("aria-expanded", open ? "true" : "false");
    if (open) exportMenu.querySelector("button").focus();
  }

  /** The report the user is looking at: a saved one, or the live run. */
  function currentReport() {
    if (viewing) return { report: viewing.report, diff: viewing.diff };
    const report = live.report || {
      schema: 1,
      generated: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
      host,
      profile: profile && profile.source !== "built-in" ? profile.name : null,
      cancelled: false,
      results: live.results,
    };
    return { report, diff: live.diff };
  }

  async function doExport(fmt) {
    const { report, diff } = currentReport();
    if (!report.results.length) return;
    if (fmt === "plain") copy(await ticketText(report, diff, false), "Ticket text copied");
    else if (fmt === "transcript") copy(await ticketText(report, diff, true), "Full transcript copied");
    else if (fmt === "md") copy(markdown(report, diff), "Markdown copied");
    else if (fmt === "json") copy(JSON.stringify(report, null, 2), "JSON report copied");
    else if (fmt === "rich") copyRich(richHtml(report, diff), await ticketText(report, diff, false));
  }

  /** The plain-text report. In the app it's the engine's rendering, the same
   *  text the command line prints and the history folder keeps, so a ticket
   *  reads the same wherever it came from. plainText() below stands in for
   *  it in the browser preview. */
  async function ticketText(report, diff, withLogs) {
    try {
      return await api.reportText(report, diff, withLogs);
    } catch (_) {
      return plainText(report, diff, withLogs);
    }
  }

  function hostLine(report) {
    const h = report.host || {};
    const parts = [h.hostname, h.os, h.elevated ? "elevated" : "standard user"].filter(Boolean);
    if (report.profile) parts.push("profile: " + report.profile);
    return parts.join(" · ");
  }
  function diffLine(diff) {
    if (!diff) return "";
    const bits = [];
    if (diff.new_issues) bits.push(`${diff.new_issues} new`);
    if (diff.resolved) bits.push(`${diff.resolved} resolved`);
    if (diff.changed) bits.push(`${diff.changed} changed`);
    if (diff.ongoing) bits.push(`${diff.ongoing} still failing`);
    const ms = diff.metrics || [];
    const better = ms.filter((m) => m.trend === "better").length, worse = ms.filter((m) => m.trend === "worse").length;
    if (better + worse) bits.push(`${better} measurement${better === 1 ? "" : "s"} better, ${worse} worse`);
    return `Since the last run (${fmtUtc(diff.against)}): ${bits.length ? bits.join(", ") : "no change in problems"}`;
  }

  /** Warnings, criticals and failures: NetTriage's KEY FINDINGS. */
  function keyFindings(report) {
    const out = [];
    report.results.forEach((r) => {
      if (r.error) out.push({ tag: "FAILED", sev: "critical", text: `${r.title}: ${r.error}` });
      r.findings.forEach((f) => {
        if (RANK[f.severity] >= 2) out.push({ tag: f.severity === "critical" ? "CRIT" : "WARN", sev: f.severity, text: `${r.title}: ${f.label}: ${f.value}` });
      });
    });
    return out;
  }

  /** Compare-NetTriage's BEFORE AND AFTER text (mirrors report::render_diff). */
  function diffText(diff, hostname) {
    const tag = { ok: "OK", info: "INFO", warning: "WARN", critical: "CRIT" };
    const lines = ["BEFORE AND AFTER", `Computer  ${hostname}`, `Before    ${fmtUtc(diff.against)}`, `After     ${fmtUtc(diff.generated || "")}`, "", "CHECK RESULTS",
      `Resolved ${diff.resolved || 0} · New ${diff.new_issues || 0} · Changed ${diff.changed || 0} · Still failing ${diff.ongoing || 0} · Added ${(diff.added || []).length} · Removed ${(diff.removed || []).length}`];
    (diff.changes || []).forEach((c) => {
      lines.push(`- ${(KIND_WORD[c.kind] || c.kind).padEnd(13)} ${c.module}: ${c.label}  (${tag[c.before] || "—"} → ${tag[c.after] || "—"}) ${c.value}`);
      if (c.was) lines.push(`                was: ${c.was}`);
    });
    if ((diff.added || []).length) lines.push(`- Added         ${diff.added.join(", ")}`);
    if ((diff.removed || []).length) lines.push(`- Removed       ${diff.removed.join(", ")}`);
    lines.push("", "LATENCY AND QUALITY");
    const ms = diff.metrics || [];
    const moved = ms.filter((m) => m.trend !== "same");
    moved.forEach((m) => lines.push(`- ${m.module}: ${m.label}  ${metricText(m.before, m.unit)} → ${metricText(m.after, m.unit)} (${m.delta > 0 ? "+" : ""}${metricText(m.delta, m.unit)}, ${m.trend})`));
    if (!ms.length) lines.push("- No measurements in common.");
    else if (ms.length > moved.length) lines.push(`- ${ms.length - moved.length} measurement${ms.length - moved.length === 1 ? "" : "s"} about the same`);
    if ((diff.gaps || []).length) { lines.push("", "GAPS"); diff.gaps.forEach((g) => lines.push(`- ${g}`)); }
    return lines.join("\n");
  }

  /** Event rows of a history check kept in a ticket export and in a card. */
  const EVENT_ROWS_IN_TICKET = 8, EVENT_ROWS_IN_CARD = 12;
  /** One event in the change timeline or the network authentication
   *  history: its label starts with the time it happened. */
  function isEventRow(moduleId, f) {
    return (moduleId === "system.changes" || moduleId === "net.wifi-auth") && /^\d{4}-\d\d-\d\dT/.test(f.label);
  }
  /** A result's findings for an export: each `{ f }`, with `{ more: n }`
   *  where event rows were left out. `all` keeps every row (transcript). */
  function exportRows(res, all) {
    const out = [];
    let events = 0, left = 0;
    const flush = () => { if (left) { out.push({ more: left }); left = 0; } };
    res.findings.forEach((f) => {
      if (!all && isEventRow(res.module_id, f) && RANK[f.severity] < 2) {
        if (++events > EVENT_ROWS_IN_TICKET) { left++; return; }
      } else {
        flush();
      }
      out.push({ f });
    });
    flush();
    return out;
  }
  const moreRows = (n) => `${n} more event row${n === 1 ? "" : "s"}: in the full transcript, the JSON report and the case bundle.`;

  /** What an investigation added to a report (guided steps, a recording, a
   *  working-PC comparison), one line each, for every text export. */
  function caseLines(report) {
    const out = [];
    if (report.role) out.push(`Workstation role: ${report.role}`);
    if (report.evidence_updated) out.push(`Latest evidence update: ${fmtUtc(report.evidence_updated)}`);
    if (report.runbook) {
      out.push(`Troubleshooting: ${report.runbook.id} — ${report.runbook.conclusion}`);
      (report.runbook.steps || []).forEach((step, i) => out.push(`  Phase ${i + 1}: ${step.reason} [${step.modules.join(", ")}]`));
    }
    if (report.recording) {
      const r = report.recording;
      out.push(`Recording: ${r.samples.length} sample(s), ${r.markers.length} marker(s), started ${fmtUtc(r.started)}`);
      r.markers.forEach((m) => out.push(`  ${fmtUtc(new Date(m.at_ms).toISOString())}: ${m.label}`));
    }
    if (report.baseline) {
      const b = report.baseline, seen = (v) => (v == null ? "not observed" : v);
      out.push(`Working-PC baseline: ${b.baseline_host} -> ${b.current_host}: ${b.differences.length} configuration difference(s)`);
      b.differences.slice(0, 15).forEach((d) => out.push(`  ${d.module} · ${d.label}: ${seen(d.baseline)} -> ${seen(d.current)}`));
      if (b.differences.length > 15) out.push(`  … and ${b.differences.length - 15} more, in the JSON report and the case bundle.`);
    }
    return out;
  }

  function plainText(report, diff, withLogs) {
    const lines = [`ITriage report — ${fmtUtc(report.generated)}`, hostLine(report)];
    if (report.ticket) lines.push(`Ticket: ${report.ticket}`);
    if (report.watch) lines.push(`Saved by watch mode: ${report.watch}`);
    lines.push(...caseLines(report));
    if (report.cancelled) lines.push("Run was cancelled before every module finished.");
    if (report.results.some((r) => r.preview)) lines.push("PREVIEW: modules that change the machine only said what they would do.");
    if (report.results.some((r) => r.restart_required && !r.preview)) lines.push("A restart is needed to finish the changes.");
    if (diff) lines.push(diffLine(diff));
    (report.known_incidents || []).forEach((k) => {
      lines.push(`MATCHES KNOWN INCIDENT ${k.id}: ${k.title}${k.url ? ` <${k.url}>` : ""}. Attach this report to it.`);
      lines.push(`  because ${k.because}`);
    });
    lines.push("=".repeat(52));
    if ((report.likely || []).length) {
      lines.push("LIKELY CAUSE");
      report.likely.forEach((i) => {
        lines.push(`- ${i.cause}`);
        if ((i.evidence || []).length) lines.push(`    Because: ${i.evidence.join("; ")}`);
        lines.push(`    Next: ${i.next}`);
      });
      lines.push("");
    }
    lines.push("KEY FINDINGS");
    const key = keyFindings(report);
    if (key.length) key.forEach((k) => lines.push(`- [${k.tag}] ${k.text}`));
    else lines.push("- Nothing needs attention.");
    lines.push("");
    report.results.forEach((res) => {
      const sev = res.error ? "FAILED" : statusOf(res).toUpperCase();
      lines.push(`[${sev}] ${res.title}${res.preview ? " (preview)" : ""}: ${res.error ? "couldn't run" : res.summary}`);
      if (res.error) {
        lines.push(`    error: ${res.error}`);
      } else {
        exportRows(res, withLogs).forEach(({ f, more }) => {
          if (more) { lines.push(`    … ${moreRows(more)}`); return; }
          const c = diff ? changeIn(diff, res.module_id, f.label) : null;
          lines.push(`    ${f.label}: ${f.value}${c && c.kind === "new" ? "  [NEW]" : ""}`);
          if (f.detail) lines.push(`        ${f.detail}`);
          if (f.kb) lines.push(`        KB: ${f.kb.title} <${f.kb.url}>`);
        });
      }
      const log = res.log && res.log.length ? res.log : logs.get(res.module_id) || [];
      if (withLogs && log.length) {
        lines.push("    log:");
        log.forEach((l) => lines.push(`      | ${l}`));
      }
      lines.push("");
    });
    if (diff) lines.push(diffText(diff, report.host ? report.host.hostname : ""));
    return lines.join("\n");
  }

  function markdown(report, diff) {
    const cell = (s) => String(s).replace(/\|/g, "\\|").replace(/\s*\n\s*/g, " ");
    const tag = { ok: "OK", info: "INFO", warning: "WARN", critical: "CRIT" };
    const out = [`## ITriage report · ${report.host ? report.host.hostname : ""}`, "", `${fmtUtc(report.generated)} · ${hostLine(report)}${report.ticket ? " · ticket " + cell(report.ticket) : ""}`];
    if (report.results.some((r) => r.preview)) out.push("", "> **Preview:** modules that change the machine only said what they would do.");
    if (diff) out.push("", `**${diffLine(diff)}**`);
    const investigation = caseLines(report);
    if (investigation.length) {
      out.push("", "### Investigation", "");
      // An indented line belongs to the one above it.
      investigation.forEach((l) => out.push(`${l.startsWith("  ") ? "  " : ""}- ${cell(l.trim())}`));
    }
    if ((report.likely || []).length) {
      out.push("", "### Likely cause", "");
      report.likely.forEach((i) => {
        out.push(`- **${cell(i.cause)}**`);
        if ((i.evidence || []).length) out.push(`  - Because: ${cell(i.evidence.join("; "))}`);
        out.push(`  - Next: ${cell(i.next)}`);
      });
    }
    const key = keyFindings(report);
    out.push("", "### Key findings", "");
    if (key.length) key.forEach((k) => out.push(`- **${k.tag}** ${cell(k.text)}`));
    else out.push("- Nothing needs attention.");
    report.results.forEach((res) => {
      const sev = res.error ? "FAILED" : (tag[statusOf(res)] || "INFO");
      out.push("", `### [${sev}] ${res.title}: ${res.error ? "couldn't run" : res.summary}`, "");
      if (res.error) {
        out.push(`> ${res.error}`);
        return;
      }
      out.push("| | Finding | Value |", "|---|---|---|");
      exportRows(res, false).forEach(({ f, more }) => {
        if (more) { out.push(`| | … | ${moreRows(more)} |`); return; }
        let value = cell(f.value);
        if (f.detail) value += `<br>${cell(f.detail)}`;
        if (f.kb) value += `<br>[${cell(f.kb.title)}](${f.kb.url})`;
        out.push(`| ${tag[f.severity] || "INFO"} | ${cell(f.label)} | ${value} |`);
      });
    });
    if (diff && (diff.metrics || []).some((m) => m.trend !== "same")) {
      out.push("", "### What moved since the last run", "", "| Measurement | Before | After | Change |", "|---|---|---|---|");
      diff.metrics.filter((m) => m.trend !== "same").forEach((m) => out.push(
        `| ${cell(m.module + ": " + m.label)} | ${metricText(m.before, m.unit)} | ${metricText(m.after, m.unit)} | ${m.delta > 0 ? "+" : ""}${metricText(m.delta, m.unit)} (${m.trend}) |`));
    }
    return out.join("\n") + "\n";
  }

  /** An HTML table with inline styles only: ticket editors (TeamDynamix,
   *  Outlook) keep inline styles and drop classes. */
  function richHtml(report, diff) {
    const color = { ok: "#1a7f37", info: "#57606a", warning: "#9a6700", critical: "#cf222e" };
    const base = "padding:4px 8px;border-top:1px solid #d0d7de;vertical-align:top";
    const sevCell = (s) =>
      `<td style="${base};color:${color[s] || color.info};font-weight:600;white-space:nowrap">${esc(String(s).toUpperCase())}</td>`;
    let rows = "";
    report.results.forEach((res) => {
      const s = res.error ? "critical" : statusOf(res);
      rows += `<tr><td colspan="3" style="padding:10px 8px 4px;border-top:2px solid #d0d7de;color:${color[s]}"><b>[${res.error ? "FAILED" : s.toUpperCase()}] ${esc(res.title)}</b> <span style="color:#1f2328">· ${esc(res.error ? "couldn't run" : res.summary)}</span></td></tr>`;
      if (res.error) {
        rows += `<tr>${sevCell("critical")}<td style="${base}" colspan="2">${esc(res.error)}</td></tr>`;
        return;
      }
      exportRows(res, false).forEach(({ f, more }) => {
        if (more) { rows += `<tr><td style="${base}"></td><td style="${base};color:#57606a" colspan="2">… ${esc(moreRows(more))}</td></tr>`; return; }
        const extra = (f.detail ? `<br><span style="color:#57606a">${esc(f.detail)}</span>` : "") +
          (f.kb ? `<br><a href="${esc(f.kb.url)}">${esc(f.kb.title)}</a>` : "");
        rows += `<tr>${sevCell(f.severity)}<td style="${base}">${esc(f.label)}</td><td style="${base}">${esc(f.value)}${extra}</td></tr>`;
      });
    });
    return `<div style="font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#1f2328">
      <p style="margin:0 0 6px"><b>ITriage report</b> · ${esc(fmtUtc(report.generated))}<br>${esc(hostLine(report))}${report.ticket ? "<br>Ticket: " + esc(report.ticket) : ""}</p>
      ${diff ? `<p style="margin:0 0 8px"><b>${esc(diffLine(diff))}</b></p>` : ""}
      ${caseHtml(report)}
      ${likelyHtml(report)}
      ${keyHtml(report, color)}
      <table style="border-collapse:collapse;font-size:13px">${rows}</table></div>`;
  }

  function caseHtml(report) {
    const lines = caseLines(report);
    if (!lines.length) return "";
    const items = lines.map((l) => `<li style="${l.startsWith("  ") ? "margin-left:18px;color:#57606a" : ""}">${esc(l.trim())}</li>`).join("");
    return `<p style="margin:8px 0 2px"><b>Investigation</b></p><ul style="margin:0 0 10px;padding-left:18px">${items}</ul>`;
  }

  function likelyHtml(report) {
    const likely = report.likely || [];
    if (!likely.length) return "";
    const items = likely
      .map((i) => `<li><b>${esc(i.cause)}</b>${(i.evidence || []).length ? `<br><span style="color:#57606a">Because: ${esc(i.evidence.join("; "))}</span>` : ""}<br>Next: ${esc(i.next)}</li>`)
      .join("");
    return `<p style="margin:8px 0 2px"><b>Likely cause</b></p><ul style="margin:0 0 10px;padding-left:18px">${items}</ul>`;
  }

  function keyHtml(report, color) {
    const key = keyFindings(report);
    const items = key.length
      ? key.map((k) => `<li><b style="color:${color[k.sev] || color.info}">${esc(k.tag)}</b> ${esc(k.text)}</li>`).join("")
      : "<li>Nothing needs attention.</li>";
    return `<p style="margin:8px 0 2px"><b>Key findings</b></p><ul style="margin:0 0 10px;padding-left:18px">${items}</ul>`;
  }

  function changeIn(diff, moduleId, label) {
    return diff.changes.find((c) => c.module_id === moduleId && c.label === label) || null;
  }

  async function copyRich(html, plain) {
    try {
      if (window.ClipboardItem && navigator.clipboard && navigator.clipboard.write) {
        await navigator.clipboard.write([
          new ClipboardItem({
            "text/html": new Blob([html], { type: "text/html" }),
            "text/plain": new Blob([plain], { type: "text/plain" }),
          }),
        ]);
        toast("Rich text copied: paste it into the ticket");
        return;
      }
    } catch (_) { /* fall back to plain text */ }
    copy(plain, "Copied as plain text (rich copy isn't available here)");
  }

  async function copy(text, okMsg) {
    try {
      await navigator.clipboard.writeText(text);
      toast(okMsg);
    } catch (_) {
      copyFallback(text);
    }
  }

  function copyFallback(text) {
    modal({
      title: "Copy",
      body: '<p>Direct copying was blocked here. Select all and copy:</p><textarea class="copy-fallback" readonly></textarea>',
      actions: [{ label: "Close", hot: true, value: true }],
      onMount: (scrim) => {
        const ta = scrim.querySelector("textarea");
        ta.value = text;
        ta.focus();
        ta.select();
      },
    });
  }

  /* ---------------------- self-service view ---------------------- */
  function selfIds() {
    return catalogue.filter((m) => SS_TITLES[m.id] && !m.mutating && !m.locked).map((m) => m.id);
  }

  function renderSelf() {
    const p = profile;
    const sub = p && p.source !== "built-in" ? p.name : "Quick health check";
    ssEl.innerHTML = `
      <main class="ss-wrap">
        <h1 class="sr-only">Computer check</h1>
        <div class="ss-top">
          <span class="ss-logo">${I.logoCalm}</span>
          <span class="ss-brand"><b>Computer check</b><span>${esc(sub)}</span></span>
          <span class="grow"></span>
          ${canTech() ? '<button class="ss-tech" id="ssTech" type="button">Technician view</button>' : ""}
        </div>
        <section class="ss-pc" aria-label="This computer">
          <div class="ss-label">Your computer's name</div>
          <div class="ss-name"><code>${esc(host ? host.hostname : "—")}</code>
            <button class="ss-copy" id="ssCopyName" type="button">${I.copy}Copy</button></div>
          <p class="ss-meta">${host ? `<span>${esc(host.os)}</span>` : ""}<span>Give this name to the service desk when you call.</span></p>
        </section>
        <button class="ss-go" id="ssGo" type="button"${running || fixBusy ? " disabled" : ""}>${I.radar}<span>${running ? "Checking…" : live.results.length ? "Check again" : "Check my computer"}</span></button>
        <p class="ss-hint">Takes about a minute. Nothing on your computer is changed.</p>
        <div class="ss-progress" id="ssProg" hidden><div class="bar"><i id="ssBar"></i></div><p id="ssStep" role="status">Starting…</p></div>
        <div class="ss-results" id="ssResults"></div>
        <p class="ss-foot">ITriage ${VERSION}${isTauri ? "" : " · preview with sample results"}</p>
      </main>`;
    const tech = el("ssTech");
    if (tech) {
      tech.disabled = running || fixBusy;
      tech.onclick = () => setMode("tech");
    }
    el("ssCopyName").onclick = () => host && copy(host.hostname, "Computer name copied");
    el("ssGo").onclick = runSelf;
    if (live.results.length && !running) renderSelfResults();
  }

  async function runSelf() {
    if (running || fixBusy) return;
    const ids = selfIds();
    if (!ids.length) return;
    running = true;
    viewing = null;
    live = { results: [], report: null, diff: null };
    setDiff(null);
    logs.clear();
    const go = el("ssGo"), prog = el("ssProg"), bar = el("ssBar"), step = el("ssStep");
    const tech = el("ssTech");
    if (tech) tech.disabled = true;
    go.disabled = true;
    go.querySelector("span").textContent = "Checking…";
    prog.hidden = false;
    el("ssResults").innerHTML = "";
    try {
      const outcome = await api.run(ids, {
        preview: false,
        remoteSafe,
        target: null,
        onStart: ({ id, index, total }) => {
          step.textContent = `Checking ${(SS_TITLES[id] || "your computer").toLowerCase()}…`;
          bar.style.width = Math.round((index / Math.max(total, 1)) * 100) + "%";
        },
        onLog: ({ id, line }) => appendLog(id, line),
        onDone: (res) => {
          live.results.push(res);
          bar.style.width = Math.round((live.results.length / ids.length) * 100) + "%";
        },
      });
      if (outcome && outcome.report) {
        live.report = outcome.report;
        live.results = outcome.report.results;
        live.diff = outcome.diff || null;
        if (outcome.save_error) toast("Couldn't save this run to history: " + outcome.save_error);
      }
    } catch (e) {
      toast("The check stopped: " + errText(e));
    } finally {
      running = false;
      live.results.forEach((r) => lastSev.set(r.module_id, statusOf(r)));
      exportBtn.disabled = live.results.length === 0;
      if (mode === "self") {
        renderSelf();
        const verdict = ssEl.querySelector(".ss-verdict h2");
        if (verdict) announce(`Check finished: ${verdict.textContent}.`);
      }
    }
  }

  function renderSelfResults() {
    const box = el("ssResults");
    if (!box) return;
    const results = live.results.filter((r) => SS_TITLES[r.module_id]);
    const issues = [], good = [], unchecked = [];
    results.forEach((r) => {
      const title = SS_TITLES[r.module_id];
      if (r.error) { unchecked.push(title); return; }
      const bad = r.findings.filter((f) => RANK[f.severity] >= 2);
      if (!bad.length) good.push(title);
      bad.forEach((f) => issues.push({ r, f, title }));
    });
    const n = issues.length;
    const verdict = n
      ? `<div class="ss-verdict bad">${I.warn}<div><h2>${n} thing${n === 1 ? " needs" : "s need"} attention</h2>
           <p>Try a fix below if there is one. If that doesn't sort it out, copy the details for the service desk.</p></div></div>`
      : `<div class="ss-verdict good">${I.okc}<div><h2>Everything looks good</h2>
           <p>We checked ${results.length} areas of this computer and found nothing that needs attention.</p></div></div>`;
    const cards = issues
      .map(({ r, f, title }, i) => {
        // Fixes that act on someone else's sign-in, or install things, are the desk's.
        const spec = f.action && fixCatalogue.find((x) => x.id === f.action.id);
        const fixable = f.action && !(spec && spec.technician_only) && (!f.action.requires_admin || (host && host.elevated));
        return `
          <div class="ss-issue${f.severity === "critical" ? " crit" : ""}">
            <h3><span class="sr-only">${f.severity === "critical" ? "Urgent" : "Needs attention"}: </span>${esc(title)}: ${esc(f.label)}</h3>
            <p>${esc(f.value)}${f.detail ? ". " + esc(f.detail) : ""}</p>
            <div class="row">
              ${fixable ? `<button class="ss-fix" type="button" data-i="${i}">${I.bolt}${esc(f.action.label)}</button>` : '<span class="ss-desk">The service desk can help with this.</span>'}
              ${f.kb ? `<a class="ss-kb" data-kb href="${esc(f.kb.url)}" target="_blank" rel="noopener noreferrer">How to fix it: ${esc(f.kb.title)}</a>` : ""}
              <span class="ss-slot"></span>
            </div>
          </div>`;
      })
      .join("");
    const chips = good.map((t) => `<span class="ss-chip">${I.okc}${esc(t)}</span>`).join("");
    const first = n && live.report && (live.report.likely || [])[0];
    const likely = first
      ? `<div class="ss-likely"><h3>What's most likely going on</h3><p>${esc(first.cause)}</p></div>`
      : "";
    box.innerHTML = `
      ${verdict}
      ${likely}
      ${cards}
      ${good.length ? `<div class="ss-good"><h3>Looks good</h3><div class="ss-chips">${chips}</div></div>` : ""}
      ${unchecked.length ? `<p class="ss-hint">Couldn't check: ${esc(unchecked.join(", "))}.</p>` : ""}
      <div class="ss-share">
        <p>Calling or emailing the service desk? Copy the details and paste them into your message.</p>
        <button class="ss-copy" id="ssShare" type="button">${I.copy}Copy details for the service desk</button>
      </div>`;
    el("ssShare").onclick = async () => {
      const { report, diff } = currentReport();
      copy(await ticketText(report, diff, false), "Details copied: paste them into your message");
    };
    box.querySelectorAll("[data-kb]").forEach((a) => wireKb(a));
    box.querySelectorAll(".ss-fix").forEach((b) => {
      const it = issues[Number(b.dataset.i)];
      b.onclick = () => selfFix(b, it);
    });
  }

  async function selfFix(btn, it) {
    if (fixBusy || running) return;
    const ok = await modal({
      title: esc(it.f.action.label),
      body: `<p>${esc(fixDescription(it.f.action))}</p>`,
      actions: [{ label: "Not now", value: false, focus: true }, { label: "Go ahead", hot: true, value: true }],
    });
    if (!ok || running || fixBusy) return;
    const slot = btn.parentElement.querySelector(".ss-slot");
    setFixBusy(true);
    slot.innerHTML = '<span class="ss-note">Working…</span>';
    let message = null;
    try {
      message = await api.runFix(it.f.action.id, it.f.action.target || null, remoteSafe, ticketValue());
    } catch (e) {
      slot.innerHTML = `<span class="ss-note err">${I.xc}That didn't work: ${esc(errText(e))}</span>`;
    }
    try {
      if (message != null) {
        toast(message);
        if (await recheck(it.r, message)) {
          if (mode === "self") renderSelfResults();
        } else {
          slot.textContent = "The fix finished, but the re-check couldn't finish. Check the computer again.";
        }
      }
    } finally {
      setFixBusy(false);
    }
  }

  /* -------------------------- modals ------------------------------ */
  /**
   * While a dialog is open everything else on the page is inert: Tab can't
   * wander behind it and screen readers don't read what it covers. Closing
   * it puts focus back where it was. Returns the function that undoes it.
   */
  function openLayer(nodes) {
    const opener = document.activeElement;
    const others = [...document.body.children].filter((c) => !nodes.includes(c) && !c.inert && c.tagName !== "SCRIPT");
    others.forEach((c) => { c.inert = true; });
    // Tab wraps around inside the dialog instead of leaving the page.
    const FOCUSABLE = 'button:not([disabled]), [href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    const wrap = (e) => {
      // A dialog opened on top of this one makes this one inert: it's in charge now.
      if (e.key !== "Tab" || nodes.some((n) => n.inert)) return;
      const items = nodes.flatMap((n) => [...n.querySelectorAll(FOCUSABLE)]).filter((x) => x.offsetParent !== null || x === document.activeElement);
      if (!items.length) return;
      const first = items[0], last = items[items.length - 1];
      const inside = nodes.some((n) => n.contains(document.activeElement));
      if (e.shiftKey && (document.activeElement === first || !inside)) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (document.activeElement === last || !inside)) { e.preventDefault(); first.focus(); }
    };
    document.addEventListener("keydown", wrap, true);
    return () => {
      document.removeEventListener("keydown", wrap, true);
      others.forEach((c) => { c.inert = false; });
      if (opener && opener !== document.body && opener.isConnected && !opener.closest("[inert]") && typeof opener.focus === "function") {
        opener.focus({ preventScroll: true });
      }
    };
  }

  /** A dialog. Resolves with the chosen action's value (undefined if dismissed). */
  function modal({ title, body, actions, onMount, cls }) {
    return new Promise((resolve) => {
      const scrim = document.createElement("div");
      scrim.className = "scrim";
      scrim.innerHTML = `
        <div class="modal${cls ? " " + cls : ""}" role="dialog" aria-modal="true" aria-labelledby="m-title">
          <div class="hazard"></div>
          <div class="modal-body">
            <h3 id="m-title">${title}</h3>
            ${body}
            <div class="modal-actions">${actions
              .map((a, i) => `<button class="bk-btn${a.hot ? " hot" : ""}" data-i="${i}" type="button">${esc(a.label)}</button>`)
              .join("")}</div>
          </div>
        </div>`;
      let unlayer = () => {};
      const close = (v) => { scrim.remove(); document.removeEventListener("keydown", onKey); unlayer(); resolve(v); };
      const onKey = (e) => { if (e.key === "Escape") close(undefined); };
      scrim.addEventListener("click", (e) => { if (e.target === scrim) close(undefined); });
      scrim.querySelectorAll("[data-i]").forEach((b) => { b.onclick = () => close(actions[Number(b.dataset.i)].value); });
      document.addEventListener("keydown", onKey);
      document.body.appendChild(scrim);
      unlayer = openLayer([scrim]);
      if (onMount) onMount(scrim, close);
      const fi = Math.max(0, actions.findIndex((a) => a.focus));
      // The buttons are at the bottom: focusing one mustn't scroll a tall
      // dialog down to them before anyone has read its top.
      if (!scrim.querySelector("textarea")) scrim.querySelector(`[data-i="${fi}"]`).focus({ preventScroll: true });
      scrim.querySelectorAll(".modal, .modal-body").forEach((box) => { box.scrollTop = 0; });
    });
  }

  /* -------------------------- themes ------------------------------ */
  function skinById(id) {
    const key = String(id || "").trim().toLowerCase();
    return SKINS.find((s) => s.id === key) || null;
  }
  function currentSkin() {
    return document.documentElement.dataset.skin || "red";
  }
  function storedSkin(key) {
    try {
      const s = skinById(localStorage.getItem(key));
      return s ? s.id : null;
    } catch (_) {
      return null;
    }
  }
  /** This technician's own pick, if they applied one. */
  function savedSkin() {
    return storedSkin(SKIN_KEY);
  }
  function saveSkin(id) {
    try { localStorage.setItem(SKIN_KEY, id); } catch (_) { /* ignore */ }
  }
  /** Switch the whole console to a theme (unknown ids fall back to red). */
  function setSkin(id) {
    const s = skinById(id) || SKINS[0];
    document.documentElement.dataset.skin = s.id;
    PAL = null;
    return s.id;
  }
  /* Reduce motion: the console's own switch, for people who haven't (or
   * can't) set it for the whole computer. The computer's setting always
   * wins; CSS honours both. */
  function systemReducesMotion() {
    return !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  }
  function savedMotion() {
    try { return localStorage.getItem(MOTION_KEY) === "reduce"; } catch (_) { return false; }
  }
  function saveMotion(on) {
    try { if (on) localStorage.setItem(MOTION_KEY, "reduce"); else localStorage.removeItem(MOTION_KEY); } catch (_) { /* ignore */ }
  }
  function setMotion(on) {
    if (on) document.documentElement.dataset.motion = "reduce";
    else delete document.documentElement.dataset.motion;
  }

  /** The site profile's default theme ([ui] theme), if it names a known one. */
  function profileSkin() {
    return skinById(profile && profile.ui && profile.ui.theme);
  }
  /** Use the profile's theme (or red), unless this technician has picked their own. */
  function applyProfileSkin() {
    const s = profileSkin();
    try {
      if (s) localStorage.setItem(SITE_SKIN_KEY, s.id);
      else localStorage.removeItem(SITE_SKIN_KEY);
    } catch (_) { /* ignore */ }
    const want = s ? s.id : "red";
    if (savedSkin() || want === currentSkin()) return;
    setSkin(want);
    paintTelemetry();
  }

  /** The theme picker: Equip tries a theme on the whole console, Apply keeps it. */
  function openSkins() {
    const before = currentSkin();
    const motionBefore = savedMotion();
    let motion = motionBefore;
    let chosen = before;
    const site = profileSkin();
    const card = (s) => `
      <button class="skin" type="button" data-id="${s.id}" aria-pressed="${s.id === chosen}">
        <span class="skin-thumb" data-skin="${s.id}" aria-hidden="true">
          <span class="st-top"><span class="st-logo">${I.logo}</span><span class="st-name">ITriage</span><span class="st-ver">${VERSION}</span></span>
          <span class="st-mod on"><span class="st-box"></span><span class="st-lines"><i></i><i></i></span></span>
          <span class="st-mod"><span class="st-box"></span><span class="st-lines"><i></i><i></i></span></span>
          <span class="st-run"><b>RUN</b></span>
        </span>
        <span class="skin-meta"><span class="skin-name">${esc(s.name)}</span><span class="skin-note">${esc(s.note)}</span></span>
        <span class="skin-state">${s.id === chosen ? "ACTIVE" : "EQUIP"}</span>
      </button>`;
    modal({
      cls: "wide",
      title: `${I.palette}<span class="skin-ttl">Select GUI skin / theme</span>`,
      body: `
        <p>Equip a theme to try it on the whole console, then apply it to keep it on this computer.${site ? ` This site's default is ${esc(site.name)}.` : ""}
          The self-service view keeps its own calm look.</p>
        <div class="skins" role="group" aria-label="Themes">${SKINS.map(card).join("")}</div>
        <label class="opt motion-opt">
          <input type="checkbox" id="motionOpt"${systemReducesMotion() || motionBefore ? " checked" : ""}${systemReducesMotion() ? " disabled" : ""}>
          <span class="sw" aria-hidden="true"></span><span class="ol">Reduce motion<small>${systemReducesMotion()
            ? "This computer asks for less motion, so it's on"
            : "No sweeps, pulsing, flicker or sliding"}</small></span></label>`,
      actions: [{ label: "Cancel / Close", value: false }, { label: "Apply changes", hot: true, value: true }],
      onMount: (scrim) => {
        const cards = scrim.querySelectorAll(".skin");
        cards.forEach((b) => {
          b.onclick = () => {
            chosen = setSkin(b.dataset.id);
            cards.forEach((x) => {
              const on = x.dataset.id === chosen;
              x.setAttribute("aria-pressed", String(on));
              x.querySelector(".skin-state").textContent = on ? "ACTIVE" : "EQUIP";
            });
            paintTelemetry();
          };
        });
        const mo = scrim.querySelector("#motionOpt");
        mo.onchange = () => { motion = mo.checked; setMotion(motion); };
        // Start on the current theme rather than the first button.
        requestAnimationFrame(() => {
          const cur = scrim.querySelector('.skin[aria-pressed="true"]');
          if (cur) cur.focus();
        });
      },
    }).then((apply) => {
      if (apply) {
        saveSkin(chosen);
        saveMotion(motion);
        toast(`Theme: ${skinById(chosen).name}${motion && !motionBefore ? " · reduced motion" : ""}`);
      } else {
        if (currentSkin() !== before) {
          setSkin(before);
          paintTelemetry();
        }
        setMotion(motionBefore);
      }
    });
  }

  function confirmRun(mods) {
    const needAdmin = mods.filter((m) => m.requires_admin);
    let notice = "";
    if (needAdmin.length && host && !host.elevated) {
      const names = needAdmin.map((m) => `<b>${esc(m.title)}</b>`).join(" and ");
      notice = host.platform === "windows"
        ? `<div class="warnbox">${I.shield}<div><p><b>Not running as administrator.</b> ${names}
             will stop with an error until ITriage runs elevated.</p>
             ${host.can_relaunch_elevated ? '<button class="bk-btn xs" data-x="relaunch" type="button">Relaunch as admin</button>' : ""}
           </div></div>`
        : `<div class="notebox">${I.shield}<p>${esc(host.elevation_note)} Applies to ${names}.</p></div>`;
    }
    return modal({
      title: `${I.warn} Confirm system changes`,
      body: `
        <p>These selected modules modify the system, not just read it:</p>
        <ul>${mods.map((m) => `<li><b>${esc(m.title)}</b>: ${esc(m.warning || m.description)}</li>`).join("")}</ul>
        ${notice}`,
      actions: [
        { label: "Cancel", value: false, focus: true }, // safe default for a destructive prompt
        { label: notice && host.platform === "windows" ? "Run anyway" : "Run", hot: true, value: true },
      ],
      onMount: (scrim, close) => {
        const rl = scrim.querySelector('[data-x="relaunch"]');
        if (rl) rl.onclick = () => { close(false); relaunch(); };
      },
    }).then(Boolean);
  }

  let toastTimer;
  function toast(msg) {
    const old = document.querySelector(".toast");
    if (old) old.remove();
    const t = document.createElement("div");
    t.className = "toast";
    t.setAttribute("role", "status");
    t.textContent = msg;
    document.body.appendChild(t);
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.remove(), 3200);
  }

  /* --------------------------- helpers ----------------------------- */
  function statusOf(res) {
    if (res.error) return "critical";
    let worst = "ok";
    res.findings.forEach((f) => { if ((RANK[f.severity] ?? 1) > RANK[worst]) worst = f.severity; });
    return worst;
  }
  function worstOf(results) {
    const order = ["ok", "info", "warning", "critical"];
    let idx = -1;
    results.forEach((r) => { idx = Math.max(idx, order.indexOf(statusOf(r))); });
    return idx >= 2 ? order[idx] : null; // only worth calling out at warning and above
  }
  function errText(e) {
    return String(e && e.message ? e.message : e);
  }
  function fmtLocal(iso) {
    const d = new Date(iso);
    if (isNaN(d)) return String(iso);
    try {
      return d.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
    } catch (_) {
      return d.toLocaleString();
    }
  }
  /** "2026-11-06 19:22 UTC": unambiguous for tickets that cross time zones. */
  function fmtUtc(iso) {
    return String(iso).replace("T", " ").replace(/:\d\d(\.\d+)?Z$/, " UTC");
  }
  function clamp(v, lo, hi) {
    return Math.min(Math.max(v, lo), hi);
  }
  function pad2(n) {
    return String(n).padStart(2, "0");
  }
  function fmtSecs(s) {
    if (s < 60) return s.toFixed(1) + " s";
    const m = Math.floor(s / 60);
    return `${m}m ${Math.floor(s - m * 60)}s`;
  }
  function fmtMs(ms) {
    return ms < 1000 ? `${ms} ms` : fmtSecs(ms / 1000);
  }
  function esc(s) {
    return String(s).replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  /** The ticked checks from last time. Modules that change the machine are
   *  never remembered: they're picked on purpose, each time. */
  function loadSelection() {
    const changes = new Set(CATALOGUE.filter((m) => m.mutating).map((m) => m.id));
    const defaults = CATALOGUE.filter((m) => !m.mutating && !m.takes_target).map((m) => m.id);
    try {
      const saved = JSON.parse(localStorage.getItem(STORE_KEY) || "null");
      if (Array.isArray(saved)) return saved.filter((x) => typeof x === "string" && !changes.has(x));
    } catch (_) { /* storage unavailable */ }
    return defaults;
  }
  function saveSelection() {
    const checks = [...selected].filter((id) => !(catalogue.find((m) => m.id === id) || {}).mutating);
    try { localStorage.setItem(STORE_KEY, JSON.stringify(checks)); } catch (_) { /* ignore */ }
  }
  function loadDest() {
    try { return localStorage.getItem("itriage.destination.v1") || ""; } catch (_) { return ""; }
  }
  function saveDest() {
    try { localStorage.setItem("itriage.destination.v1", destination); } catch (_) { /* ignore */ }
  }

  /* --------------------------- bridges ----------------------------- */
  function realApi() {
    const { invoke } = window.__TAURI__.core;
    const { listen } = window.__TAURI__.event;
    return {
      listModules: (remoteSafe) => invoke("list_modules", { remoteSafe: !!remoteSafe }),
      listPresets: () => invoke("list_presets"),
      listFixes: () => invoke("list_fixes"),
      checkTarget: (text) => invoke("check_target", { text }),
      getProfile: () => invoke("get_profile"),
      hostContext: () => invoke("get_host_context"),
      telemetry: () => invoke("get_telemetry"),
      relaunchElevated: () => invoke("relaunch_elevated"),
      run: async (ids, h) => {
        const offs = await Promise.all([
          listen("module-start", (e) => h.onStart(e.payload)),
          listen("module-log", (e) => h.onLog(e.payload)),
          listen("module-done", (e) => h.onDone(e.payload)),
        ]);
        try {
          return await invoke("run_modules", {
            selected: ids,
            preview: !!h.preview,
            remoteSafe: !!h.remoteSafe,
            target: h.target || null,
            ticket: h.ticket || null,
            runbook: h.runbook || null,
            baseReport: h.baseReport || null,
          });
        } finally {
          offs.forEach((off) => off());
        }
      },
      cancel: () => invoke("cancel_run"),
      listRunbooks: () => invoke("list_runbooks"),
      runbookPlan: (id) => invoke("runbook_plan",{id}),
      recordProblem: async (config,target,ticket,onSample,baseReport) => {
        const off = await listen("recording-sample",(e)=>onSample(e.payload));
        try { return await invoke("record_problem",{config,target:target||null,ticket:ticket||null,baseReport:baseReport||null}); } finally { off(); }
      },
      markRecording: (label) => invoke("mark_recording",{label}),
      compareBaseline: (baseline,current) => invoke("compare_baseline",{baseline,current}),
      timelineNear: (report,problemAt,windowSeconds) => invoke("timeline_near",{report,problemAt,windowSeconds}),
      timelineRows: (report) => invoke("timeline_rows", { report }),
      previewCaseBundle: (report,options) => invoke("preview_case_bundle",{report,options}),
      exportCaseBundle: (report,options) => invoke("export_case_bundle",{report,options}),
      openCasesFolder: () => invoke("open_cases_folder"),
      recheck: async (id, o) => {
        const outcome = await invoke("run_modules", {
          selected: [id],
          record: false,
          preview: !!(o && o.preview),
          remoteSafe: !!(o && o.remoteSafe),
          target: (o && o.target) || null,
        });
        return (outcome && outcome.report.results[0]) || null;
      },
      runFix: (id, target, remoteSafe, ticket) => invoke("run_fix", { id, target, remoteSafe: !!remoteSafe, ticket: ticket || null }),
      previewFix: (id, target, remoteSafe) => invoke("preview_fix", { id, target, remoteSafe: !!remoteSafe }),
      trends: () => invoke("trends", { hostname: null }),
      likelyCauses: (results) => invoke("likely_causes", { results }),
      checkUpdate: () => invoke("check_update"),
      listHistory: () => invoke("list_history"),
      loadReport: (path) => invoke("load_report", { path }),
      importReport: (text) => invoke("import_report", { text }),
      compareWithPrevious: (report) => invoke("compare_with_previous", { report }),
      refreshReport: (report) => invoke("refresh_report", { report }),
      compareReports: (a, b) => invoke("compare_reports", { a, b }),
      reportText: (report, diff, logs) => invoke("report_text", { report, diff: diff || null, logs: !!logs }),
      openLink: (url) => invoke("open_link", { url }),
      openHistoryFolder: () => invoke("open_history_folder"),
      onCloseRequested: (handler) => listen("close-requested", () => handler()),
      closeWhenDone: () => invoke("close_when_done"),
      keepRunning: () => invoke("keep_running"),
    };
  }

  /** Simulated telemetry for the browser preview: random walks with spikes,
   *  busier while a sequence runs. */
  function mockTelemetry() {
    const total = 16 * 1073741824;
    let cpu = 16, mem = 62, net = 2.2e5, disk = 9e5;
    const cores = Array.from({ length: 14 }, () => 8 + Math.random() * 16);
    const walk = (v, lo, hi, jitter, pull, target) =>
      clamp(v + (Math.random() - 0.5) * jitter + (target - v) * pull, lo, hi);
    return () => {
      cpu = walk(cpu, 2, 100, 16, 0.25, running ? 42 : 14);
      if (Math.random() < 0.07) cpu = Math.min(100, cpu + 25 + Math.random() * 30);
      cores.forEach((v, i) => {
        cores[i] = walk(v, 0, 100, 26, 0.35, cpu) + (running && i === 3 ? 45 : 0);
        cores[i] = clamp(cores[i], 0, 100);
      });
      mem = walk(mem, 30, 92, 1.2, 0.05, running ? 66 : 62);
      net = walk(net, 2e3, 9e6, 4e5, 0.2, running ? 2.4e6 : 1.8e5) * (Math.random() < 0.1 ? 3 : 1);
      disk = walk(disk, 0, 3e8, 2e6, 0.3, running ? 3.5e7 : 6e5) * (Math.random() < 0.12 ? 4 : 1);
      return {
        cpu, cores: cores.slice(), mem_pct: mem, mem_used: (mem / 100) * total, mem_total: total,
        net_rx: net * 0.86, net_tx: net * 0.14, disk_read: disk * 0.7, disk_write: disk * 0.3,
        fullest_pct: 98.5, fullest_mount: "C:\\",
      };
    };
  }

  /** Target::parse, for the preview. */
  function mockParseTarget(text) {
    const input = String(text || "").trim();
    const parts = input.split(/\s+/);
    let host = parts[0] || "";
    let portsText = parts.slice(1).join(" ");
    let explicitPorts = parts.length > 1;
    const inlinePorts = (text) => {
      if (explicitPorts) throw "Give ports once, after ':' or a space, like fileserver01:445,3389.";
      explicitPorts = true;
      portsText = text;
    };
    const v6 = host.match(/^\[([^\]]+)\](?::(.*))?$/);
    if (v6) {
      host = v6[1];
      try { new URL(`http://[${host.split("%")[0]}]`); }
      catch (_) { throw "Brackets are only used around an IPv6 address."; }
      if (v6[2] !== undefined) inlinePorts(v6[2]);
    } else if ((host.match(/:/g) || []).length === 1) {
      const [h, pp] = host.split(":");
      host = h;
      inlinePorts(pp);
    }
    if (!host || host.length > 253 || host.startsWith("-") || !/^[A-Za-z0-9._:%-]+$/.test(host)) {
      throw `\`${host}\` isn't a host name or IP address.`;
    }
    // ':' and '%' only belong in an IPv6 address and its zone.
    if (/[:%]/.test(host)) {
      const [ip, zone] = host.split("%");
      let v6 = ip.includes(":") && zone !== "";
      try { new URL(`http://[${ip}]`); } catch (_) { v6 = false; }
      if (!v6) throw `\`${host}\` isn't a host name or IP address. Give ports after one ':' or a space, separated by commas, like fileserver01:445,3389.`;
    }
    const ports = [];
    for (const part of portsText.split(/[,\s;]+/).filter(Boolean)) {
      const n = Number(part);
      if (!/^\+?[0-9]+$/.test(part) || !Number.isInteger(n) || n < 1 || n > 65535) throw `\`${part}\` isn't a port number (1–65535). Ports go after the host, like fileserver01:445,3389.`;
      if (!ports.includes(n)) ports.push(n);
    }
    if (ports.length > 16) throw "Up to 16 ports at a time.";
    if (explicitPorts && !ports.length) throw "Give at least one port number (1–65535) after the host.";
    return { host, ports, explicit_ports: explicitPorts };
  }

  /** A stand-in for the engine's likely-cause rules, enough for the sample
   *  data (the real ones are in itriage-core::insight). */
  function mockLikely(results) {
    const usable = results.filter((r) => !r.error && !r.preview);
    const find = (id, test) => {
      const r = usable.find((x) => x.module_id === id);
      const f = r && r.findings.find(test);
      return f ? { r, f, cite: `${r.title}: ${f.label}: ${f.value}` } : null;
    };
    const bad = (f) => RANK[f.severity] >= 2;
    const head = (v) => v.split(" · ")[0];
    const found = [];
    const add = (rank, severity, cause, evidence, next) => found.push({ rank, severity, cause, evidence, next });
    const locked = find("desk.account", (f) => f.label === "Account status" && f.severity === "critical");
    if (locked) {
      const sources = find("desk.account", (f) => f.label === "Lockout sources on this PC" && f.severity !== "ok");
      add(96, "critical", "The account is locked out, so sign-in, mapped drives and mail all fail.", [locked.cite].concat(sources ? [sources.cite] : []),
        "Clear the lockout sources listed under Sign-in & account lockouts, then unlock the account. Unlocking alone doesn't last.");
    }
    const bsod = find("system.reliability", (f) => f.label.startsWith("Blue screens") && bad(f));
    if (bsod) {
      const n = head(bsod.f.value);
      add(86, bsod.f.severity, `Windows has crashed with a blue screen ${n === "1" ? "once" : n === "2" ? "twice" : n + " times"} in the last 30 days. The most common stop code usually means a driver that mishandles sleep.`,
        [bsod.cite], "Update drivers, BIOS and firmware. If the stop code names hardware, run the manufacturer's diagnostics.");
    }
    const full = find("system.disk", (f) => bad(f) && f.metric && f.metric.unit === "% free");
    if (full) {
      const space = usable.find((x) => x.module_id === "system.storage");
      const flagged = space ? space.findings.filter(bad).slice(0, 3).map((f) => `${space.title}: ${f.label}: ${f.value}`) : [];
      add(full.f.severity === "critical" ? 82 : 56, full.f.severity,
        `${full.f.label} is nearly full (${head(full.f.value)}). The PC slows down, and updates and saves start failing, when it runs out of space.`,
        [full.cite].concat(flagged),
        flagged.length ? "Start with what the space check flagged. Clear temp files and empty the Recycle Bin (in the Tune-up checks), then move or remove large files."
          : space ? "Nothing that can simply be cleared stands out: go through the biggest folders with the person whose PC it is."
          : "Run What's using the space to see where it went. Clearing temp files and emptying the Recycle Bin (in the Tune-up checks) is the quick win.");
    }
    const slowStart = find("system.startup", (f) => f.label === "Last start" && bad(f));
    if (slowStart) {
      const held = find("system.startup", (f) => f.label.startsWith("Slowed startup: ") && bad(f));
      add(slowStart.f.severity === "critical" ? 50 : 42, slowStart.f.severity, `This PC is slow to start: ${head(slowStart.f.value)}.`,
        [slowStart.cite].concat(held ? [held.cite] : []),
        held ? `${held.f.label.replace("Slowed startup: ", "")} has slowed startup more than once: update it, or stop it starting with the PC. Then switch off the startup apps nobody needs.`
          : "Switch off the startup apps nobody needs. If it's still slow, look at the drive: a failing or nearly full one slows every start.");
    }
    const wifi = find("desk.wifi", (f) => f.label === "Signal" && bad(f));
    if (wifi) {
      const gw = find("net.latency", (f) => f.label.startsWith("Gateway") && bad(f));
      add(gw ? 78 : 62, wifi.f.severity, `Weak Wi-Fi (${head(wifi.f.value)}) is the most likely reason for a slow or dropping connection.`,
        [wifi.cite].concat(gw ? [gw.cite] : []), "Move closer to the access point or use a wired connection, then run the triage again.");
    }
    const clock = find("desk.time", (f) => f.label.startsWith("Offset vs") && bad(f));
    if (clock) {
      add(clock.f.severity === "critical" ? 90 : 45, clock.f.severity, "The clock is wrong. Past five minutes of drift, domain sign-in, Wi-Fi (802.1X) and secure sites fail.",
        [clock.cite], "Resync the clock, then check where it gets its time from.");
    }
    const failing = find("update.history", (f) => f.label.startsWith("Failing update: ") && bad(f));
    if (failing) {
      const kb = failing.f.label.replace("Failing update: ", "");
      const code = failing.f.value.split(" · ").pop();
      add(failing.f.severity === "critical" ? 58 : 46, failing.f.severity, `Windows updates fail because the component store is damaged (${kb}, ${code}).`,
        [failing.cite], "Run Clean up & check system files (DISM /RestoreHealth, then SFC), restart, then install the update again.");
    }
    const intuneApps = usable.find((x) => x.module_id === "desk.intune");
    const appFails = intuneApps ? intuneApps.findings.filter((f) => f.label.startsWith("Intune app failed: ") && bad(f)) : [];
    if (appFails.length) {
      add(46, "warning", `${appFails.length} Intune app${appFails.length === 1 ? "" : "s"} failed to install on this PC.`,
        appFails.slice(0, 3).map((f) => `${intuneApps.title}: ${f.label}: ${f.value}`),
        "Look each app ID up in the Intune admin center and read AppWorkload.log on this PC; Sync with Intune retries them.");
    }
    const up = find("system.info", (f) => f.label === "Uptime" && bad(f));
    if (up) {
      add(40, "warning", `This PC has been up for ${up.f.value}. A restart clears most slow-downs that build up over time.`, [up.cite], "Restart the PC at a time that suits the person using it.");
    }
    return found.sort((a, b) => b.rank - a.rank).slice(0, 3).map(({ severity, cause, evidence, next }) => ({ severity, cause, evidence, next }));
  }

  /** Sample trends: six runs of this PC, ending at today's sample values. */
  function mockTrends() {
    const when = ["2026-10-22T15:10:00Z", "2026-10-27T13:40:00Z", "2026-10-29T16:22:01Z", "2026-11-03T14:15:30Z", "2026-11-05T19:02:11Z", new Date().toISOString().replace(/\.\d+Z$/, "Z")];
    const series = (module_id, module, label, unit, worse, values, warn, crit) => ({
      module_id, module, label, unit, higher_is_worse: worse,
      points: values.map((value, i) => {
        const over = (limit) => limit != null && (worse ? value >= limit : value <= limit);
        return { generated: when[i], value, severity: over(crit) ? "critical" : over(warn) ? "warning" : "ok" };
      }),
    });
    return [
      series("system.info", "System information", "Uptime", "days", true, [2.1, 7, 1.3, 9.2, 11.1, 15.2], 7, 14),
      series("system.disk", "Disk space & latency", "C:\\", "% free", false, [19, 16, 14, 11, 8, 2], 15, 10),
      series("system.disk", "Disk space & latency", "Disk latency", "ms", true, [9.1, 11.4, 14.8, 22, 31.2, 23.4], 15, 30),
      series("system.reliability", "Drive health & reliability", "Blue screens (30 days)", "", true, [0, 0, 0, 1, 1, 2], 1, 3),
      series("net.latency", "Latency & packet loss", "Gateway 10.20.32.1 round trip", "ms", true, [6, 7, 9, 11, 12, 38], 20, 50),
      series("desk.wifi", "Wi-Fi & VPN", "Signal", "%", false, [72, 70, 66, 64, 61, 34], 70, 50),
      series("sec.posture", "Security posture", "Antivirus definitions", "days", true, [0, 1, 0, 2, 1, 5], 3, 7),
    ];
  }

  function mockApi() {
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const clone = (x) => JSON.parse(JSON.stringify(x));
    const fixed = new Set();
    const saved = new Map();
    let cancelFlag = false;
    const allowed = (id, target) =>
      MOCK_FIXES.some((e) => (e.includes(":") ? e === `${id}:${target}` : e === id && (id !== "start-service" || !target)));
    const lockFor = (m, safe) => {
      if (m.mutating && m.id.startsWith("update.") && !MOCK_PROFILE.policy.allow_installs) return "Blocked by site policy: updates are deployed centrally here.";
      if (safe && m.disruptive) return REMOTE_SAFE_REASON;
      return undefined;
    };
    /** A sample result, with fixes the user already ran showing as fixed. */
    const result = (id, rechecked) => {
      const m = CATALOGUE.find((x) => x.id === id);
      const r = clone(MOCK_RESULTS[id] || R(id, m ? m.title : id, m ? m.category : "system", "(no sample)", 5, []));
      let changed = false;
      r.findings = r.findings.map((f) => {
        if (f.action && !allowed(f.action.id, f.action.target)) delete f.action;
        if (f.action && fixed.has(f.action.id + ":" + (f.action.target || ""))) {
          changed = true;
          return { label: f.label, value: FIXED_VALUE[f.action.id] || "fixed", severity: "ok" };
        }
        return f;
      });
      if (changed || rechecked) {
        const left = r.findings.filter((f) => RANK[f.severity] >= 2).length;
        r.summary = left ? `${left} item${left === 1 ? "" : "s"} still need${left === 1 ? "s" : ""} attention` : "All clear";
      }
      return r;
    };
    const previewResult = (m) => {
      const pv = MOCK_PREVIEW[m.id];
      const summary = !pv
        ? `Preview: ${m.title} would run. Nothing was changed.`
        : pv[0].startsWith("nothing") ? `Preview: ${pv[0]}.` : `Preview: ${pv[0]}. Nothing was changed.`;
      const findings = pv ? pv[1].map(([l, v, sev]) => F(l, v, sev || "info")) : [F("Would", m.description)];
      return R(m.id, m.title, m.category, summary, 30 + Math.round(Math.random() * 400), findings, { preview: true });
    };
    const targetResult = (text) => {
      if (!text) {
        return R("net.target", "Destination test", "network", "Skipped: no destination given", 1,
          [F("Destination", "none given: type a host name or address, with ports if they aren't 443, 80, 445 and 3389")]);
      }
      const t = mockParseTarget(text);
      const ports = t.ports.length ? t.ports : [443, 80, 445, 3389];
      const literal = /^[\d.]+$/.test(t.host) || t.host.includes(":");
      const ip = literal ? t.host : "10.40.8.20";
      const findings = [literal
        ? F(`DNS ${t.host}`, "an address; no lookup needed")
        : F(`DNS ${t.host}`, `${ip} · resolved in 9 ms`, "ok", null, { metric: M(9, "ms") })];
      let open = 0;
      ports.forEach((port) => {
        if (port === 3389 || port === 80) {
          // As in the engine: a port that was typed and is closed is the
          // answer to the question; a default one is only information.
          const why = `no connection: ${ip} ${port === 80 ? "refused" : "timed out"}`;
          findings.push(t.explicit_ports
            ? F(`${t.host}:${port}`, why, "critical")
            : F(`${t.host}:${port}`, why, "info", "One of the default ports; not every host listens on it."));
        } else {
          open++;
          const ms = port === 445 ? 14 : port === 443 ? 21 : 17;
          findings.push(F(`${t.host}:${port}`, `open · connected in ${ms} ms${literal ? "" : ` (${ip})`}`, "ok", null, { metric: M(ms, "ms") }));
        }
      });
      findings.push(F(`Route to ${t.host}`, "via 10.20.32.1 on Wi-Fi (from 10.20.33.118)", "info", "DNS servers on that interface: 10.20.0.53, 10.20.0.54"));
      findings.push(F(`Ping ${t.host}`, "avg 16 ms (min 12 ms / max 24 ms) · 0% loss", "ok", null, { metric: M(16, "ms") }));
      return R("net.target", "Destination test", "network",
        `${t.host}: ${open} of ${ports.length} port${ports.length === 1 ? "" : "s"} open · ping 16 ms`, 1610, findings);
    };
    const NEW_THIS_VERSION = ["net.latency", "net.proxy", "net.target"];
    const diffFor = (results) => {
      const byMod = new Map(results.map((r) => [r.module_id, r]));
      const changes = MOCK_DIFF.changes.filter((c) => {
        const r = byMod.get(c.module_id);
        if (!r || r.preview) return false;
        if (c.kind === "resolved") return true;
        const f = r.findings.find((x) => x.label === c.label);
        return !!f && RANK[f.severity] >= 2;
      });
      const metrics = MOCK_DIFF.metrics.filter((m) => byMod.has(m.module_id) && !byMod.get(m.module_id).preview);
      const count = (k) => changes.filter((c) => c.kind === k).length;
      return {
        against: MOCK_DIFF.against, generated: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
        changes, metrics, new_issues: count("new"), resolved: count("resolved"), changed: count("changed"), ongoing: count("ongoing"),
        added: results.filter((r) => NEW_THIS_VERSION.includes(r.module_id)).map((r) => r.title), removed: [], gaps: [],
      };
    };
    /** The run before the latest: Spooler down, printers and clock fine. */
    const savedReport = (meta) => {
      if (saved.has(meta.path)) return clone(saved.get(meta.path));
      const ids = CATALOGUE.filter((m) => !m.mutating && !m.takes_target).map((m) => m.id).slice(0, meta.modules);
      const results = ids.map((id) => clone(MOCK_RESULTS[id])).filter(Boolean).map((r) => {
        r.findings.forEach((f) => { delete f.action; });
        if (r.module_id === "proc.services") {
          r.summary = "184 running · 2 automatic services not running";
          r.findings.splice(1, 0, F("Print Spooler (Spooler)", "stopped · exit 1067 · Automatic", "critical", "The process terminated unexpectedly. (os error 1067)"));
        }
        if (r.module_id === "desk.printers") {
          r.summary = "2 printers ready";
          r.findings[1] = F("Ward 4 LaserJet (default)", "ready", "ok", "HP Universal Printing PCL 6 · port IP_10.20.30.40");
        }
        if (r.module_id === "desk.time") {
          r.summary = "Clock in sync with DC01";
          r.findings[1] = F("Offset vs DC01", "412 ms slow", "ok", "round trip 3 ms · server stratum 2");
        }
        if (r.module_id === "system.disk") {
          r.findings[0] = F("C:\\", "38.1 GB free of 476.9 GB (92% used) · NTFS", "warning", null, { metric: M(8, "% free", false) });
          r.findings[2] = F("Disk latency", "31.2 ms per transfer · queue 2.6", "critical", null, { metric: M(31.2, "ms") });
        }
        if (r.module_id === "desk.wifi") r.findings[1] = F("Signal", "61% · good", "warning", null, { metric: M(61, "%", false) });
        return r;
      });
      const h = meta.hostname === MOCK_HOST.hostname ? clone(MOCK_HOST) : Object.assign(clone(MOCK_HOST), { hostname: meta.hostname, os: "Windows 11 Enterprise 23H2" });
      const report = { schema: 1, generated: meta.generated, host: h, profile: MOCK_PROFILE.name, cancelled: meta.cancelled, results };
      if (meta.ticket) report.ticket = meta.ticket;
      const likely = mockLikely(results);
      if (likely.length) report.likely = likely;
      return report;
    };
    return {
      listModules: async (safe) => CATALOGUE.map((m) => Object.assign({}, m, lockFor(m, safe) ? { locked: lockFor(m, safe) } : {})),
      listPresets: async () => PRESET_CATALOGUE,
      listFixes: async () => FIX_CATALOGUE,
      checkTarget: async (text) => mockParseTarget(text),
      getProfile: async () => MOCK_PROFILE,
      hostContext: async () => host,
      telemetry: async () => mockSample(),
      relaunchElevated: async () => {
        await sleep(250);
        host = Object.assign({}, host, { elevated: true, can_relaunch_elevated: false, elevation_note: "Running as administrator." });
        renderHost();
        if (mode === "tech" && !viewing) renderLive();
        toast("Preview: now shown running as administrator");
      },
      run: async (ids, h) => {
        cancelFlag = false;
        const chosen = CATALOGUE.filter((m) => ids.includes(m.id));
        const total = chosen.length;
        const results = [];
        for (let i = 0; i < total && !cancelFlag; i++) {
          const m = chosen[i];
          h.onStart({ id: m.id, title: m.title, index: i, total });
          let res;
          if (m.mutating && h.preview) {
            await sleep(160 + Math.random() * 220);
            res = previewResult(m);
          } else if (h.remoteSafe && m.disruptive) {
            await sleep(80);
            res = R(m.id, m.title, m.category, "", 0, [], { error: REMOTE_SAFE_REASON });
          } else if (m.requires_admin && !host.elevated) {
            await sleep(180);
            res = R(m.id, m.title, m.category, "", 1, [], { error: ADMIN_REQUIRED });
          } else {
            const lines = MOCK_LOGS[m.id] || [];
            for (const line of lines) {
              await sleep(110 + Math.random() * 170);
              h.onLog({ id: m.id, line });
            }
            await sleep(220 + Math.random() * 320);
            res = m.id === "net.target" ? targetResult(h.target) : result(m.id, false);
            if (lines.length) res.log = lines.slice();
          }
          results.push(res);
          h.onDone(res);
        }
        // As report::clean_ticket: what a ticket reference is made of, 40 at most.
        const ref = String(h.ticket || "").trim().replace(/[^\p{L}\p{N}\-_#./: ]/gu, "").slice(0, 40).trim() || null;
        const report = {
          schema: 1, generated: new Date().toISOString().replace(/\.\d+Z$/, "Z"), host: clone(host),
          profile: MOCK_PROFILE.name, cancelled: cancelFlag, results,
        };
        if (ref) report.ticket = ref;
        const likely = mockLikely(results);
        if (likely.length) report.likely = likely;
        // A sample incident feed: the ward's weak Wi-Fi is a known outage.
        const weak = results.find((r) => r.module_id === "desk.wifi" && r.findings.some((f) => f.label === "Signal" && f.severity === "critical"));
        if (weak) report.known_incidents = [{ id: "INC0048213", title: "Ward 4 wireless access points being replaced", url: "https://status.example.org/INC0048213",
          because: "Wi-Fi & VPN: Signal: 34% · weak" }];
        const stamp = report.generated.replace(/[-:]/g, "");
        const path = `${HIST_DIR}${stamp}_${host.hostname}${ref ? "_" + ref.replace(/[^A-Za-z0-9-]/g, "_") : ""}.json`;
        saved.set(path, clone(report));
        MOCK_HISTORY.unshift({ path, generated: report.generated, hostname: host.hostname, modules: results.length, worst: worstOf(results) || (results.some((r) => statusOf(r) === "info") ? "info" : "ok"), cancelled: report.cancelled, ticket: ref });
        const comparable = results.some((r) => !r.preview && !(CATALOGUE.find((m) => m.id === r.module_id) || {}).mutating);
        return { report, saved: path, save_error: null, diff: report.cancelled || !comparable ? null : diffFor(results) };
      },
      cancel: async () => { cancelFlag = true; return true; },
      recheck: async (id, o) => {
        await sleep(650);
        // As in the engine: a re-check previews anything that changes the machine.
        const m = CATALOGUE.find((x) => x.id === id);
        if (m && m.mutating) return previewResult(m);
        return id === "net.target" ? targetResult(o && o.target) : result(id, true);
      },
      runFix: async (id, target, safe) => {
        await sleep(900 + Math.random() * 500);
        const spec = FIX_CATALOGUE.find((f) => f.id === id);
        if (!spec) throw `Unknown fix \`${id}\`.`;
        if (!allowed(id, target)) throw "Blocked by site policy: this fix isn't allowed on this machine.";
        if (spec.disruptive && safe) throw "Remote-safe mode is on: this could drop the remote session or restart the PC.";
        if (spec.requires_admin && !host.elevated) throw ADMIN_REQUIRED;
        if (!["restart-computer", "cancel-restart"].includes(id)) fixed.add(id + ":" + (target || ""));
        return FIX_MESSAGES[id](target);
      },
      previewFix: async (id) => {
        const counts = {
          "purge-kerberos-tickets": "Preview: would clear 14 Kerberos tickets cached for CORP\\jparker. Nothing was changed.",
          "clear-teams-cache": "Preview: would empty C:\\Users\\jparker\\AppData\\Local\\Packages\\MSTeams_8wekyb3d8bbwe\\LocalCache\\Microsoft\\MSTeams (612 MB) for CORP\\jparker. Nothing was changed.",
          "keep-usb-awake": "Preview: would turn USB selective suspend off in the active power plan (now on plugged in, on on battery) and save those values for Restore USB power. Nothing was changed.",
        };
        return counts[id] || "";
      },
      listHistory: async () => { await sleep(120); return MOCK_HISTORY.slice(); },
      loadReport: async (path) => {
        await sleep(120);
        const meta = MOCK_HISTORY.find((m) => m.path === path);
        if (!meta) throw "That file isn't in the run history.";
        return savedReport(meta);
      },
      importReport: async (text) => {
        let r;
        try { r = JSON.parse(text); } catch (e) { throw "Not an ITriage report: " + e.message; }
        if (!r || !Array.isArray(r.results) || !r.host || !r.generated) throw "Not an ITriage report: missing host, generated or results.";
        return { report: r, diff: null, saved: null };
      },
      compareWithPrevious: async (report) =>
        report.generated === "2026-11-05T19:02:11Z"
          ? { against: "2026-11-03T14:15:30Z", generated: report.generated, new_issues: 1, resolved: 0, changed: 0, ongoing: 1,
              changes: [
                { module_id: "proc.services", module: "Services", label: "Print Spooler (Spooler)", kind: "new", before: null, after: "critical", value: "stopped · exit 1067 · Automatic" },
                { module_id: "site.apps", module: "Required & clinical apps", label: "Citrix Workspace", kind: "ongoing", before: "warning", after: "warning", value: "23.11.1.45 · needs 24.2 or later" },
              ],
              metrics: [{ module_id: "system.disk", module: "Disk space & latency", label: "C:\\", unit: "% free", before: 11, after: 8, delta: -3, trend: "worse" }],
              added: ["Wi-Fi & VPN", "Battery health"], removed: [], gaps: [] }
          : null,
      compareReports: async (a, b) => {
        await sleep(150);
        if (a.host.hostname.toLowerCase() !== b.host.hostname.toLowerCase()) {
          throw `These runs are from different computers (${a.host.hostname} and ${b.host.hostname}), so they can't be compared.`;
        }
        const [older, newer] = a.generated <= b.generated ? [a, b] : [b, a];
        const d = diffFor(newer.results);
        const olderIds = new Set(older.results.map((r) => r.module_id));
        const newerIds = new Set(newer.results.map((r) => r.module_id));
        d.against = older.generated;
        d.generated = newer.generated;
        d.added = newer.results.filter((r) => !olderIds.has(r.module_id)).map((r) => r.title);
        d.removed = older.results.filter((r) => !newerIds.has(r.module_id)).map((r) => r.title);
        if (older.cancelled) d.gaps.push("The earlier run was cancelled, so some of its checks didn't finish.");
        return d;
      },
      reportText: async (report, diff, withLogs) => plainText(report, diff, withLogs),
      trends: async () => { await sleep(120); return mockTrends(); },
      likelyCauses: async (results) => mockLikely(results),
      refreshReport: async (report) => ({
        report: Object.assign({}, clone(report), { likely: mockLikely(report.results) }),
        diff: report.cancelled ? null : diffFor(report.results),
      }),
      // The preview has no release to compare with; ?update=1 shows the tag.
      checkUpdate: async () => (/[?&]update=1\b/.test(location.search)
        ? { current: VERSION.slice(1), latest: "0.13.0", url: "https://github.com/jp101216/ITriage/releases/tag/v0.13.0", newer: true }
        : null),
      openLink: async (url) => toast("Preview: this opens " + url),
      openHistoryFolder: async () => toast("Preview: this opens " + HIST_DIR.replace(/\\$/, "")),
    };
  }
})();
