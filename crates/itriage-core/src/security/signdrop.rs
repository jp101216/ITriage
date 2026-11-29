#![cfg_attr(not(windows), allow(dead_code))]
//! SignDrop: a Windows privilege escalation, standard user to SYSTEM,
//! published with working code on 10 November 2026. Read-only.
//!
//! It abuses the CLFS logfile authentication Microsoft added in October
//! 2025. The CLFS driver creates a log's `.cnpf` authentication file with
//! the rights of whichever process opens the log, so the public code gets
//! Microsoft Defender to open a prepared log as SYSTEM and redirects that
//! file to `…\Common Files\microsoft shared\ink\hid.dll`, where consent.exe
//! loads it. The exploit then deletes the DLL. When this was written there
//! was no CVE, no Microsoft advisory and no fix, and turning the feature off
//! reopens the CLFS memory-corruption bugs it was built to stop.
//!
//! Two modules:
//! * `sec.signdrop`: is this PC in scope? CLFS authentication's mode, the
//!   Windows build against any fix ITriage knows of, and whether Defender
//!   (the public code's route) is running.
//! * `sec.signdrop-hunt`: was it used here? The ink-folder DLL, the public
//!   code's working folders, SYSTEM consoles in a signed-in session, and the
//!   Sysmon, Security and Defender events the chain leaves. The DLL is gone
//!   once the exploit finishes, so the events are the evidence that lasts.
//!
//! Sigma rules and a Sysmon config for the same events are in
//! `detections/signdrop/`. SignDrop Guard (`guard/`, sdguard.sys) is a
//! minifilter that refuses the write itself; the exposure check reports
//! whether it's loaded and in which mode, and the hunt reads its events.

use crate::model::{Category, Finding, ModuleInfo, Output, Severity};
use crate::module::{RunContext, TriageModule};
use crate::util::plural;

/// The key CLFS logfile authentication keeps its `Mode` in.
pub const CLFS_KEY: &str = r"SYSTEM\CurrentControlSet\Services\CLFS\Authentication";

/// When the list of Microsoft fixes below was last checked.
pub const STATUS_AS_OF: &str = "29 November 2026";

/// A Microsoft fix for SignDrop: the Windows build it's for and the first
/// update revision (UBR) that carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fix {
    pub build: u32,
    pub ubr: u32,
    pub kb: &'static str,
}

/// Empty: there was no fix as of [`STATUS_AS_OF`]. When Microsoft ships one,
/// add a row per build and patched PCs read as fixed.
pub const FIXES: &[Fix] = &[];

/// The SHA-256 of the compiled `SigDrop.exe` in the researcher's GitHub
/// release, as ThreatDefence listed it. A rebuilt copy has another hash.
pub const PUBLIC_SHA256: &str = "55776c02d5b871625b0e7829618050abf52b12d7e37b20ecd2581d8be9f0a858";

const LABEL_CLFS: &str = "CLFS logfile authentication";
const LABEL_FIX: &str = "Microsoft fix";
const ATTACK: &str = "ATT&CK T1068 (exploitation for privilege escalation), T1574.001 (DLL hijacking).";

// ----------------------------------------------------------------- exposure

pub struct SignDropExposure;

impl TriageModule for SignDropExposure {
    fn info(&self) -> ModuleInfo {
        ModuleInfo::new(
            "sec.signdrop",
            "SignDrop exposure",
            Category::Security,
            "Whether this PC is in scope for SignDrop, the unpatched Windows CLFS privilege escalation (standard user to SYSTEM) published in November 2026: CLFS logfile authentication's mode, the Windows build against any Microsoft fix, and whether Defender, the public code's route, is running.",
        )
        .only("windows")
    }

    #[cfg(windows)]
    fn execute(&self, ctx: &RunContext) -> Result<Output, String> {
        let (clfs, build, defender, guard) = read_exposure();
        ctx.log(format!("CLFS authentication: {clfs:?}; Windows {}; SignDrop Guard: {guard:?}", build.label()));
        Ok(exposure(clfs, &build, &fix_status(FIXES, &build), defender, guard))
    }

    #[cfg(not(windows))]
    fn execute(&self, _ctx: &RunContext) -> Result<Output, String> {
        Err("SignDrop is a Windows flaw; there's nothing to check on Linux.".into())
    }
}

/// CLFS logfile authentication as the registry has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clfs {
    /// No Authentication key: this Windows build doesn't have the feature.
    Absent,
    /// The key is there; `None` when it has no `Mode` value.
    Mode(Option<u32>),
}

/// The Windows build, from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Build {
    /// `DisplayVersion`: "25H2".
    pub release: Option<String>,
    /// `CurrentBuild`: 26200.
    pub build: Option<u32>,
    /// `UBR`, the update revision: 7171.
    pub ubr: Option<u32>,
}

impl Build {
    /// "25H2 (build 26200.7171)".
    pub fn label(&self) -> String {
        let number = match (self.build, self.ubr) {
            (Some(b), Some(u)) => Some(format!("build {b}.{u}")),
            (Some(b), None) => Some(format!("build {b}")),
            _ => None,
        };
        match (&self.release, number) {
            (Some(r), Some(n)) => format!("{r} ({n})"),
            (Some(r), None) => r.clone(),
            (None, Some(n)) => n,
            (None, None) => "version unknown".into(),
        }
    }
}

/// Whether this build has a fix ITriage knows of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixStatus {
    /// No fix for this build in [`FIXES`].
    NoneKnown,
    Installed(&'static str),
    Missing(&'static str),
    /// There are fixes, but this build or its revision couldn't be read.
    UnknownBuild,
}

/// SignDrop Guard's service name.
pub const GUARD_SERVICE: &str = "sdguard";

/// SignDrop Guard (sdguard.sys), the minifilter in `guard/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guard {
    NotInstalled,
    /// Installed; `loaded` is whether Filter Manager has it running, `mode`
    /// its `Parameters\Mode` value.
    Installed { loaded: bool, mode: Option<u32> },
}

impl Guard {
    /// The mode the driver acts on: unknown values audit, as in decision.c.
    pub fn effective_mode(mode: Option<u32>) -> u32 {
        mode.filter(|m| *m <= 2).unwrap_or(0)
    }

    /// Loaded and blocking at least the ink-folder rule.
    pub fn enforcing(self) -> bool {
        matches!(self, Guard::Installed { loaded: true, mode } if Guard::effective_mode(mode) >= 1)
    }
}

const LABEL_GUARD: &str = "SignDrop Guard";

fn guard_finding(guard: Guard) -> Finding {
    match guard {
        Guard::NotInstalled => Finding::info(LABEL_GUARD, "not installed").with_detail(
            "A minifilter in ITriage's guard/ folder that refuses the file write SignDrop depends on, without turning CLFS authentication off. Lab builds only so far: it isn't production-signed, so it loads only with test signing on.",
        ),
        Guard::Installed { loaded: false, .. } => Finding::warn(LABEL_GUARD, "installed, but not loaded").with_detail(
            "Nothing is being blocked. Load it as administrator: fltmc load sdguard. Its System log events (source sdguard, ID 103) say when it was unloaded.",
        ),
        Guard::Installed { loaded: true, mode } => match Guard::effective_mode(mode) {
            2 => Finding::ok(LABEL_GUARD, "loaded, blocking both rules (Mode 2)").with_detail(
                "Blocks DLLs written to the ink folder (the public chain) and kernel-mode writes that would leave a user-owned or user-writable file in System32, Program Files and the like (variants).",
            ),
            1 => Finding::ok(LABEL_GUARD, "loaded, blocking the public chain (Mode 1)").with_detail(
                "Blocks DLLs written to the ink folder; the broader rule for variants only logs. Mode 2 blocks both once audit mode has shown no false positives here.",
            ),
            _ => Finding::info(LABEL_GUARD, "loaded, in audit mode: logging, not blocking").with_detail(
                "Set HKLM\\SYSTEM\\CurrentControlSet\\Services\\sdguard\\Parameters\\Mode to 1 and reload it (fltmc unload sdguard, fltmc load sdguard) to block the public chain.",
            ),
        },
    }
}

pub fn fix_status(fixes: &[Fix], build: &Build) -> FixStatus {
    if fixes.is_empty() {
        return FixStatus::NoneKnown;
    }
    let Some(number) = build.build else {
        return FixStatus::UnknownBuild;
    };
    match fixes.iter().find(|f| f.build == number) {
        None => FixStatus::NoneKnown,
        Some(f) => match build.ubr {
            Some(ubr) if ubr >= f.ubr => FixStatus::Installed(f.kb),
            Some(_) => FixStatus::Missing(f.kb),
            None => FixStatus::UnknownBuild,
        },
    }
}

/// The exposure verdict, from what was read.
pub fn exposure(clfs: Clfs, build: &Build, fix: &FixStatus, defender: Option<bool>, guard: Option<Guard>) -> Output {
    let mut out = Vec::new();
    let guarded = guard.is_some_and(Guard::enforcing);
    let in_scope = matches!(clfs, Clfs::Mode(Some(0 | 1)));
    let fixed = matches!(fix, FixStatus::Installed(_));

    let summary = match clfs {
        Clfs::Absent => {
            out.push(Finding::ok(LABEL_CLFS, "not on this Windows build").with_detail(
                "SignDrop needs CLFS logfile authentication, which Microsoft lists for Windows 11 25H2 and later and Windows Server 2025. Nothing to do for SignDrop here; the monthly updates cover the older CLFS flaws.",
            ));
            "Not in scope: this Windows build doesn't have CLFS logfile authentication".to_string()
        }
        Clfs::Mode(Some(mode @ (0 | 1))) => {
            let name = if mode == 0 { "enforcement" } else { "learning" };
            let value = format!("on, in {name} mode (Mode {mode})");
            let detail = "Both modes are in scope: the driver creates authentication files, and SignDrop abuses how it creates them. Leave it on; turning it off reopens the older CLFS memory-corruption exploits it blocks.";
            let row = if fixed { Finding::ok(LABEL_CLFS, value) } else { Finding::warn(LABEL_CLFS, value) };
            out.push(row.with_detail(detail));
            match fix {
                FixStatus::Installed(kb) => format!("Fixed: {kb} is installed"),
                FixStatus::Missing(kb) => format!("In scope for SignDrop, and {kb}, which fixes it, isn't installed"),
                _ if guarded => "In scope for SignDrop, with no Microsoft fix; SignDrop Guard is blocking the public chain".to_string(),
                _ => format!("In scope for SignDrop: CLFS authentication is in {name} mode and there's no Microsoft fix"),
            }
        }
        Clfs::Mode(Some(mode @ (2 | 3))) => {
            let who = if mode == 2 { "an administrator" } else { "Windows" };
            out.push(Finding::warn(LABEL_CLFS, format!("turned off by {who} (Mode {mode})")).with_detail(
                "Not exposed to SignDrop, but CLFS is open again to the memory-corruption exploits this feature blocks. Microsoft and the researcher both advise against turning it off as a SignDrop workaround. It's set in Group Policy: Computer Configuration > Administrative Templates > System > Filesystem > Enable / disable CLFS logfile authentication.",
            ));
            "Not in scope for SignDrop, but CLFS logfile authentication is off".to_string()
        }
        Clfs::Mode(Some(mode)) => {
            out.push(Finding::info(LABEL_CLFS, format!("Mode {mode}, which Microsoft doesn't document")).with_detail(format!(
                r"HKLM\{CLFS_KEY}. Microsoft documents 0 (enforcement), 1 (learning), 2 (off, by an administrator) and 3 (off, by Windows)."
            )));
            "Couldn't tell whether SignDrop applies: CLFS authentication has an undocumented mode".to_string()
        }
        Clfs::Mode(None) => {
            out.push(Finding::info(LABEL_CLFS, "the Authentication key has no Mode value").with_detail(format!(r"HKLM\{CLFS_KEY}")));
            "Couldn't tell whether SignDrop applies: CLFS authentication has no mode set".to_string()
        }
    };

    out.push(Finding::info("Windows", build.label()));

    if in_scope {
        out.push(match fix {
            FixStatus::Installed(kb) => Finding::ok(LABEL_FIX, format!("{kb} is installed")),
            FixStatus::Missing(kb) => Finding::crit(LABEL_FIX, format!("{kb} fixes SignDrop and isn't installed"))
                .with_detail("Install this month's cumulative update."),
            FixStatus::UnknownBuild => Finding::info(LABEL_FIX, "couldn't read this PC's build to compare"),
            FixStatus::NoneKnown => Finding::warn(LABEL_FIX, "none known").with_detail(format!(
                "There was no CVE, advisory or fix when this check was last updated ({STATUS_AS_OF}). Check Microsoft's Security Update Guide for a newer one."
            )),
        });
        match defender {
            Some(true) => out.push(Finding::info("Microsoft Defender", "running").with_detail(
                "The public code needs it: it has Defender open the prepared log as SYSTEM. Don't turn Defender off over this; Microsoft says Defender detects and blocks the published code.",
            )),
            Some(false) => out.push(Finding::info("Microsoft Defender", "not running").with_detail(
                "The published code goes through Defender, so it fails here as written. The researcher says other antimalware engines can be used the same way; that hasn't been confirmed.",
            )),
            None => {}
        }
        if let Some(g) = guard {
            out.push(guard_finding(g));
        }
        if !fixed {
            out.push(Finding::info("What to do", "leave the mitigation on, hunt, and record the next attempt").with_detail(
                "Leave CLFS authentication on. Run SignDrop hunt (sec.signdrop-hunt) to look for signs it was used, add the Sysmon config and Sigma rules from detections/signdrop so the next attempt is recorded, and stop untrusted programs running (App Control for Business or AppLocker): SignDrop needs to run its own program first. On lab machines, SignDrop Guard (guard/) blocks the write itself. Install Microsoft's fix when it ships.",
            ));
        }
    } else if let Some(g @ Guard::Installed { .. }) = guard {
        out.push(guard_finding(g));
    }
    Output::new(summary, out)
}

#[cfg(windows)]
fn read_exposure() -> (Clfs, Build, Option<bool>, Option<Guard>) {
    use crate::win::registry::{key_exists, read_dword, read_string, HKLM};
    const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let clfs = if key_exists(HKLM, CLFS_KEY) {
        Clfs::Mode(read_dword(HKLM, CLFS_KEY, "Mode"))
    } else {
        Clfs::Absent
    };
    let build = Build {
        release: read_string(HKLM, NT, "DisplayVersion"),
        build: read_string(HKLM, NT, "CurrentBuild").and_then(|b| b.trim().parse().ok()),
        ubr: read_dword(HKLM, NT, "UBR"),
    };
    let defender = Some(crate::win::session::running_in("MsMpEng.exe", None));
    let guard = match crate::win::scm::query(GUARD_SERVICE) {
        Ok(None) => Some(Guard::NotInstalled),
        Ok(Some(state)) => Some(Guard::Installed {
            loaded: state.running,
            mode: read_dword(HKLM, &format!(r"SYSTEM\CurrentControlSet\Services\{GUARD_SERVICE}\Parameters"), "Mode"),
        }),
        Err(_) => None,
    };
    (clfs, build, defender, guard)
}

// --------------------------------------------------------------------- hunt

pub struct SignDropHunt;

impl TriageModule for SignDropHunt {
    fn info(&self) -> ModuleInfo {
        ModuleInfo::new(
            "sec.signdrop-hunt",
            "SignDrop hunt",
            Category::Security,
            "Signs SignDrop was used here: the DLL it writes to the ink folder, its working folders, SYSTEM consoles in a signed-in session, and the Sysmon, Security and Defender events the chain leaves. Sees more as administrator and with Sysmon installed.",
        )
        .only("windows")
    }

    #[cfg(windows)]
    fn execute(&self, ctx: &RunContext) -> Result<Output, String> {
        let hunt = collect(ctx);
        Ok(hunt_output(&hunt))
    }

    #[cfg(not(windows))]
    fn execute(&self, _ctx: &RunContext) -> Result<Output, String> {
        Err("SignDrop is a Windows flaw; there's nothing to hunt for on Linux.".into())
    }
}

/// A file found where SignDrop puts one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileHit {
    pub path: String,
    /// The owner, as a name when it's a well-known account.
    pub owner: Option<String>,
    pub size: Option<u64>,
    /// Last written, as RFC 3339 UTC.
    pub modified: Option<String>,
}

/// A running shell, with what's needed to judge it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    /// The account's SID; `None` when it couldn't be read (another account's
    /// process, without administrator rights).
    pub sid: Option<String>,
    pub session: Option<u32>,
    /// The parent's name; `None` when the parent has exited.
    pub parent: Option<String>,
}

/// Which log an event came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Sysmon,
    Security,
    Defender,
    /// SignDrop Guard's entries in the System log.
    Guard,
}

impl Source {
    fn name(self) -> &'static str {
        match self {
            Source::Sysmon => "Sysmon",
            Source::Security => "Security log",
            Source::Defender => "Defender",
            Source::Guard => "SignDrop Guard",
        }
    }
}

/// One event, reduced to its ID, time and named data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HuntEvent {
    pub source: Source,
    pub id: u32,
    /// "2026-11-20 08:14:03 UTC".
    pub time: Option<String>,
    pub data: Vec<(String, String)>,
}

impl HuntEvent {
    pub fn from_xml(source: Source, xml: &str) -> Option<HuntEvent> {
        let system = crate::parse::evtxml::parse_system(xml)?;
        Some(HuntEvent {
            source,
            id: system.event_id,
            time: system.time_created.as_deref().map(short_time),
            data: crate::parse::evtxml::payload(xml),
        })
    }

    /// A named value ("" when absent). Names compare without case.
    fn get(&self, name: &str) -> &str {
        self.data.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map_or("", |(_, v)| v.as_str())
    }

    fn first(&self, names: &[&str]) -> &str {
        names.iter().map(|n| self.get(n)).find(|v| !v.is_empty()).unwrap_or("")
    }

    fn any_value(&self, test: impl Fn(&str) -> bool) -> bool {
        self.data.iter().any(|(_, v)| test(&v.to_ascii_lowercase()))
    }
}

/// Everything the hunt read, for [`hunt_output`].
#[derive(Debug, Clone, Default)]
pub struct Hunt {
    /// `hid.dll` or a `.cnpf` file in the ink folder.
    pub ink: Vec<FileHit>,
    /// The ink folder couldn't be listed.
    pub ink_unreadable: bool,
    /// The public code's `SigDrop_<GUID>` working folders.
    pub workdirs: Vec<String>,
    /// `.cnpf` files at the top of a temp folder.
    pub temp_cnpf: Vec<String>,
    pub shells: Vec<Proc>,
    pub events: Vec<HuntEvent>,
    pub elevated: bool,
    /// What couldn't be read, or only partly.
    pub gaps: Vec<String>,
}

/// Is a path inside `…\Common Files\microsoft shared\ink\`? Compares lowercase.
fn in_ink(lower: &str) -> bool {
    lower.contains(r"\microsoft shared\ink\")
}

/// The file name of a Windows path, lowercase.
fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_ascii_lowercase()
}

/// Windows' own folders, where the real hid.dll lives.
fn in_windows_dirs(lower: &str) -> bool {
    [r"\windows\system32\", r"\windows\syswow64\", r"\windows\winsxs\"].iter().any(|d| lower.contains(d))
}

/// Security products' engines: they don't make CLFS logs of their own.
const SECURITY_ENGINES: [&str; 6] =
    ["msmpeng.exe", "mpdefendercoreservice.exe", "mpcmdrun.exe", "nissrv.exe", "mssense.exe", "sensendr.exe"];

/// Windows servicing, which does write ink-folder DLLs during updates.
const SERVICING: [&str; 2] = ["tiworker.exe", "trustedinstaller.exe"];

const SHELLS: [&str; 4] = ["conhost.exe", "cmd.exe", "powershell.exe", "pwsh.exe"];

const SYSTEM_SID: &str = "S-1-5-18";

fn mentions_public_code(lower: &str) -> bool {
    lower.contains("sigdrop") || lower.contains("signdrop")
}

/// "2026-11-20T08:14:03.1234567Z" → "2026-11-20 08:14:03 UTC".
fn short_time(t: &str) -> String {
    let whole = t.split('.').next().unwrap_or(t).trim_end_matches('Z');
    format!("{} UTC", whole.replacen('T', " ", 1))
}

/// One thing the hunt found, before repeats are folded together.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub severity: Severity,
    pub label: String,
    pub value: String,
    pub detail: String,
}

impl Hit {
    fn new(severity: Severity, label: impl Into<String>, value: impl Into<String>, detail: impl Into<String>) -> Hit {
        Hit { severity, label: label.into(), value: value.into(), detail: detail.into() }
    }
}

/// What one event says about SignDrop, if anything.
pub fn judge(e: &HuntEvent) -> Option<Hit> {
    let src = e.source.name();
    match (e.source, e.id) {
        // FileCreate, FileDelete (archived), FileDeleteDetected, FileExecutableDetected.
        (Source::Sysmon, 11 | 23 | 26 | 29) => {
            let target = e.get("TargetFilename");
            let lower = target.to_ascii_lowercase();
            let image = e.get("Image");
            let writer = file_name(image);
            let deleted = matches!(e.id, 23 | 26);
            let verb = if deleted { "deleted from" } else { "written to" };
            let detail = format!("File: {target} · Process: {image} · Account: {}", e.get("User"));
            if in_ink(&lower) && (lower.ends_with(".dll") || lower.ends_with(".cnpf")) {
                let name = file_name(target);
                let telltale = name == "hid.dll" || name.ends_with(".cnpf") || SECURITY_ENGINES.contains(&writer.as_str());
                if telltale {
                    return Some(Hit::new(
                        Severity::Critical,
                        format!("{src}: {name} {verb} the ink folder"),
                        format!("by {writer}"),
                        format!("{detail} · Windows doesn't put hid.dll in this folder. SignDrop's public code has CLFS write it there as SYSTEM, has consent.exe load it, then deletes it. {ATTACK}"),
                    ));
                }
                if !deleted && !SERVICING.contains(&writer.as_str()) {
                    return Some(Hit::new(
                        Severity::Warning,
                        format!("{src}: a DLL written to the ink folder"),
                        format!("{name} by {writer}"),
                        format!("{detail} · Windows updates (TiWorker.exe, TrustedInstaller.exe) write here; anything else is worth a look."),
                    ));
                }
                return None;
            }
            if lower.ends_with(".cnpf") && SECURITY_ENGINES.contains(&writer.as_str()) {
                return Some(Hit::new(
                    Severity::Warning,
                    format!("{src}: a CLFS authentication file made by security software"),
                    format!("{} by {writer}", file_name(target)),
                    format!("{detail} · SignDrop has the antimalware engine open a prepared CLFS log, so the driver makes the .cnpf file as SYSTEM. Engines don't make CLFS logs of their own."),
                ));
            }
            if lower.contains(r"\temp\sigdrop_") {
                return Some(Hit::new(
                    Severity::Critical,
                    format!("{src}: the public SignDrop code's working folder"),
                    format!("used by {writer}"),
                    format!("{detail} · The published code works in %TEMP%\\SigDrop_<GUID>. A rebuilt copy can use any name, so this only catches the unmodified sample."),
                ));
            }
            None
        }
        (Source::Sysmon, 7) => {
            let image = e.get("Image");
            let loaded = e.get("ImageLoaded");
            let lower = loaded.to_ascii_lowercase();
            let host = file_name(image);
            let detail = format!("Loaded: {loaded} · Into: {image} · Account: {}", e.get("User"));
            if host == "consent.exe" && in_ink(&lower) {
                return Some(Hit::new(
                    Severity::Critical,
                    format!("{src}: consent.exe loaded a DLL from the ink folder"),
                    file_name(loaded),
                    format!("{detail} · consent.exe (the UAC prompt) runs as SYSTEM; SignDrop's DLL is loaded this way to start a SYSTEM console. {ATTACK}"),
                ));
            }
            if file_name(loaded) == "hid.dll" && !in_windows_dirs(&lower) {
                return Some(Hit::new(
                    Severity::Critical,
                    format!("{src}: hid.dll loaded from outside Windows' folders"),
                    format!("into {host}"),
                    format!("{detail} · The real hid.dll is in System32. {ATTACK}"),
                ));
            }
            None
        }
        (Source::Sysmon, 1) | (Source::Security, 4688) => {
            let parent = e.first(&["ParentImage", "ParentProcessName"]);
            let image = e.first(&["Image", "NewProcessName"]);
            let account = e.first(&["User", "TargetUserName", "SubjectUserName"]);
            let detail = format!("Program: {image} · Started by: {parent} · Account: {account} · Command line: {}", e.get("CommandLine"));
            if file_name(parent) == "consent.exe" {
                return Some(Hit::new(
                    Severity::Critical,
                    format!("{src}: a program started by the UAC prompt (consent.exe)"),
                    file_name(image),
                    format!("{detail} · consent.exe only shows the prompt; Windows starts the elevated program through the AppInfo service, not from consent.exe. SignDrop's DLL inside consent.exe starts a SYSTEM console. {ATTACK}"),
                ));
            }
            let named = [image, e.get("CommandLine"), e.get("OriginalFileName")].iter().any(|v| mentions_public_code(&v.to_ascii_lowercase()));
            let hashed = e.get("Hashes").to_ascii_lowercase().contains(PUBLIC_SHA256);
            if named || hashed {
                return Some(Hit::new(
                    Severity::Critical,
                    format!("{src}: the public SignDrop program ran"),
                    file_name(image),
                    format!("{detail} · Matched the project's name{}. A renamed rebuild won't match this; the other checks look for what it does.", if hashed { " and the released build's SHA-256" } else { "" }),
                ));
            }
            None
        }
        // Malware detected, action taken, quarantined, real-time detection, action.
        (Source::Defender, 1006 | 1007 | 1015 | 1116 | 1117) => {
            let about = e.any_value(|v| mentions_public_code(v) || (in_ink(v) && v.contains("hid.dll")));
            about.then(|| {
                Hit::new(
                    Severity::Critical,
                    format!("{src}: SignDrop detected"),
                    e.first(&["Threat Name", "Threat ID"]).to_string(),
                    format!(
                        "Path: {} · Process: {} · Account: {} · Defender stopped this attempt, but someone ran the exploit: find how their program got onto the PC.",
                        e.get("Path"),
                        e.get("Process Name"),
                        e.get("Detection User")
                    ),
                )
            })
        }
        (Source::Defender, 5001) => Some(Hit::new(
            Severity::Warning,
            format!("{src}: real-time protection was turned off"),
            "a lead, not proof",
            "The researcher claims SignDrop can switch off antivirus and EDR. Check who turned it off and why.",
        )),
        (Source::Defender, 5013) => Some(Hit::new(
            Severity::Warning,
            format!("{src}: tamper protection blocked a change"),
            "a lead, not proof",
            format!("Something tried to change Defender's settings. Value: {}", e.first(&["Value", "Changed Value"])),
        )),
        (Source::Defender, 2001) => Some(Hit::new(
            Severity::Info,
            format!("{src}: a definition update failed"),
            "a lead, not proof",
            "SignDrop's code calls Defender's signature-update interface with a path it controls, which can show as a failed update. A PC that was offline fails updates too.",
        )),
        (Source::Guard, 101 | 102) => Some(guard_hit(e)),
        (Source::Guard, 103) => Some(Hit::new(
            Severity::Warning,
            format!("{src} was unloaded"),
            "a lead, not proof",
            "An administrator, or something already running as SYSTEM, unloaded the filter; nothing was blocked until it was loaded again. Check it was planned.",
        )),
        _ => None,
    }
}

/// A SignDrop Guard decision (101 audit, 102 blocked). The event's strings
/// are the rule, the file (its end, when long) and the process; they're
/// found by what they look like, so the driver's name in front doesn't
/// matter.
fn guard_hit(e: &HuntEvent) -> Hit {
    let values: Vec<&str> = e.data.iter().map(|(_, v)| v.as_str()).collect();
    let rule = values.iter().copied().find(|v| *v == "ink-dll" || *v == "untrusted-sd").unwrap_or("");
    let file = values.iter().copied().find(|v| v.contains('\\') && !v.starts_with("\\Driver\\")).unwrap_or("");
    let process = values.iter().copied().rev().find(|v| v.to_ascii_lowercase().ends_with(".exe")).unwrap_or("an unknown program");
    let blocked = e.id == 102;
    let name = if file.is_empty() { "a file".to_string() } else { file_name(file) };
    let value = format!("{name} by {process}");
    let detail = |what: &str| format!("File: {file} · Process: {process} · {what}");
    match (rule, blocked) {
        ("ink-dll", true) => Hit::new(
            Severity::Critical,
            "SignDrop Guard blocked a DLL written to the ink folder",
            value,
            detail("The guard stopped it, but this is the SignDrop chain or something built like it, run on this PC. Find how that program got here, and who was signed in. ATT&CK T1068, T1574.001."),
        ),
        ("ink-dll", false) => Hit::new(
            Severity::Critical,
            "SignDrop Guard (audit mode) saw a DLL written to the ink folder",
            value,
            detail("Audit mode only logs, so this write went through: treat the PC as compromised if a SYSTEM console followed. Windows servicing is exempt, so this wasn't an update. ATT&CK T1068, T1574.001."),
        ),
        (_, true) => Hit::new(
            Severity::Warning,
            "SignDrop Guard blocked a user-owned file in a protected folder",
            value,
            detail("A kernel-mode write that would have left this file owned by, or writable by, an account that isn't an administrator. That's what a SignDrop variant does; check it isn't a driver doing something legitimate before trusting the block."),
        ),
        (_, false) => Hit::new(
            Severity::Warning,
            "SignDrop Guard (audit mode) saw a user-owned file in a protected folder",
            value,
            detail("A kernel-mode write left this file owned by, or writable by, an account that isn't an administrator. A SignDrop variant does this; so might a driver. Look at the file and what made it."),
        ),
    }
}

/// Repeats of one hit are one row: how many times, and when (events arrive
/// newest first).
pub fn fold(hits: Vec<(Hit, Option<String>)>) -> Vec<Finding> {
    let mut groups: Vec<(Hit, usize, Option<String>, Option<String>)> = Vec::new();
    for (hit, time) in hits {
        match groups.iter_mut().find(|(h, ..)| h.label == hit.label && h.value == hit.value) {
            Some((_, count, _, oldest)) => {
                *count += 1;
                if time.is_some() {
                    *oldest = time;
                }
            }
            None => groups.push((hit, 1, time.clone(), time)),
        }
    }
    groups
        .into_iter()
        .map(|(hit, count, newest, oldest)| {
            let when = match (count, newest, oldest) {
                (1, Some(t), _) => format!(" · {t}"),
                (n, Some(new), Some(old)) if new != old => format!(" · {n} times, {old} to {new}"),
                (n, Some(t), _) => format!(" · {n} times, last {t}"),
                (1, None, _) => String::new(),
                (n, None, _) => format!(" · {n} times"),
            };
            let value = if hit.value.is_empty() { when.trim_start_matches(" · ").to_string() } else { format!("{}{when}", hit.value) };
            Finding::new(hit.label, value, hit.severity).with_detail(hit.detail).with_metric(count as f64, "events", true)
        })
        .collect()
}

/// Running SYSTEM shells in a signed-in session.
pub fn shell_findings(procs: &[Proc], elevated: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    for p in procs {
        let name = p.name.to_ascii_lowercase();
        if !SHELLS.contains(&name.as_str()) || p.session.is_none_or(|s| s == 0) || p.sid.as_deref() != Some(SYSTEM_SID) {
            continue;
        }
        let parent = p.parent.as_deref().map(str::to_ascii_lowercase);
        let from_consent = parent.as_deref() == Some("consent.exe");
        let session = p.session.unwrap_or_default();
        let started_by = match &p.parent {
            Some(name) => format!("started by {name}"),
            None => "the program that started it has exited".into(),
        };
        let detail = format!(
            "{} · PID {} · session {session}. Programs running as SYSTEM normally stay in session 0, where nobody signs in.",
            p.exe.as_deref().unwrap_or(&p.name),
            p.pid
        );
        if name == "conhost.exe" && (from_consent || parent.is_none()) {
            out.push(
                Finding::crit("A SYSTEM console in a signed-in session", format!("{} (PID {}) · {started_by}", p.name, p.pid)).with_detail(format!(
                    "{detail} SignDrop's public code ends with exactly this: conhost.exe as SYSTEM on the user's desktop, started from consent.exe, which it then closes. Treat the PC as compromised: isolate it and keep it on for the investigation. {ATTACK}"
                )),
            );
        } else {
            out.push(
                Finding::warn("A SYSTEM shell in a signed-in session", format!("{} (PID {}) · {started_by}", p.name, p.pid)).with_detail(format!(
                    "{detail} Some remote-support tools do this on purpose; if nobody is supporting this PC right now, look at what started it."
                )),
            );
        }
    }
    if out.is_empty() {
        out.push(if elevated {
            Finding::ok("SYSTEM consoles", "none in a signed-in session")
        } else {
            Finding::info("SYSTEM consoles", "not checked: which programs run as SYSTEM can only be seen as administrator")
        });
    }
    out
}

/// Files on disk where SignDrop leaves them.
pub fn disk_findings(hunt: &Hunt) -> Vec<Finding> {
    let mut out = Vec::new();
    for f in &hunt.ink {
        let mut detail = vec![format!("File: {}", f.path)];
        if let Some(o) = &f.owner {
            detail.push(format!("Owner: {o}"));
        }
        if let Some(s) = f.size {
            detail.push(format!("{s} bytes"));
        }
        if let Some(m) = &f.modified {
            detail.push(format!("Last written {m}"));
        }
        detail.push("Windows doesn't put this file in the ink folder. SignDrop's public code writes it there as SYSTEM and deletes it once consent.exe has loaded it; one still here is from a run that didn't finish or a modified copy. Don't delete it: keep it for the investigation.".into());
        detail.push(ATTACK.into());
        out.push(Finding::crit(format!("In the ink folder: {}", file_name(&f.path)), "present").with_detail(detail.join(" · ")));
    }
    if hunt.ink_unreadable {
        out.push(Finding::info("The ink folder", "couldn't be read, so it wasn't checked"));
    } else if hunt.ink.is_empty() {
        out.push(Finding::ok("The ink folder", "no hid.dll or CLFS authentication file").with_detail(
            "The public code deletes its DLL afterwards, so an empty folder doesn't clear the PC on its own; the events below are what last.",
        ));
    }
    for w in &hunt.workdirs {
        out.push(Finding::crit("The public SignDrop code's working folder", w.clone()).with_detail(
            "The published code works in %TEMP%\\SigDrop_<GUID> and normally deletes it on exit; one left behind is from a run that crashed or was stopped. A rebuilt copy can use another name.",
        ));
    }
    if !hunt.temp_cnpf.is_empty() {
        let n = hunt.temp_cnpf.len();
        out.push(Finding::warn("CLFS authentication files in temp folders", format!("{n} file{}", plural(n))).with_detail(format!(
            "{} · CLFS logs are rarely kept in temp folders, and SignDrop builds its log in one. A lead, not proof: see what made them.",
            hunt.temp_cnpf.iter().take(10).cloned().collect::<Vec<_>>().join(" · ")
        )));
    }
    out
}

/// The hunt's rows and summary.
pub fn hunt_output(hunt: &Hunt) -> Output {
    let mut findings = disk_findings(hunt);
    findings.extend(shell_findings(&hunt.shells, hunt.elevated));
    let hits: Vec<(Hit, Option<String>)> = hunt.events.iter().filter_map(|e| judge(e).map(|h| (h, e.time.clone()))).collect();
    let mut events = fold(hits);
    events.sort_by_key(|f| std::cmp::Reverse(f.severity.rank()));
    findings.extend(events);
    findings.extend(hunt.gaps.iter().map(|g| Finding::info("Coverage", g.clone())));

    let count = |s: Severity| findings.iter().filter(|f| f.severity == s).count();
    let (crit, warn) = (count(Severity::Critical), count(Severity::Warning));
    let summary = if crit > 0 {
        format!("{crit} sign{} SignDrop was used on this PC", plural(crit))
    } else if warn > 0 {
        format!("No proof SignDrop ran; {warn} lead{} to look at", plural(warn))
    } else if hunt.gaps.is_empty() {
        "No signs of SignDrop".to_string()
    } else {
        "No signs of SignDrop in what could be read".to_string()
    };
    Output::new(summary, findings)
}

// ------------------------------------------------------- Windows collection

/// Sysmon's log, where the write, the load and the console show up even
/// after the exploit deletes its DLL.
#[cfg(windows)]
const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
#[cfg(windows)]
const DEFENDER: &str = "Microsoft-Windows-Windows Defender/Operational";

/// The fixed queries. Values are compared in Rust afterwards, except the
/// exact consent.exe paths, which keep the first two cheap.
#[cfg(windows)]
const Q_CONSENT_CHILD: &str = r"*[System[EventID=1 and TimeCreated[timediff(@SystemTime) <= 2592000000]]] and *[EventData[Data[@Name='ParentImage']='C:\Windows\System32\consent.exe']]";
#[cfg(windows)]
const Q_CONSENT_LOADS: &str = r"*[System[EventID=7 and TimeCreated[timediff(@SystemTime) <= 2592000000]]] and *[EventData[Data[@Name='Image']='C:\Windows\System32\consent.exe']]";
#[cfg(windows)]
const Q_FILES: &str =
    "*[System[(EventID=11 or EventID=23 or EventID=26 or EventID=29) and TimeCreated[timediff(@SystemTime) <= 604800000]]]";
#[cfg(windows)]
const Q_SECURITY_CONSENT_CHILD: &str = r"*[System[EventID=4688 and TimeCreated[timediff(@SystemTime) <= 2592000000]]] and *[EventData[Data[@Name='ParentProcessName']='C:\Windows\System32\consent.exe']]";
#[cfg(windows)]
const Q_DEFENDER: &str = "*[System[(EventID=1006 or EventID=1007 or EventID=1015 or EventID=1116 or EventID=1117 or EventID=2001 or EventID=5001 or EventID=5013) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]";

#[cfg(windows)]
const Q_GUARD: &str = "*[System[Provider[@Name='sdguard'] and (EventID=101 or EventID=102 or EventID=103) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]";

/// Newest Sysmon file events read; enough for days on most PCs.
#[cfg(windows)]
const FILE_EVENTS: usize = 5_000;
/// Entries read at the top of each temp folder.
#[cfg(windows)]
const TEMP_ENTRIES: usize = 20_000;

#[cfg(windows)]
fn collect(ctx: &RunContext) -> Hunt {
    let mut hunt = Hunt { elevated: crate::host::is_elevated(), ..Hunt::default() };
    if !hunt.elevated {
        hunt.gaps.push("Not running as administrator: other people's temp folders, the Security and Sysmon logs, and programs running as SYSTEM can't be read. Run elevated for the full hunt.".into());
    }
    ctx.log("Looking in the ink folder…");
    match ink_files() {
        Ok(files) => hunt.ink = files,
        Err(()) => hunt.ink_unreadable = true,
    }
    ctx.log("Looking in temp folders…");
    temp_folders(&mut hunt);
    ctx.log("Looking for SYSTEM consoles…");
    hunt.shells = shells();
    ctx.log("Reading Sysmon, Security and Defender events…");
    events(&mut hunt);
    hunt
}

#[cfg(windows)]
fn ink_folder() -> std::path::PathBuf {
    use crate::win::dirs::{program_files, system_drive};
    program_files()
        .unwrap_or_else(|| std::path::PathBuf::from(format!(r"{}\Program Files", system_drive())))
        .join(r"Common Files\microsoft shared\ink")
}

#[cfg(windows)]
fn owner_name(sid: &str) -> String {
    match sid {
        "S-1-5-18" => "SYSTEM".into(),
        "S-1-5-32-544" => "Administrators".into(),
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" => "TrustedInstaller".into(),
        other => crate::trust::sid_name(other),
    }
}

#[cfg(windows)]
fn ink_files() -> Result<Vec<FileHit>, ()> {
    let entries = match std::fs::read_dir(ink_folder()) {
        Ok(entries) => entries,
        // Server Core and some editions have no ink folder: nothing to find.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(()),
    };
    Ok(entries
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            name == "hid.dll" || name.ends_with(".cnpf")
        })
        .map(|e| {
            let path = e.path();
            let meta = std::fs::symlink_metadata(&path).ok();
            FileHit {
                path: path.display().to_string(),
                owner: crate::win::trust::security(&path).ok().map(|(o, _)| owner_name(&o)),
                size: meta.as_ref().map(|m| m.len()),
                modified: meta
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| crate::parse::time::epoch_to_rfc3339(d.as_secs())),
            }
        })
        .collect())
}

/// `C:\Windows\Temp` and each profile's `AppData\Local\Temp`, from the
/// ProfileList key (environment variables aren't trusted for where things are).
#[cfg(windows)]
fn temp_roots() -> Vec<std::path::PathBuf> {
    use crate::win::registry::{read_hklm_string, subkeys, HKLM};
    const LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let mut roots = vec![crate::win::dirs::windows().join("Temp")];
    for sid in subkeys(HKLM, LIST) {
        // Local and domain accounts (S-1-5-21), Microsoft Entra ID accounts (S-1-12-1).
        if !(sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")) || sid.ends_with(".bak") {
            continue;
        }
        if let Some(profile) = read_hklm_string(&format!(r"{LIST}\{sid}"), "ProfileImagePath") {
            let temp = std::path::PathBuf::from(profile).join(r"AppData\Local\Temp");
            if !roots.contains(&temp) {
                roots.push(temp);
            }
        }
    }
    roots
}

#[cfg(windows)]
fn temp_folders(hunt: &mut Hunt) {
    use crate::util::is_link;
    let mut unreadable = 0usize;
    for root in temp_roots() {
        let Ok(entries) = std::fs::read_dir(&root) else {
            if root.exists() {
                unreadable += 1;
            }
            continue;
        };
        for entry in entries.flatten().take(TEMP_ENTRIES) {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if name.starts_with("sigdrop_") && (meta.is_dir() || is_link(&meta)) {
                hunt.workdirs.push(entry.path().display().to_string());
            } else if name.ends_with(".cnpf") && meta.is_file() {
                hunt.temp_cnpf.push(entry.path().display().to_string());
            }
        }
    }
    if unreadable > 0 {
        hunt.gaps.push(format!("{unreadable} temp folder{} couldn't be read.", plural(unreadable)));
    }
}

#[cfg(windows)]
fn shells() -> Vec<Proc> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_user(UpdateKind::Always).with_exe(UpdateKind::OnlyIfNotSet),
    );
    let all = sys.processes();
    all.values()
        .filter(|p| SHELLS.contains(&p.name().to_string_lossy().to_ascii_lowercase().as_str()))
        .map(|p| {
            // A parent that started after its child is a new process that got
            // the old one's ID: the real parent has exited.
            let parent = p
                .parent()
                .and_then(|id| all.get(&id))
                .filter(|parent| parent.start_time() <= p.start_time())
                .map(|parent| parent.name().to_string_lossy().into_owned());
            Proc {
                pid: p.pid().as_u32(),
                name: p.name().to_string_lossy().into_owned(),
                exe: p.exe().map(|e| e.display().to_string()),
                sid: p.user_id().map(|u| u.to_string()),
                session: crate::win::session::session_of(p.pid().as_u32()),
                parent,
            }
        })
        .collect()
}

#[cfg(windows)]
fn events(hunt: &mut Hunt) {
    use crate::win::eventlog::query_xml;
    let mut read = |source: Source, channel: &str, query: &'static str, max: usize| -> Result<usize, ()> {
        let rows = query_xml(channel, query, max).map_err(|_| ())?;
        let n = rows.len();
        hunt.events.extend(rows.iter().filter_map(|x| HuntEvent::from_xml(source, x)));
        Ok(n)
    };

    let child = read(Source::Sysmon, SYSMON, Q_CONSENT_CHILD, 200);
    let loads = read(Source::Sysmon, SYSMON, Q_CONSENT_LOADS, 500);
    let files = read(Source::Sysmon, SYSMON, Q_FILES, FILE_EVENTS);
    let security = read(Source::Security, "Security", Q_SECURITY_CONSENT_CHILD, 200);
    let defender = read(Source::Defender, DEFENDER, Q_DEFENDER, 500);
    // No entries is the normal answer, including where the guard isn't installed.
    let _ = read(Source::Guard, "System", Q_GUARD, 200);

    if child.is_err() && loads.is_err() && files.is_err() {
        hunt.gaps.push("Sysmon isn't installed, or its log needs administrator rights. Without it (or an EDR), the ink-folder write can't be seen after the exploit deletes its DLL. detections/signdrop has a Sysmon config for these events.".into());
    } else if files == Ok(FILE_EVENTS) {
        let oldest = hunt
            .events
            .iter()
            .rev()
            .filter(|e| e.source == Source::Sysmon && matches!(e.id, 11 | 23 | 26 | 29))
            .find_map(|e| e.time.clone())
            .unwrap_or_else(|| "an unknown time".into());
        hunt.gaps.push(format!("Sysmon file events: read the newest {FILE_EVENTS}, back to {oldest}. Use the Sigma rules in a SIEM for longer."));
    }
    if security.is_err() && hunt.elevated {
        hunt.gaps.push("The Security log couldn't be read.".into());
    } else if security.is_ok() && child.is_err() {
        hunt.gaps.push("Programs started appear in the Security log (4688) only when 'Audit Process Creation' is on.".into());
    }
    if defender.is_err() {
        hunt.gaps.push("Defender's log couldn't be read; another antivirus keeps its own records.".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(b: u32, ubr: u32) -> Build {
        Build { release: Some("25H2".into()), build: Some(b), ubr: Some(ubr) }
    }

    fn by<'a>(out: &'a Output, label: &str) -> &'a Finding {
        out.findings.iter().find(|f| f.label == label).unwrap_or_else(|| panic!("no {label} in {:?}", out.findings))
    }

    #[test]
    fn modes_map_to_scope() {
        let b = build(26200, 7171);
        let none = FixStatus::NoneKnown;

        let enforced = exposure(Clfs::Mode(Some(0)), &b, &none, Some(true), None);
        assert!(enforced.summary.starts_with("In scope") && enforced.summary.contains("enforcement"), "{}", enforced.summary);
        assert_eq!(by(&enforced, LABEL_CLFS).severity, Severity::Warning);
        assert_eq!(by(&enforced, LABEL_FIX).value, "none known");
        assert!(by(&enforced, LABEL_FIX).detail.as_deref().unwrap().contains(STATUS_AS_OF));
        assert!(by(&enforced, "What to do").detail.as_deref().unwrap().contains("sec.signdrop-hunt"));
        assert_eq!(by(&enforced, "Microsoft Defender").value, "running");

        let learning = exposure(Clfs::Mode(Some(1)), &b, &none, Some(false), None);
        assert!(learning.summary.contains("learning"));
        assert!(by(&learning, "Microsoft Defender").detail.as_deref().unwrap().contains("fails here as written"));

        for mode in [2, 3] {
            let off = exposure(Clfs::Mode(Some(mode)), &b, &none, Some(true), None);
            assert!(off.summary.starts_with("Not in scope") && off.summary.contains("off"));
            assert_eq!(by(&off, LABEL_CLFS).severity, Severity::Warning, "protection off is still worth a look");
            assert!(off.findings.iter().all(|f| f.label != LABEL_FIX && f.label != "What to do"));
        }

        let absent = exposure(Clfs::Absent, &b, &none, Some(true), None);
        assert_eq!(by(&absent, LABEL_CLFS).severity, Severity::Ok);
        assert!(absent.findings.iter().all(|f| f.severity != Severity::Warning));

        assert_eq!(by(&exposure(Clfs::Mode(Some(9)), &b, &none, None, None), LABEL_CLFS).severity, Severity::Info);
        assert_eq!(by(&exposure(Clfs::Mode(None), &b, &none, None, None), LABEL_CLFS).severity, Severity::Info);
        assert_eq!(by(&absent, "Windows").value, "25H2 (build 26200.7171)");
    }

    #[test]
    fn a_known_fix_is_checked_against_the_build() {
        let fixes = [Fix { build: 26200, ubr: 7300, kb: "KB5099999" }];
        assert_eq!(fix_status(&[], &build(26200, 1)), FixStatus::NoneKnown);
        assert_eq!(fix_status(&fixes, &build(26200, 7300)), FixStatus::Installed("KB5099999"));
        assert_eq!(fix_status(&fixes, &build(26200, 7299)), FixStatus::Missing("KB5099999"));
        assert_eq!(fix_status(&fixes, &build(26100, 9000)), FixStatus::NoneKnown, "another build isn't covered by this row");
        assert_eq!(fix_status(&fixes, &Build::default()), FixStatus::UnknownBuild);
        assert!(FIXES.is_empty(), "no fix existed when this was written; update STATUS_AS_OF with the list");

        let fixed = exposure(Clfs::Mode(Some(0)), &build(26200, 7300), &FixStatus::Installed("KB5099999"), Some(true), None);
        assert!(fixed.summary.starts_with("Fixed"));
        assert!(fixed.findings.iter().all(|f| f.severity != Severity::Warning && f.severity != Severity::Critical));
        let missing = exposure(Clfs::Mode(Some(0)), &build(26200, 1), &FixStatus::Missing("KB5099999"), Some(true), None);
        assert_eq!(by(&missing, LABEL_FIX).severity, Severity::Critical);
    }

    fn sysmon(id: u32, data: &[(&str, &str)]) -> HuntEvent {
        HuntEvent {
            source: Source::Sysmon,
            id,
            time: Some("2026-11-20 08:14:03 UTC".into()),
            data: data.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        }
    }

    const INK_HID: &str = r"C:\Program Files\Common Files\microsoft shared\ink\hid.dll";
    const MSMPENG: &str = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25110.5-0\MsMpEng.exe";

    #[test]
    fn the_public_chain_is_caught_at_each_step() {
        // Stage 4: the redirected .cnpf creation lands as hid.dll, written by Defender's engine.
        let write = judge(&sysmon(11, &[("Image", MSMPENG), ("TargetFilename", INK_HID), ("User", "NT AUTHORITY\\SYSTEM")])).unwrap();
        assert_eq!(write.severity, Severity::Critical);
        assert_eq!(write.label, "Sysmon: hid.dll written to the ink folder");
        assert_eq!(write.value, "by msmpeng.exe");

        // Stage 5: consent.exe loads it, then starts the SYSTEM console.
        let load = judge(&sysmon(7, &[("Image", r"C:\Windows\System32\consent.exe"), ("ImageLoaded", INK_HID)])).unwrap();
        assert_eq!(load.severity, Severity::Critical);
        let child = judge(&sysmon(1, &[("Image", r"C:\Windows\System32\conhost.exe"), ("ParentImage", r"C:\Windows\System32\consent.exe"), ("User", "NT AUTHORITY\\SYSTEM")])).unwrap();
        assert_eq!(child.severity, Severity::Critical);
        assert_eq!(child.value, "conhost.exe");

        // Cleanup: the transacted delete, when Sysmon logs deletes.
        let gone = judge(&sysmon(26, &[("Image", r"C:\Users\pat\Downloads\x.exe"), ("TargetFilename", INK_HID)])).unwrap();
        assert_eq!(gone.label, "Sysmon: hid.dll deleted from the ink folder");

        // The same parent in the Security log's 4688.
        let security = HuntEvent {
            source: Source::Security,
            id: 4688,
            time: None,
            data: vec![("NewProcessName".into(), r"C:\Windows\System32\conhost.exe".into()), ("ParentProcessName".into(), r"C:\Windows\System32\consent.exe".into())],
        };
        assert_eq!(judge(&security).unwrap().label, "Security log: a program started by the UAC prompt (consent.exe)");
    }

    #[test]
    fn variants_and_tripwires() {
        // A renamed payload is still a DLL a security engine wrote into the ink folder.
        let renamed = judge(&sysmon(11, &[("Image", MSMPENG), ("TargetFilename", r"C:\Program Files\Common Files\microsoft shared\ink\tipskins.dll")])).unwrap();
        assert_eq!(renamed.severity, Severity::Critical);
        // hid.dll loaded from anywhere but Windows' own folders.
        let elsewhere = judge(&sysmon(7, &[("Image", r"C:\Program Files\App\app.exe"), ("ImageLoaded", r"C:\Users\pat\AppData\Local\Temp\hid.dll")])).unwrap();
        assert_eq!(elsewhere.severity, Severity::Critical);
        // A .cnpf file made by an antimalware engine.
        let cnpf = judge(&sysmon(11, &[("Image", MSMPENG), ("TargetFilename", r"C:\Users\pat\AppData\Local\Temp\x\log.blf.cnpf")])).unwrap();
        assert_eq!(cnpf.severity, Severity::Warning);
        // The unmodified sample's name and hash.
        assert!(judge(&sysmon(1, &[("Image", r"C:\Users\pat\Downloads\SigDrop.exe"), ("ParentImage", r"C:\Windows\explorer.exe")])).is_some());
        let hashed = sysmon(1, &[("Image", r"C:\Users\pat\Downloads\update.exe"), ("Hashes", &format!("SHA256={},IMPHASH=00", PUBLIC_SHA256.to_uppercase()))]);
        assert!(judge(&hashed).unwrap().value.contains("update.exe"));
        let workdir = judge(&sysmon(11, &[("Image", r"C:\Users\pat\Downloads\x.exe"), ("TargetFilename", r"C:\Users\pat\AppData\Local\Temp\SigDrop_1b2c\log.blf")])).unwrap();
        assert_eq!(workdir.severity, Severity::Critical);
    }

    #[test]
    fn ordinary_activity_stays_quiet() {
        // Windows servicing updating an ink-folder DLL.
        assert!(judge(&sysmon(11, &[("Image", r"C:\Windows\WinSxS\amd64_x\TiWorker.exe"), ("TargetFilename", r"C:\Program Files\Common Files\microsoft shared\ink\tiptsf.dll")])).is_none());
        // The real hid.dll loading.
        assert!(judge(&sysmon(7, &[("Image", r"C:\Windows\explorer.exe"), ("ImageLoaded", r"C:\Windows\System32\hid.dll")])).is_none());
        // A normal process start and a normal .cnpf beside a log.
        assert!(judge(&sysmon(1, &[("Image", r"C:\Windows\System32\notepad.exe"), ("ParentImage", r"C:\Windows\explorer.exe")])).is_none());
        assert!(judge(&sysmon(11, &[("Image", r"C:\Windows\System32\svchost.exe"), ("TargetFilename", r"C:\Windows\System32\LogFiles\x.blf.cnpf")])).is_none());
        // An ordinary Defender detection belongs to sec.blocks.
        let eicar = HuntEvent {
            source: Source::Defender,
            id: 1116,
            time: None,
            data: vec![("Threat Name".into(), "Virus:DOS/EICAR_Test_File".into()), ("Path".into(), r"file:_C:\Users\pat\Downloads\eicar.com".into())],
        };
        assert!(judge(&eicar).is_none());
    }

    #[test]
    fn defender_events() {
        let caught = HuntEvent {
            source: Source::Defender,
            id: 1116,
            time: None,
            data: vec![
                ("Threat Name".into(), "Exploit:Win64/Generic".into()),
                ("Path".into(), r"file:_C:\Users\pat\Downloads\SigDrop.exe".into()),
            ],
        };
        let hit = judge(&caught).unwrap();
        assert_eq!((hit.severity, hit.value.as_str()), (Severity::Critical, "Exploit:Win64/Generic"));
        let off = HuntEvent { source: Source::Defender, id: 5001, time: None, data: vec![] };
        assert_eq!(judge(&off).unwrap().severity, Severity::Warning);
    }

    #[test]
    fn events_parse_from_rendered_xml() {
        let xml = r"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385f-c22a-43e0-bf4c-06f5698ffbd9}'/><EventID>11</EventID><Level>4</Level><TimeCreated SystemTime='2026-11-20T08:14:03.1234567Z'/></System><EventData><Data Name='Image'>C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25110.5-0\MsMpEng.exe</Data><Data Name='TargetFilename'>C:\Program Files\Common Files\microsoft shared\ink\hid.dll</Data><Data Name='User'>NT AUTHORITY\SYSTEM</Data></EventData></Event>";
        let e = HuntEvent::from_xml(Source::Sysmon, xml).unwrap();
        assert_eq!((e.id, e.time.as_deref()), (11, Some("2026-11-20 08:14:03 UTC")));
        assert_eq!(judge(&e).unwrap().severity, Severity::Critical);
    }

    #[test]
    fn repeats_fold_into_one_row() {
        let hit = |v: &str| Hit::new(Severity::Info, "Defender: a definition update failed", v, "d");
        let rows = fold(vec![
            (hit("a lead, not proof"), Some("2026-11-21 09:00:00 UTC".into())),
            (hit("a lead, not proof"), Some("2026-11-20 09:00:00 UTC".into())),
            (hit("a lead, not proof"), Some("2026-11-19 09:00:00 UTC".into())),
        ]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].value, "a lead, not proof · 3 times, 2026-11-19 09:00:00 UTC to 2026-11-21 09:00:00 UTC");
        assert_eq!(rows[0].metric.as_ref().unwrap().value, 3.0);
    }

    fn proc(name: &str, sid: Option<&str>, session: u32, parent: Option<&str>) -> Proc {
        Proc { pid: 4242, name: name.into(), exe: None, sid: sid.map(Into::into), session: Some(session), parent: parent.map(Into::into) }
    }

    #[test]
    fn system_consoles_in_a_signed_in_session() {
        let crit = shell_findings(&[proc("conhost.exe", Some(SYSTEM_SID), 1, None)], true);
        assert_eq!(crit[0].severity, Severity::Critical);
        assert!(crit[0].value.contains("exited"));
        let from_consent = shell_findings(&[proc("conhost.exe", Some(SYSTEM_SID), 1, Some("consent.exe"))], true);
        assert_eq!(from_consent[0].severity, Severity::Critical);
        let support = shell_findings(&[proc("cmd.exe", Some(SYSTEM_SID), 2, Some("RemoteSupportAgent.exe"))], true);
        assert_eq!(support[0].severity, Severity::Warning);
        // Session 0 is where SYSTEM belongs; the user's own consoles are theirs.
        let normal = shell_findings(
            &[proc("conhost.exe", Some(SYSTEM_SID), 0, None), proc("conhost.exe", Some("S-1-5-21-1-2-3-1001"), 1, Some("cmd.exe"))],
            true,
        );
        assert_eq!((normal.len(), normal[0].severity), (1, Severity::Ok));
        // Unelevated, SYSTEM's processes can't be identified: say so, don't say "none".
        assert_eq!(shell_findings(&[], false)[0].severity, Severity::Info);
    }

    #[test]
    fn the_summary_leads_with_the_worst() {
        let clean = Hunt { elevated: true, ..Hunt::default() };
        assert_eq!(hunt_output(&clean).summary, "No signs of SignDrop");
        let gaps = Hunt { gaps: vec!["Sysmon isn't installed".into()], ..clean.clone() };
        assert_eq!(hunt_output(&gaps).summary, "No signs of SignDrop in what could be read");
        let lead = Hunt { temp_cnpf: vec![r"C:\Windows\Temp\x.cnpf".into()], ..clean.clone() };
        assert_eq!(hunt_output(&lead).summary, "No proof SignDrop ran; 1 lead to look at");
        let found = Hunt {
            ink: vec![FileHit { path: INK_HID.into(), owner: Some("SYSTEM".into()), ..FileHit::default() }],
            events: vec![sysmon(7, &[("Image", r"C:\Windows\System32\consent.exe"), ("ImageLoaded", INK_HID)])],
            ..clean
        };
        let out = hunt_output(&found);
        assert_eq!(out.summary, "2 signs SignDrop was used on this PC");
        assert_eq!(out.findings[0].label, "In the ink folder: hid.dll");
        assert!(out.findings[0].detail.as_deref().unwrap().contains("Don't delete it"));
    }

    #[test]
    fn the_guard_changes_the_story_not_the_scope() {
        let b = build(26200, 7171);
        let none = FixStatus::NoneKnown;
        let at = |g: Guard| exposure(Clfs::Mode(Some(0)), &b, &none, Some(true), Some(g));

        let missing = at(Guard::NotInstalled);
        assert_eq!(by(&missing, LABEL_GUARD).value, "not installed");
        assert!(missing.summary.contains("there's no Microsoft fix"));

        let unloaded = at(Guard::Installed { loaded: false, mode: Some(1) });
        assert_eq!(by(&unloaded, LABEL_GUARD).severity, Severity::Warning);

        let audit = at(Guard::Installed { loaded: true, mode: Some(0) });
        assert_eq!(by(&audit, LABEL_GUARD).severity, Severity::Info);
        assert!(by(&audit, LABEL_GUARD).value.contains("audit"));
        assert!(!audit.summary.contains("blocking"));

        let ink = at(Guard::Installed { loaded: true, mode: Some(1) });
        assert_eq!(by(&ink, LABEL_GUARD).severity, Severity::Ok);
        assert!(ink.summary.contains("SignDrop Guard is blocking the public chain"), "{}", ink.summary);
        assert_eq!(by(&ink, LABEL_CLFS).severity, Severity::Warning, "still unpatched: the guard isn't the fix");

        assert!(by(&at(Guard::Installed { loaded: true, mode: Some(2) }), LABEL_GUARD).value.contains("both rules"));
        // An unknown mode audits, exactly as the driver does.
        let typo = at(Guard::Installed { loaded: true, mode: Some(7) });
        assert!(by(&typo, LABEL_GUARD).value.contains("audit") && !Guard::Installed { loaded: true, mode: Some(7) }.enforcing());

        // Out of scope: an installed guard is still reported, an absent one isn't.
        let off = exposure(Clfs::Absent, &b, &none, None, Some(Guard::Installed { loaded: true, mode: Some(1) }));
        assert!(off.findings.iter().any(|f| f.label == LABEL_GUARD));
        let off = exposure(Clfs::Absent, &b, &none, None, Some(Guard::NotInstalled));
        assert!(off.findings.iter().all(|f| f.label != LABEL_GUARD));
    }

    fn guard_event(id: u32, rule: &str) -> HuntEvent {
        HuntEvent {
            source: Source::Guard,
            id,
            time: Some("2026-11-30 02:10:00 UTC".into()),
            data: vec![
                ("1".into(), r"\Driver\sdguard".into()),
                ("2".into(), rule.into()),
                ("3".into(), r"…es\Common Files\microsoft shared\ink\hid.dll".into()),
                ("4".into(), "MsMpEng.exe".into()),
            ],
        }
    }

    #[test]
    fn guard_events_from_the_system_log() {
        let blocked = judge(&guard_event(102, "ink-dll")).unwrap();
        assert_eq!(blocked.severity, Severity::Critical);
        assert_eq!(blocked.value, "hid.dll by MsMpEng.exe");
        assert!(blocked.label.contains("blocked"));

        let audit = judge(&guard_event(101, "ink-dll")).unwrap();
        assert_eq!(audit.severity, Severity::Critical, "audit mode let the write through");
        assert!(audit.detail.contains("went through"));

        assert_eq!(judge(&guard_event(102, "untrusted-sd")).unwrap().severity, Severity::Warning);
        assert_eq!(judge(&guard_event(101, "untrusted-sd")).unwrap().severity, Severity::Warning);
        assert_eq!(judge(&guard_event(103, "")).unwrap().severity, Severity::Warning);
        assert!(judge(&guard_event(100, "")).is_none(), "started is routine");

        // The strings are found by shape, not position.
        let mut shuffled = guard_event(102, "ink-dll");
        shuffled.data.remove(0);
        shuffled.data.reverse();
        assert_eq!(judge(&shuffled).unwrap().value, "hid.dll by MsMpEng.exe");
    }

    #[test]
    fn guard_events_parse_from_rendered_xml() {
        let xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='sdguard'/><EventID Qualifiers='51105'>102</EventID><Level>2</Level><TimeCreated SystemTime='2026-11-30T02:10:00.5000000Z'/></System><EventData><Data>\\Driver\\sdguard</Data><Data>ink-dll</Data><Data>\\Device\\HarddiskVolume3\\Program Files\\Common Files\\microsoft shared\\ink\\hid.dll</Data><Data>MsMpEng.exe</Data><Binary>00000000</Binary></EventData></Event>";
        let e = HuntEvent::from_xml(Source::Guard, xml).unwrap();
        assert_eq!(e.id, 102);
        let hit = judge(&e).unwrap();
        assert_eq!((hit.severity, hit.value.as_str()), (Severity::Critical, "hid.dll by MsMpEng.exe"));
    }

    #[test]
    fn modules_are_registered_read_only_and_windows_only() {
        for id in ["sec.signdrop", "sec.signdrop-hunt"] {
            let info = crate::module::registry().into_iter().map(|m| m.info()).find(|i| i.id == id).expect(id);
            assert!(!info.mutating && !info.disruptive && info.platforms == vec!["windows"], "{id}");
        }
    }
}
