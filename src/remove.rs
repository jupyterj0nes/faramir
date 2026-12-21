//! Removing one persistence entry from the machine faramir runs on, as
//! Autoruns does with a right click.
//!
//! A row of a live reading says where the entry was read from (a hive and a
//! key, a task, a file). [`plan`] finds that entry on the running system and
//! says, step by step, what would be done: first a copy of what is about to go
//! (a `.reg` export, the task's XML, the file itself), then the removal, each
//! step the command an administrator would type. Nothing is done until
//! [`carry_out`] is called with that plan.
//!
//! Four rules keep it safe:
//! - the entry is looked for on the system as it is **now**, and what it runs
//!   now is compared with what the row said: a value's data, the values of a
//!   key, a service's ImagePath, the actions of a task. If it is not there, or
//!   it runs something else, nothing is planned;
//! - what Windows needs is refused whatever the row says: a driver, a service
//!   that starts with the boot, a service of Windows itself (svchost, or an
//!   image under System32), and any registry path that is not under the keys
//!   the technique is read from, or that touches Winlogon, the Session
//!   Manager, the LSA, a whole service or a whole Run key (`guard`);
//! - whatever is removed is copied first, and the plan says how to put it
//!   back. No step that deletes is done without its copy before it;
//! - kinds whose removal can leave Windows unable to start or to log on are
//!   not removed at all: faramir says where the entry is and leaves it to a
//!   person.
//!
//! Every program run is Windows' own, by full path under the system folder.

use crate::errors::FaramirError;
use crate::windows::extra::SHELLEX_HANDLERS;
use crate::windows::techniques::{
    KeyRoot, Root, ACTIVE_SETUP_ROOTS, APP_PATHS_ROOTS, APP_SHIM_ROOTS, CLASSES_ROOTS, CMD_AUTORUN_ROOTS, COM_CLSID_ROOTS, COM_TREATAS_ROOTS, DISK_CLEANUP_ROOTS, ENVIRONMENT_ROOTS, EXPLORER_HOOK_ROOTS, IFEO_ROOTS,
    NETSH_ROOTS, OFFICE_TEST_ROOTS, POLICIES_RUN_ROOTS, RUNONCE_ROOTS, RUN_ROOTS, SILENT_PROCESS_EXIT_ROOTS, SSODL_ROOTS, TELEMETRY_ROOTS,
};
use std::path::{Path, PathBuf};

/// What a row of the timeline says of an entry.
#[derive(Debug, Clone, Copy)]
pub struct Row<'a> {
    /// `windows:persistence:registry_run_key`
    pub artifact: &'a str,
    /// Where it was read from, as the timeline has it.
    pub source: &'a str,
    /// What it runs.
    pub command: &'a str,
}

/// The name `reg query` gives the unnamed value of a key, and a row too.
const DEFAULT_VALUE: &str = "(Default)";

/// One thing done to the system, or one copy made before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A key and all under it, exported to a `.reg` file (a double click puts it back).
    ExportKey { key: String, file: PathBuf },
    /// `(Default)` is the unnamed value of the key.
    DeleteValue { key: String, value: String },
    DeleteKey { key: String },
    CopyFile { from: PathBuf, to: PathBuf },
    /// The file is moved into the backup folder: it is gone from where it ran.
    MoveFile { from: PathBuf, to: PathBuf },
    /// The XML of a task as the Task Scheduler gives it, written to a file.
    ExportTask { name: String, file: PathBuf },
    DeleteTask { name: String },
    /// Stopped if it is running; a service that was not running is no failure.
    StopService { name: String },
    DeleteService { name: String },
    /// A change to the configuration of IIS, made by its own tool (`appcmd`),
    /// which writes the file as IIS expects it. `file` is the file it changes.
    IisConfig { file: PathBuf, args: Vec<String> },
}

/// The tool of IIS that changes its configuration, under `System32`.
const APPCMD: &str = r"inetsrv\appcmd.exe";

fn q(s: &str) -> String {
    format!("\"{s}\"")
}

impl Step {
    /// Does this step change the system (and not only copy out of it)?
    pub fn changes(&self) -> bool {
        !matches!(self, Step::ExportKey { .. } | Step::CopyFile { .. } | Step::ExportTask { .. })
    }

    /// The step as the command an administrator would type.
    pub fn command_line(&self) -> String {
        match self {
            Step::ExportKey { key, file } => format!("reg export {} {} /y /reg:64", q(key), q(&file.to_string_lossy())),
            Step::DeleteValue { key, value } if value.eq_ignore_ascii_case(DEFAULT_VALUE) => format!("reg delete {} /ve /f /reg:64", q(key)),
            Step::DeleteValue { key, value } => format!("reg delete {} /v {} /f /reg:64", q(key), q(value)),
            Step::DeleteKey { key } => format!("reg delete {} /f /reg:64", q(key)),
            Step::CopyFile { from, to } => format!("copy {} {}", q(&from.to_string_lossy()), q(&to.to_string_lossy())),
            Step::MoveFile { from, to } => format!("move {} {}", q(&from.to_string_lossy()), q(&to.to_string_lossy())),
            Step::ExportTask { name, file } => format!("schtasks /query /tn {} /xml > {}", q(name), q(&file.to_string_lossy())),
            Step::DeleteTask { name } => format!("schtasks /delete /tn {} /f", q(name)),
            Step::StopService { name } => format!("sc stop {}", q(name)),
            Step::DeleteService { name } => format!("sc delete {}", q(name)),
            Step::IisConfig { args, .. } => {
                let shown: Vec<String> = args.iter().map(|a| if a.contains([' ', '[', '\'']) { q(a) } else { a.clone() }).collect();
                format!("%windir%\\system32\\{APPCMD} {}", shown.join(" "))
            }
        }
    }
}

/// What would be done to remove one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The entry by its name alone: the value, the key, the task, the file.
    pub name: String,
    /// What it runs on the system now (what was compared with the row).
    pub runs: String,
    /// What is removed, in a line.
    pub what: String,
    /// Where on the running system it was found.
    pub place: String,
    pub steps: Vec<Step>,
    /// What removing it does, said for a person.
    pub effect: String,
    /// How to put it back, said for a person.
    pub restore: String,
    /// How to put it back: the command.
    pub undo: String,
    /// The folder the copies go to.
    pub backup: PathBuf,
}

impl Plan {
    /// The plan as text: what a dry run prints and what is kept with the copies.
    pub fn text(&self) -> String {
        let mut out = format!("Remove: {}\nFound at: {}\n\nSteps:\n", self.what, self.place);
        for (i, s) in self.steps.iter().enumerate() {
            out.push_str(&format!("  {}. {}{}\n", i + 1, s.command_line(), if s.changes() { "" } else { "      (a copy, before anything is removed)" }));
        }
        out.push_str(&format!("\nWhat this does: {}\nBackup folder: {}\nTo put it back: {}\n  {}\n", self.effect, self.backup.display(), self.restore, self.undo));
        out
    }
}

/// What planning asks of the running system. A trait so the plans can be
/// tested against a system that is described, not touched.
pub trait System {
    fn key_exists(&self, key: &str) -> bool;
    fn value_exists(&self, key: &str, name: &str) -> bool;
    /// The values of a key: (name, data as `reg query` prints it).
    fn values(&self, key: &str) -> Vec<(String, String)>;
    /// The data of the unnamed value of a key, when the key is there.
    fn default_value(&self, key: &str) -> Option<String>;
    /// The values of a key and of every key under it: (name, data).
    fn tree_values(&self, key: &str) -> Vec<(String, String)>;
    /// The profiles of the machine: (SID, folder of the profile).
    fn profiles(&self) -> Vec<(String, String)>;
    fn file_exists(&self, path: &Path) -> bool;
    /// The XML of a task as `schtasks /query /tn <name> /xml` prints it;
    /// `None` when there is no such task (or it cannot be seen).
    fn task_xml(&self, name: &str) -> Option<String>;
    /// `C:`
    fn drive(&self) -> String;
    /// `C:\Windows`
    fn windows(&self) -> PathBuf;
    /// The text of a configuration file of IIS as it is now; `None` when it
    /// is not there or cannot be read.
    fn file_text(&self, path: &Path) -> Option<String>;
}

/// How faramir removes a kind of entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A value among the values of an autostart key, found by what it runs.
    RunValue(&'static [KeyRoot]),
    /// The key or the value the row names, under the keys its technique reads.
    Registry,
    StartupFile,
    Task,
    Service,
    /// An entry of the configuration of IIS.
    Iis(Iis),
}

/// What of the configuration of IIS a row is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Iis {
    Module,
    Handler,
    MachineKey,
}

/// Kinds faramir does not remove yet, and whose removal would not harm Windows.
const HARMLESS_BUT_NOT_YET: [&str; 7] = ["browser_extension", "bits_job", "wmi_event_subscription", "office_add-in", "outlook_home_page_or_macro", "powershell_profile_script", "windows_terminal_startonuserlogin"];

/// The kinds removed as a key or a value of the registry. Each has its places in [`places`].
const REGISTRY_KINDS: [&str; 16] = [
    "app_paths",
    "active_setup_stubpath",
    "com_object_hijacking",
    "com_treatas_redirect",
    "netsh_helper_dll",
    "shell_extension___bho",
    "shellserviceobjectdelayload",
    "service_failure_command",
    "telemetry_controller_command",
    "disk_cleanup_handler",
    "application_shim_database",
    "image_file_execution_options",
    "silent_process_exit_monitor",
    "command_processor_autorun_key",
    "user_init_mpr_logon_script",
    "office_test_dll",
];

fn kind_of(slug: &str) -> Option<Kind> {
    Some(match slug {
        "registry_run_key" => Kind::RunValue(RUN_ROOTS),
        "registry_runonce_key" => Kind::RunValue(RUNONCE_ROOTS),
        "policies_explorer_run_key" => Kind::RunValue(POLICIES_RUN_ROOTS),
        "startup_folder" => Kind::StartupFile,
        "scheduled_task" | "scheduled_task__xml_" => Kind::Task,
        "windows_service" => Kind::Service,
        "iis_module" => Kind::Iis(Iis::Module),
        "iis_handler" => Kind::Iis(Iis::Handler),
        "iis_machine_key" => Kind::Iis(Iis::MachineKey),
        s if REGISTRY_KINDS.contains(&s) => Kind::Registry,
        _ => return None,
    })
}

/// What a row of a registry kind names, and so what is deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// A key: it goes whole, when a value under it runs what the row said.
    Key,
    /// A value of a key: the last part of the path is its name.
    Value,
    /// The row names a key; what runs is its value of this name, and only that value goes.
    ValueNamed(&'static str),
    /// A value whose name is all there is to it (its data is a date): it is there or it is not.
    Listed,
}

/// One shape a row of a technique has below a root the technique reads.
#[derive(Debug, Clone, Copy)]
struct Form {
    /// How many parts the path has below the root: never none, so never the root itself.
    depth: usize,
    target: Target,
    /// The names the last part may have; empty when any name is right.
    last: &'static [&'static str],
}

const A_KEY: &[Form] = &[Form { depth: 1, target: Target::Key, last: &[] }];
const A_VALUE: &[Form] = &[Form { depth: 1, target: Target::Value, last: &[] }];
const STUB_PATH: &[Form] = &[Form { depth: 1, target: Target::ValueNamed("StubPath"), last: &[] }];
const MONITOR_PROCESS: &[Form] = &[Form { depth: 1, target: Target::ValueNamed("MonitorProcess"), last: &[] }];
const A_SERVER: &[Form] = &[Form { depth: 2, target: Target::Key, last: &["InprocServer32", "LocalServer32"] }];
const TREAT_AS: &[Form] = &[Form { depth: 2, target: Target::Key, last: &["TreatAs"] }];
const FAILURE_COMMAND: &[Form] = &[Form { depth: 2, target: Target::Value, last: &["FailureCommand"] }];
const A_COMMAND: &[Form] = &[Form { depth: 2, target: Target::Value, last: &["Command"] }];
const A_CLEANUP: &[Form] = &[Form { depth: 1, target: Target::Key, last: &[] }, Form { depth: 2, target: Target::Value, last: &["PreCleanupString", "CleanupString"] }];
const A_SHIM: &[Form] = &[Form { depth: 2, target: Target::Listed, last: &[] }];
const A_DEBUGGER: &[Form] = &[Form { depth: 2, target: Target::Value, last: &["Debugger"] }];
const AUTORUN: &[Form] = &[Form { depth: 1, target: Target::Value, last: &["AutoRun"] }];
const LOGON_SCRIPT: &[Form] = &[Form { depth: 1, target: Target::Value, last: &["UserInitMprLogonScript"] }];
const THE_DEFAULT: &[Form] = &[Form { depth: 1, target: Target::Value, last: &[DEFAULT_VALUE] }];

/// A key a technique reads, in one hive, and the shapes of its rows below it.
struct Place {
    root: Root,
    /// Inside the hive, as the technique's table has it.
    path: String,
    forms: &'static [Form],
}

/// Where the rows of a registry kind are: the roots its technique reads, and
/// nowhere else. A row that points anywhere else is not removed.
fn places(slug: &str) -> Vec<Place> {
    fn of(roots: &'static [KeyRoot], forms: &'static [Form]) -> Vec<Place> {
        roots.iter().map(|r| Place { root: r.root, path: r.path.to_string(), forms }).collect()
    }
    match slug {
        "app_paths" => of(APP_PATHS_ROOTS, A_KEY),
        "active_setup_stubpath" => of(ACTIVE_SETUP_ROOTS, STUB_PATH),
        "com_object_hijacking" => of(COM_CLSID_ROOTS, A_SERVER),
        "com_treatas_redirect" => of(COM_TREATAS_ROOTS, TREAT_AS),
        "netsh_helper_dll" => of(NETSH_ROOTS, A_VALUE),
        "shellserviceobjectdelayload" => of(SSODL_ROOTS, A_VALUE),
        "shell_extension___bho" => {
            let mut all = of(EXPLORER_HOOK_ROOTS, A_KEY);
            for r in CLASSES_ROOTS {
                for handler in SHELLEX_HANDLERS {
                    let path = if r.path.is_empty() { handler.to_string() } else { format!("{}\\{handler}", r.path) };
                    all.push(Place { root: r.root, path, forms: A_KEY });
                }
            }
            all
        }
        // (the control set a row names is the one in use on the running system)
        "service_failure_command" => vec![Place { root: Root::System, path: "CurrentControlSet\\Services".to_string(), forms: FAILURE_COMMAND }],
        "telemetry_controller_command" => of(TELEMETRY_ROOTS, A_COMMAND),
        "disk_cleanup_handler" => of(DISK_CLEANUP_ROOTS, A_CLEANUP),
        "application_shim_database" => APP_SHIM_ROOTS.iter().map(|r| Place { root: r.root, path: r.path.to_string(), forms: if r.path.to_ascii_lowercase().ends_with("installedsdb") { A_KEY } else { A_SHIM } }).collect(),
        "image_file_execution_options" => of(IFEO_ROOTS, A_DEBUGGER),
        "silent_process_exit_monitor" => of(SILENT_PROCESS_EXIT_ROOTS, MONITOR_PROCESS),
        "command_processor_autorun_key" => of(CMD_AUTORUN_ROOTS, AUTORUN),
        "user_init_mpr_logon_script" => of(ENVIRONMENT_ROOTS, LOGON_SCRIPT),
        "office_test_dll" => of(OFFICE_TEST_ROOTS, THE_DEFAULT),
        _ => Vec::new(),
    }
}

/// The shape of a row of `slug` whose path inside the hive `root` is `inner`;
/// `None` when the path is not below a key the technique reads, or is that key itself.
fn reach(slug: &str, root: Root, inner: &str) -> Option<Form> {
    let lower = inner.to_ascii_lowercase();
    for place in places(slug).iter().filter(|p| p.root == root) {
        let base = place.path.to_ascii_lowercase();
        let below = if base.is_empty() { Some(lower.as_str()) } else { lower.strip_prefix(base.as_str()).and_then(|r| r.strip_prefix('\\')) };
        let Some(below) = below else { continue };
        let parts: Vec<&str> = below.split('\\').collect();
        if parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..") {
            continue;
        }
        let last = parts[parts.len() - 1];
        if let Some(form) = place.forms.iter().find(|f| f.depth == parts.len() && (f.last.is_empty() || f.last.iter().any(|l| l.eq_ignore_ascii_case(last)))) {
            return Some(*form);
        }
    }
    None
}

/// The technique of a row that is on the system now: `windows:persistence:<slug>`.
/// What was deleted, carved or only logged is not on the system: there is nothing to remove.
pub fn slug_of(artifact: &str) -> Option<&str> {
    let slug = artifact.strip_prefix("windows:persistence:")?;
    (!slug.is_empty() && !slug.contains(':')).then_some(slug)
}

/// Can faramir remove the entry of this row itself? (Whether it is still on
/// the system, runs what the row said and is not Windows' own is found out by [`plan`].)
pub fn removable(artifact: &str) -> bool {
    slug_of(artifact).and_then(kind_of).is_some()
}

fn refused(why: impl Into<String>) -> FaramirError {
    FaramirError::LiveRemoveRefused(why.into())
}

/// What is not on the system now. (`not there now` is what [`plan_here`] looks for.)
fn gone(what: &str) -> FaramirError {
    refused(format!("{what} is not there now: it was removed since the machine was read. Read this machine again"))
}

/// What is on the system now and does not run what the row said.
fn changed(what: &str, now: &str) -> FaramirError {
    refused(format!("{what} does not run what the row says now (it has: {}): it was removed or changed since the machine was read. Read this machine again", if now.trim().is_empty() { "nothing" } else { now }))
}

/// A technique's slug as words.
fn spoken(slug: &str) -> String {
    slug.replace('_', " ").split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The source of a row without the folder of the volume: `config\SOFTWARE:Microsoft\…`.
fn within_volume(source: &str) -> &str {
    match source.split_once('\\') {
        Some((first, rest)) if first.starts_with("partition_") => rest,
        _ => source,
    }
}

/// The hive a row was read from, and the path inside it (empty when the row gives none).
#[derive(Debug, PartialEq, Eq)]
enum Hive<'a> {
    Software,
    System,
    User(&'a str),
    UserClasses(&'a str),
}

fn hive_of(source: &str) -> Option<(Hive<'_>, &str)> {
    let rest = within_volume(source);
    let (file, path) = rest.split_once(':').unwrap_or((rest, ""));
    let lower = file.to_ascii_lowercase();
    let hive = if lower == "config\\software" {
        Hive::Software
    } else if lower == "config\\system" {
        Hive::System
    } else {
        let name = lower.strip_prefix("users\\")?;
        let user = &file["users\\".len()..];
        if name.ends_with("_ntuser.dat") {
            Hive::User(&user[..user.len() - "_ntuser.dat".len()])
        } else if name.ends_with("_usrclass.dat") {
            Hive::UserClasses(&user[..user.len() - "_usrclass.dat".len()])
        } else {
            return None;
        }
    };
    Some((hive, path))
}

/// The SID of the profile whose folder is named `user`, when its registry is loaded.
fn sid_of(user: &str, sys: &dyn System) -> Result<String, FaramirError> {
    let sids: Vec<String> = sys.profiles().into_iter().filter(|(_, folder)| folder.rsplit('\\').next().is_some_and(|last| last.eq_ignore_ascii_case(user))).map(|(sid, _)| sid).collect();
    match sids.as_slice() {
        [sid] if sys.key_exists(&format!("HKU\\{sid}")) => Ok(sid.clone()),
        [_] => Err(refused(format!("the registry of the user {user} is not loaded (they are not logged on): log on as that user, or load their NTUSER.DAT, and read this machine again"))),
        [] => Err(refused(format!("no profile of this machine is in a folder named {user}"))),
        _ => Err(refused(format!("more than one profile of this machine is in a folder named {user}"))),
    }
}

/// The root of a hive on the running system: `HKLM\SOFTWARE`, `HKU\<SID>`.
fn live_root(hive: &Hive<'_>, sys: &dyn System) -> Result<String, FaramirError> {
    Ok(match hive {
        Hive::Software => "HKLM\\SOFTWARE".to_string(),
        Hive::System => "HKLM\\SYSTEM".to_string(),
        Hive::User(user) => format!("HKU\\{}", sid_of(user, sys)?),
        Hive::UserClasses(user) => format!("HKU\\{}_Classes", sid_of(user, sys)?),
    })
}

/// The folder and the name a path of the machine ends in. An entry is removed
/// from a Windows, so its paths are split at `\` (and `/`) whatever system
/// faramir was built for: `std::path` does that on Windows alone, and the
/// plans are made, and tested, by the same code everywhere.
fn folder_and_name(path: &Path) -> (PathBuf, String) {
    let text = path.to_string_lossy();
    let text = text.trim_end_matches(['\\', '/']);
    match text.rfind(['\\', '/']) {
        // (the folder of a file at the top of a drive is the drive's root, `C:\`)
        Some(at) if text[..at].ends_with(':') => (PathBuf::from(&text[..=at]), text[at + 1..].to_string()),
        Some(at) => (PathBuf::from(&text[..at]), text[at + 1..].to_string()),
        None => (PathBuf::new(), text.to_string()),
    }
}

/// A path of the SYSTEM hive as the running system names it: the control set
/// in use is `CurrentControlSet`, and a path given from `Services` is under it.
fn system_path(path: &str) -> String {
    let path = path.strip_prefix("SYSTEM\\").unwrap_or(path);
    let (first, rest) = path.split_once('\\').unwrap_or((path, ""));
    let lower = first.to_ascii_lowercase();
    if lower.starts_with("controlset") && lower["controlset".len()..].chars().all(|c| c.is_ascii_digit()) && lower.len() > "controlset".len() {
        format!("CurrentControlSet\\{rest}")
    } else if lower == "currentcontrolset" {
        path.to_string()
    } else {
        format!("CurrentControlSet\\{path}")
    }
}

fn plain(text: &str, what: &str) -> Result<(), FaramirError> {
    if text.contains(['"', '\r', '\n', '\0']) || text.is_empty() {
        return Err(refused(format!("{what} has a character faramir does not pass to a command: {text:?}. Remove it by hand")));
    }
    Ok(())
}

/// Two texts that say the same, the case and the spaces around them aside.
fn same(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// What a row says is run, when it says `<label> -> <what is run>`.
fn expected(said: &str) -> &str {
    said.rsplit_once(" -> ").map(|(_, run)| run).unwrap_or(said).trim()
}

/// Does `live`, a text of the system as it is now, say what the row said
/// (`said`)? The text itself when it does. A class (`{CLSID}`) says it through
/// the library the class loads now (`classes`), as the reading did.
fn agreed(live: &str, said: &str, classes: &dyn Fn(&str) -> Vec<String>) -> Option<String> {
    let live = live.trim();
    if live.is_empty() {
        return None;
    }
    if same(live, said) || same(live, expected(said)) {
        return Some(live.to_string());
    }
    by_class(live, said, classes)
}

/// A class id of the system that the row names, and whose library now is the row's.
fn by_class(live: &str, said: &str, classes: &dyn Fn(&str) -> Vec<String>) -> Option<String> {
    let live = live.trim();
    if !(live.starts_with('{') && live.ends_with('}') && live.len() >= 10) {
        return None;
    }
    if !said.to_ascii_lowercase().contains(&live.to_ascii_lowercase()) {
        return None;
    }
    if said.contains(" -> ") {
        classes(live).into_iter().find(|dll| same(dll, expected(said)))
    } else {
        // (the reading found no library for the class: the class itself is what the row has)
        Some(live.to_string())
    }
}

/// The libraries a class loads on the running system, looked for where the reading looks.
fn class_dlls(sys: &dyn System, root: Root, live: &str, clsid: &str) -> Vec<String> {
    let bases: Vec<String> = match root {
        Root::Software => vec![format!("{live}\\Classes\\CLSID"), format!("{live}\\Classes\\Wow6432Node\\CLSID")],
        Root::UserProfile => vec![format!("{live}\\Software\\Classes\\CLSID")],
        Root::UsrClass => vec![format!("{live}\\CLSID")],
        Root::System => Vec::new(),
    };
    let mut out = Vec::new();
    for base in bases {
        for server in ["InprocServer32", "LocalServer32"] {
            if let Some(dll) = sys.default_value(&format!("{base}\\{clsid}\\{server}")) {
                if !dll.trim().is_empty() {
                    out.push(dll.trim().to_string());
                }
            }
        }
    }
    out
}

/// A number as `reg query` prints it: `0x10`, `2`.
fn number(text: &str) -> Option<u32> {
    let text = text.trim();
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Is this image (an ImagePath, a ServiceDll) under System32 or SysWOW64 of the running Windows?
fn in_system_folder(image: &str, sys: &dyn System) -> bool {
    let windows = sys.windows().to_string_lossy().to_ascii_lowercase();
    let text = image.to_ascii_lowercase().replace('"', "");
    let text = text.trim();
    let text = text.strip_prefix("\\??\\").unwrap_or(text);
    let relative = if text.starts_with("system32\\") || text.starts_with("syswow64\\") { text } else { "" };
    let rest = ["\\systemroot\\", "%systemroot%\\", "%windir%\\"].iter().find_map(|p| text.strip_prefix(*p)).or_else(|| text.strip_prefix(windows.as_str()).and_then(|r| r.strip_prefix('\\'))).unwrap_or(relative);
    rest.starts_with("system32\\") || rest.starts_with("syswow64\\")
}

/// The actions of a task, each `command arguments`, read from its XML as text.
pub fn task_actions(xml: &str) -> Vec<String> {
    fn unescaped(s: &str) -> String {
        s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
    }
    fn inside(text: &str, tag: &str) -> String {
        let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
        match text.find(&open) {
            Some(at) => {
                let from = at + open.len();
                text[from..].find(&close).map(|len| unescaped(text[from..from + len].trim())).unwrap_or_default()
            }
            None => String::new(),
        }
    }
    let mut out = Vec::new();
    let mut rest = xml;
    loop {
        // (`<Exec>` or `<Exec …>`, never `<ExecutionTimeLimit>`)
        let at = match (rest.find("<Exec>"), rest.find("<Exec ")) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => break,
        };
        let body = &rest[at..];
        let end = body.find("</Exec>").unwrap_or(body.len());
        let exec = &body[..end];
        let (command, arguments) = (inside(exec, "Command"), inside(exec, "Arguments"));
        if !command.is_empty() {
            out.push(if arguments.is_empty() { command } else { format!("{command} {arguments}") });
        }
        rest = &body[end..];
    }
    out
}

/// What faramir never deletes in the registry, whatever a row says and
/// whatever kind it is: `whole` is a key with all under it, else one value of `key`.
fn critical(key: &str, whole: bool) -> Result<(), FaramirError> {
    let parts: Vec<String> = key.split('\\').map(|p| p.to_ascii_lowercase()).collect();
    let no = |why: &str| Err(refused(format!("{key} is {why}: faramir does not delete there. If you are sure, remove it by hand")));
    let least = if whole { 4 } else { 3 };
    if parts.len() < least || parts.iter().any(|p| p.is_empty()) {
        return no("too close to the root of the registry");
    }
    if parts.iter().any(|p| p == "winlogon" || p == "session manager") || parts.windows(2).any(|w| w[0] == "control" && w[1] == "lsa") {
        return no("part of how Windows starts and logs on");
    }
    if whole {
        let last = parts[parts.len() - 1].as_str();
        if matches!(last, "run" | "runonce" | "runex" | "runonceex" | "services") {
            return no("a key every program of its kind is listed in");
        }
        if parts.len() == 5 && parts[1] == "system" && parts[3] == "services" {
            return no("a whole service");
        }
    }
    Ok(())
}

/// The last check of every plan, made again before it is carried out: no
/// step deletes in a place [`critical`] names, and no step deletes what a
/// step before it has not copied.
fn guard(steps: &[Step]) -> Result<(), FaramirError> {
    for (i, step) in steps.iter().enumerate() {
        let before = &steps[..i];
        let exported = |wanted: &str| before.iter().any(|b| matches!(b, Step::ExportKey { key, .. } if key.eq_ignore_ascii_case(wanted)));
        let copied = match step {
            Step::DeleteValue { key, .. } => {
                critical(key, false)?;
                exported(key)
            }
            Step::DeleteKey { key } => {
                critical(key, true)?;
                exported(key)
            }
            Step::DeleteTask { name } => before.iter().any(|b| matches!(b, Step::ExportTask { name: n, .. } if n == name)),
            Step::DeleteService { name } => before.iter().any(|b| matches!(b, Step::ExportKey { key, .. } if key.to_ascii_lowercase().ends_with(&format!("\\services\\{}", name.to_ascii_lowercase())))),
            // (the whole file, copied before the tool of IIS writes it)
            Step::IisConfig { file, .. } => before.iter().any(|b| matches!(b, Step::CopyFile { from, .. } if from == file)),
            _ => true,
        };
        if !copied {
            return Err(refused(format!("`{}` would be done with no copy made before it: faramir does not delete what it has not copied", step.command_line())));
        }
    }
    Ok(())
}

/// The folder the copies of one removal go to: one that is not there yet.
pub fn backup_folder(slug: &str) -> PathBuf {
    let kind = slug.split('_').filter(|w| !w.is_empty()).collect::<Vec<_>>().join("-");
    let base = crate::live::home().join("removed");
    let name = format!("{}-{kind}", chrono::Local::now().format("%Y%m%d-%H%M%S"));
    let mut folder = base.join(&name);
    let mut n = 2;
    while folder.exists() {
        folder = base.join(format!("{name}-{n}"));
        n += 1;
    }
    folder
}

const RESTORE_KEY: &str = "double-click key.reg in the backup folder and accept; Windows writes the whole key back as it was when it was copied (a value changed there since is overwritten).";

/// Finds the entry of `row` on the running system, compares what it runs now
/// with what the row said, and says what removing it takes. Nothing is changed.
pub fn plan(row: Row<'_>, sys: &dyn System, backup: &Path) -> Result<Plan, FaramirError> {
    let slug = slug_of(row.artifact).ok_or_else(|| refused("this entry is not on the system any more (it was deleted, or only a log mentions it): there is nothing to remove"))?;
    let kind = kind_of(slug).ok_or_else(|| {
        let name = spoken(slug);
        if HARMLESS_BUT_NOT_YET.contains(&slug) {
            refused(format!("faramir cannot remove a {name} yet. It is at {}", row.source))
        } else {
            refused(format!("faramir will not remove a {name}: a mistake here can stop Windows from starting. If you are sure, remove it by hand. It is at {}", row.source))
        }
    })?;
    let import = |file: &Path| format!("reg import \"{}\"", file.display());
    let made = match kind {
        Kind::RunValue(roots) => {
            let (hive, _) = hive_of(row.source).ok_or_else(|| refused(format!("faramir does not know which registry {} is", row.source)))?;
            let wanted = match hive {
                Hive::Software => Root::Software,
                Hive::User(_) => Root::UserProfile,
                _ => return Err(refused(format!("a Run value is not read from {}", row.source))),
            };
            let root = live_root(&hive, sys)?;
            let mut found: Vec<(String, String)> = Vec::new();
            for r in roots.iter().filter(|r| r.root == wanted) {
                let key = format!("{root}\\{}", r.path);
                found.extend(sys.values(&key).into_iter().filter(|(_, data)| data == row.command).map(|(name, _)| (key.clone(), name)));
            }
            let (key, value) = match found.as_slice() {
                [one] => one.clone(),
                [] => return Err(refused(format!("no value under the Run keys of {root} runs exactly this now: it was removed or changed since the machine was read. Read this machine again"))),
                many => return Err(refused(format!("{} values run exactly this ({}): remove the one meant by hand", many.len(), many.iter().map(|(k, v)| format!("{k}\\{v}")).collect::<Vec<_>>().join(", ")))),
            };
            plain(&key, "the key")?;
            plain(&value, "the name of the value")?;
            let file = backup.join("key.reg");
            Plan {
                name: value.trim().to_string(),
                runs: row.command.to_string(),
                effect: "The value is deleted from the registry. The program it starts stays on disk; it just no longer starts by itself.".into(),
                restore: RESTORE_KEY.into(),
                what: format!("the value {value}, which runs {}", row.command),
                place: format!("{key}\\{value}"),
                steps: vec![Step::ExportKey { key: key.clone(), file: file.clone() }, Step::DeleteValue { key, value }],
                undo: import(&file),
                backup: backup.to_path_buf(),
            }
        }
        Kind::Registry => {
            let (hive, path) = hive_of(row.source).filter(|(_, p)| !p.is_empty()).ok_or_else(|| refused(format!("the row does not say which key it is: {}", row.source)))?;
            let wanted = match &hive {
                Hive::Software => Root::Software,
                Hive::System => Root::System,
                Hive::User(_) => Root::UserProfile,
                Hive::UserClasses(_) => Root::UsrClass,
            };
            let inner = if hive == Hive::System {
                system_path(path)
            } else if slug == "user_init_mpr_logon_script" && path.to_ascii_lowercase().starts_with("userinitmprlogonscript") {
                // (the row is `UserInitMprLogonScript <what it runs>`: the value is in the user's Environment key)
                "Environment\\UserInitMprLogonScript".to_string()
            } else {
                path.to_string()
            };
            let form = reach(slug, wanted, &inner).ok_or_else(|| refused(format!("{} is not under the keys a {} is read from, or is one of those keys itself: faramir removes this kind only below them. Remove it by hand", row.source, spoken(slug))))?;
            let root = live_root(&hive, sys)?;
            let full = format!("{root}\\{inner}");
            plain(&full, "the key")?;
            let classes = |clsid: &str| -> Vec<String> { class_dlls(sys, wanted, &root, clsid) };
            let file = backup.join("key.reg");
            match form.target {
                Target::Key => {
                    if !sys.key_exists(&full) {
                        return Err(gone(&full));
                    }
                    let name = full.rsplit('\\').next().unwrap_or(&full).to_string();
                    let live = sys.tree_values(&full);
                    let found = live.iter().find_map(|(_, data)| agreed(data, row.command, &classes)).or_else(|| by_class(&name, row.command, &classes));
                    let Some(runs) = found else {
                        return Err(changed(&full, &live.iter().map(|(n, d)| format!("{n} = {d}")).collect::<Vec<_>>().join("; ")));
                    };
                    Plan {
                        name: name.trim().to_string(),
                        effect: "The key is deleted from the registry, with everything under it. The file it points to stays on disk; Windows just no longer loads it from here.".into(),
                        restore: RESTORE_KEY.into(),
                        what: format!("the key {name}, which runs {runs}"),
                        runs,
                        place: full.clone(),
                        steps: vec![Step::ExportKey { key: full.clone(), file: file.clone() }, Step::DeleteKey { key: full }],
                        undo: import(&file),
                        backup: backup.to_path_buf(),
                    }
                }
                Target::Value | Target::ValueNamed(_) | Target::Listed => {
                    let (key, value) = match form.target {
                        Target::ValueNamed(named) => (full.clone(), named.to_string()),
                        _ => {
                            let (k, v) = full.rsplit_once('\\').unwrap_or((full.as_str(), ""));
                            (k.to_string(), v.to_string())
                        }
                    };
                    let place = format!("{key}\\{value}");
                    plain(&value, "the name of the value")?;
                    let data = if value.eq_ignore_ascii_case(DEFAULT_VALUE) { sys.default_value(&key) } else { sys.values(&key).into_iter().find(|(n, _)| n.eq_ignore_ascii_case(&value)).map(|(_, d)| d) };
                    let Some(data) = data else {
                        return Err(gone(&place));
                    };
                    let runs = if form.target == Target::Listed {
                        row.command.to_string()
                    } else {
                        match agreed(&data, row.command, &classes) {
                            Some(runs) => runs,
                            None => return Err(changed(&place, &data)),
                        }
                    };
                    Plan {
                        name: value.trim().to_string(),
                        effect: "The value is deleted from the registry. The program it starts stays on disk; it just no longer starts by itself.".into(),
                        restore: RESTORE_KEY.into(),
                        what: format!("the value {value}, which runs {runs}"),
                        runs,
                        place,
                        steps: vec![Step::ExportKey { key: key.clone(), file: file.clone() }, Step::DeleteValue { key, value }],
                        undo: import(&file),
                        backup: backup.to_path_buf(),
                    }
                }
            }
        }
        Kind::StartupFile => {
            let rel = within_volume(row.source);
            let lower = rel.to_ascii_lowercase();
            if !(lower.starts_with("users\\") || lower.starts_with("programdata\\")) || !lower.contains("\\start menu\\programs\\startup\\") || rel.contains("..") {
                return Err(refused(format!("{} is not a file of a Startup folder", row.source)));
            }
            let from = PathBuf::from(format!("{}\\{rel}", sys.drive()));
            if !sys.file_exists(&from) {
                return Err(gone(&from.display().to_string()));
            }
            let (folder, name) = folder_and_name(&from);
            let to = backup.join(&name);
            Plan {
                name: name.clone(),
                runs: row.command.to_string(),
                effect: "The file is moved out of the Startup folder into the backup folder, so it no longer opens at logon. Nothing is deleted.".into(),
                restore: "move the file from the backup folder back to the Startup folder.".into(),
                what: format!("the Startup file {name}"),
                place: from.display().to_string(),
                undo: format!("move \"{}\" \"{}\"", to.display(), folder.display()),
                steps: vec![Step::MoveFile { from, to }],
                backup: backup.to_path_buf(),
            }
        }
        Kind::Task => {
            let rest = within_volume(row.source);
            let name = if let Some(under) = rest.strip_prefix("System32_Tasks") {
                under.to_string()
            } else {
                // `…\TaskCache\Tasks\{GUID} (\Folder\Name)`: the name is what follows the GUID
                let lower = rest.to_ascii_lowercase();
                let named = lower.find("\\taskcache\\tasks\\{").and_then(|at| rest[at..].find("} (").map(|close| at + close + 3)).filter(|from| rest.ends_with(')') && *from < rest.len());
                match named {
                    Some(from) => rest[from..rest.len() - 1].to_string(),
                    None => return Err(refused(format!("the row does not name the task: {}", row.source))),
                }
            };
            plain(&name, "the name of the task")?;
            if !name.starts_with('\\') || name.contains("..") {
                return Err(refused(format!("{name} is not the name of a task")));
            }
            let Some(xml) = sys.task_xml(&name) else {
                return Err(gone(&format!("the task {name}")));
            };
            if !xml.contains("<Task") {
                return Err(refused(format!("Windows gives no XML of the task {name}: there would be no copy to put it back from. Remove it by hand")));
            }
            let actions = task_actions(&xml);
            let runs = actions.join(" ; ");
            if !(same(&runs, row.command) || actions.iter().any(|a| same(a, row.command))) {
                return Err(changed(&format!("the task {name}"), &runs));
            }
            let file = backup.join("task.xml");
            let stock = name.to_ascii_lowercase().starts_with("\\microsoft\\windows\\");
            Plan {
                name: name.trim_start_matches('\\').to_string(),
                effect: format!(
                    "{}The task is deleted from the Task Scheduler, so it no longer runs. The program or script it ran stays on disk.",
                    if stock { "Warning: this task is under \\Microsoft\\Windows\\, where the tasks that came with Windows are: be sure it is the one to remove. " } else { "" }
                ),
                restore: "run the restore command below (Show commands): it creates the task again from task.xml.".into(),
                what: format!("the scheduled task {name}, which runs {runs}"),
                runs,
                place: format!("Task Scheduler: {name}"),
                undo: format!("schtasks /create /tn \"{name}\" /xml \"{}\"", file.display()),
                steps: vec![Step::ExportTask { name: name.clone(), file }, Step::DeleteTask { name }],
                backup: backup.to_path_buf(),
            }
        }
        Kind::Service => {
            let (hive, path) = hive_of(row.source).ok_or_else(|| refused(format!("the row does not say which service it is: {}", row.source)))?;
            let inner = system_path(path);
            let rest = inner.strip_prefix("CurrentControlSet\\Services\\").filter(|n| hive == Hive::System && !n.is_empty()).ok_or_else(|| refused(format!("the row does not name a service: {}", row.source)))?;
            let services = "HKLM\\SYSTEM\\CurrentControlSet\\Services";
            let usable = |name: &str| !name.is_empty() && !name.contains(['\\', '"', '\r', '\n', '\0']);
            // The service is the one named exactly as the row has it. What a row adds after the name,
            // ` (display name)`, is taken off only when no service has the whole text for a name and
            // the service of the shorter name has that very display name: `Spooler (x)` is not Spooler.
            let mut name: Option<&str> = (usable(rest) && sys.key_exists(&format!("{services}\\{rest}"))).then_some(rest);
            if name.is_none() && rest.ends_with(')') {
                for (at, _) in rest.match_indices(" (") {
                    let (candidate, note) = (&rest[..at], &rest[at + 2..rest.len() - 1]);
                    if !usable(candidate) {
                        continue;
                    }
                    let key = format!("{services}\\{candidate}");
                    if sys.key_exists(&key) && sys.values(&key).iter().any(|(n, d)| n.eq_ignore_ascii_case("DisplayName") && same(d, note)) {
                        name = Some(candidate);
                        break;
                    }
                }
            }
            let Some(name) = name else {
                return Err(refused(format!("the service {rest} is not there now, by that name and display name: it was removed or changed since the machine was read. Read this machine again")));
            };
            plain(name, "the name of the service")?;
            let key = format!("{services}\\{name}");
            let values = sys.values(&key);
            let get = |wanted: &str| values.iter().find(|(n, _)| n.eq_ignore_ascii_case(wanted)).map(|(_, d)| d.trim().to_string());
            let image = get("ImagePath").unwrap_or_default();
            // what Windows needs is refused first, by what the registry says now and not by the row
            match get("Type").and_then(|t| number(&t)) {
                Some(t) if t & 0x0f == 0 && !image.to_ascii_lowercase().trim_end_matches('"').ends_with(".sys") => {}
                Some(t) => return Err(refused(format!("{name} is a driver (Type {t:#x}, {image}). faramir will not remove drivers: Windows may not start without one"))),
                None => return Err(refused(format!("the Type of the service {name} cannot be read now, so faramir cannot tell it from a driver. Remove it by hand if you are sure"))),
            }
            match get("Start").and_then(|s| number(&s)) {
                Some(s @ (0 | 1)) => return Err(refused(format!("{name} starts with the boot of Windows (Start {s}). faramir will not remove it: Windows may not start without it"))),
                Some(_) => {}
                None => return Err(refused(format!("the Start of the service {name} cannot be read now, so faramir cannot tell whether Windows boots with it. Remove it by hand if you are sure"))),
            }
            let dll = get("ServiceDll").or_else(|| sys.values(&format!("{key}\\Parameters")).into_iter().find(|(n, _)| n.eq_ignore_ascii_case("ServiceDll")).map(|(_, d)| d.trim().to_string()));
            if image.to_ascii_lowercase().contains("svchost.exe") || in_system_folder(&image, sys) || dll.as_deref().is_some_and(|d| in_system_folder(d, sys)) {
                let shown = match &dll {
                    Some(d) => format!("{image}, {d}"),
                    None => image.clone(),
                };
                return Err(refused(format!("{name} is a service of Windows itself ({shown}): faramir will not remove it. Remove it by hand if you are sure")));
            }
            if image.is_empty() || !same(&image, row.command) {
                return Err(changed(&format!("the service {name}"), &image));
            }
            let file = backup.join("service.reg");
            Plan {
                name: name.to_string(),
                effect: "The service is stopped and deleted, so it no longer starts with Windows. Its program stays on disk.".into(),
                restore: "double-click service.reg in the backup folder, accept, and restart Windows; the whole key of the service is written back as it was when it was copied.".into(),
                what: format!("the service {name}, which runs {image}"),
                runs: image,
                place: key.clone(),
                steps: vec![Step::ExportKey { key, file: file.clone() }, Step::StopService { name: name.to_string() }, Step::DeleteService { name: name.to_string() }],
                undo: format!("{}, then restart Windows", import(&file)),
                backup: backup.to_path_buf(),
            }
        }
        Kind::Iis(which) => iis_plan(which, row, sys, backup)?,
    };
    guard(&made.steps)?;
    Ok(made)
}

/// The configuration of the server, under the folder of Windows.
const IIS_CONFIG: &str = r"System32\inetsrv\config\applicationHost.config";

/// One entry of a configuration file of IIS, as the reading names it and as
/// `appcmd` is told to take it out.
struct IisEntry {
    /// Where it is inside the file, as the row has it.
    place: String,
    /// What it runs, as the row has it.
    said: String,
    name: String,
    /// The section of the configuration it is in, as `appcmd` names it.
    section: &'static str,
    /// The element of the section it is (`[name='x']`); `None` for a section
    /// that is one element (`machineKey`).
    element: Option<String>,
    /// The `location path` it is declared for, inside the file.
    location: String,
}

fn iis_entries(which: Iis, text: &str) -> Result<Vec<IisEntry>, String> {
    use crate::windows::techniques::{iis_handlers_of, iis_machine_keys_of, iis_modules_of};
    Ok(match which {
        Iis::Handler => iis_handlers_of(text)?
            .into_iter()
            .map(|h| {
                let classic = h.section.eq_ignore_ascii_case("httpHandlers");
                IisEntry {
                    place: h.place(),
                    said: h.said(),
                    section: if classic { "system.web/httpHandlers" } else { "system.webServer/handlers" },
                    // (a handler of the classic pipeline has no name: it is its path and its verb)
                    element: Some(if classic { format!("[path='{}',verb='{}']", h.path, h.verb) } else { format!("[name='{}']", h.name) }),
                    name: if h.name.trim().is_empty() { h.path.clone() } else { h.name.clone() },
                    location: h.location,
                }
            })
            .collect(),
        Iis::Module => iis_modules_of(text)?
            .into_iter()
            .map(|m| IisEntry {
                place: m.place(),
                said: m.runs.clone(),
                section: match (m.native, m.classic) {
                    (true, _) => "system.webServer/globalModules",
                    (false, true) => "system.web/httpModules",
                    (false, false) => "system.webServer/modules",
                },
                element: Some(format!("[name='{}']", m.name)),
                name: m.name,
                location: m.location,
            })
            .collect(),
        Iis::MachineKey => iis_machine_keys_of(text)?.into_iter().map(|k| IisEntry { place: k.place(), said: k.said(), section: "system.web/machineKey", element: None, name: "machineKey".into(), location: k.location }).collect(),
    })
}

/// The `location path`s of a configuration whose list of modules names
/// `name`: where a native module is switched on. IIS does not start a site
/// whose list names a module that is not installed, so a native module is
/// taken out of these lists before it is taken out of the server.
fn iis_switched_on(text: &str, name: &str) -> Vec<String> {
    let Ok(doc) = roxmltree::Document::parse(text.trim_start_matches('\u{feff}')) else { return Vec::new() };
    let mut at: Vec<String> = Vec::new();
    for node in doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "add" && n.attribute("name").is_some_and(|v| v.trim().eq_ignore_ascii_case(name))) {
        if !node.parent().is_some_and(|p| p.tag_name().name() == "modules") {
            continue;
        }
        let location = node.ancestors().find(|a| a.is_element() && a.tag_name().name() == "location").and_then(|a| a.attribute("path")).unwrap_or("").trim().to_string();
        if !at.iter().any(|l| l.eq_ignore_ascii_case(&location)) {
            at.push(location);
        }
    }
    at
}

/// What IIS calls the folder `folder` is served as (`Default Web Site/app/sub`),
/// by the sites, applications and virtual directories of the configuration of
/// the server: the one whose folder is `folder` or holds it most closely.
/// `None` when no site is served from there now.
fn iis_path_of(config: &str, folder: &Path, sys: &dyn System) -> Option<String> {
    let doc = roxmltree::Document::parse(config.trim_start_matches('\u{feff}')).ok()?;
    let parts = |p: &str| -> Vec<String> { p.replace('/', "\\").split('\\').filter(|s| !s.is_empty()).map(|s| s.to_ascii_lowercase()).collect() };
    let wanted = parts(&folder.to_string_lossy());
    let windows = sys.windows().to_string_lossy().to_string();
    let mut best: Option<(usize, String)> = None;
    for site in doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "site") {
        let Some(name) = site.attribute("name").map(str::trim).filter(|n| !n.is_empty()) else { continue };
        for app in site.children().filter(|n| n.is_element() && n.tag_name().name() == "application") {
            for dir in app.children().filter(|n| n.is_element() && n.tag_name().name() == "virtualDirectory") {
                let Some(physical) = dir.attribute("physicalPath") else { continue };
                let mut physical = physical.trim().to_string();
                for (variable, value) in [("%systemdrive%", sys.drive()), ("%windir%", windows.clone()), ("%systemroot%", windows.clone())] {
                    if physical.to_ascii_lowercase().starts_with(variable) {
                        physical = format!("{value}{}", &physical[variable.len()..]);
                    }
                }
                let served = parts(&physical);
                if served.is_empty() || served.len() > wanted.len() || served[..] != wanted[..served.len()] || served.iter().any(|p| p.contains('%')) {
                    continue;
                }
                let mut path = name.to_string();
                let inside: Vec<&str> = app.attribute("path").unwrap_or("/").split('/').chain(dir.attribute("path").unwrap_or("/").split('/')).filter(|s| !s.is_empty()).collect();
                // (below the folder that is served, a folder is a path of the site: as the file names it)
                let below: Vec<String> = folder.to_string_lossy().replace('/', "\\").split('\\').filter(|s| !s.is_empty()).skip(served.len()).map(str::to_string).collect();
                for part in inside.iter().map(|s| s.to_string()).chain(below) {
                    path.push('/');
                    path.push_str(&part);
                }
                if !path.contains('/') {
                    path.push('/');
                }
                if best.as_ref().is_none_or(|(depth, _)| served.len() > *depth) {
                    best = Some((served.len(), path));
                }
            }
        }
    }
    best.map(|(_, path)| path)
}

/// What is written to `appcmd` as it is: a name inside `[name='…']`, a path of a site.
fn iis_plain(text: &str, what: &str) -> Result<(), FaramirError> {
    plain(text, what)?;
    if text.contains(['\'', '[', ']', ',']) || text.starts_with(['/', '-']) {
        return Err(refused(format!("{what} has a character faramir does not pass to the tool of IIS: {text:?}. Remove it by hand")));
    }
    Ok(())
}

/// The plan for an entry of the configuration of IIS: a module, a handler,
/// the keys of ASP.NET. The file is copied whole, and the entry is taken out
/// by `appcmd`, the tool of IIS, which writes the file as IIS reads it.
fn iis_plan(which: Iis, row: Row<'_>, sys: &dyn System, backup: &Path) -> Result<Plan, FaramirError> {
    let kind = match which {
        Iis::Module => "module",
        Iis::Handler => "handler",
        Iis::MachineKey => "machine key",
    };
    let rel = within_volume(row.source);
    let lower = rel.to_ascii_lowercase();
    let cut = lower.find(".config:").map(|at| at + ".config".len()).ok_or_else(|| refused(format!("{} does not name a configuration file of IIS", row.source)))?;
    let (inside, place) = (&rel[..cut], rel[cut + 1..].trim());
    if inside.contains("..") || inside.contains(':') {
        return Err(refused(format!("{} does not name a configuration file of IIS", row.source)));
    }
    if lower.starts_with("inetpub\\history\\") || lower.contains("\\cfghistory_") {
        return Err(refused(format!("this {kind} is in a copy IIS keeps of its configuration as it was ({inside}), not in the configuration of now: it was removed already")));
    }
    if lower.starts_with("windows\\microsoft.net\\") {
        return Err(refused(format!(
            "this {kind} is in the configuration of the .NET Framework ({inside}), which every site of the machine reads and Windows installs with entries of its own: faramir does not change it. If you are sure, edit the file by hand"
        )));
    }
    let windows = sys.windows();
    let server = PathBuf::from(format!("{}\\{IIS_CONFIG}", windows.to_string_lossy().trim_end_matches(['\\', '/'])));
    let file = PathBuf::from(format!("{}\\{inside}", sys.drive()));
    let of_the_server = file.to_string_lossy().eq_ignore_ascii_case(&server.to_string_lossy());
    let (folder, file_name) = folder_and_name(&file);
    if !of_the_server && !file_name.eq_ignore_ascii_case("web.config") {
        return Err(refused(format!("{inside} is not the configuration of the server nor the web.config of a site")));
    }
    let text = sys.file_text(&file).ok_or_else(|| gone(&file.display().to_string()))?;
    let entries = iis_entries(which, &text).map_err(|e| refused(format!("{} cannot be read as a configuration of IIS now ({e})", file.display())))?;
    let there: Vec<&IisEntry> = entries.iter().filter(|e| same(&e.place, place)).collect();
    let entry = match there.as_slice() {
        [] => return Err(gone(&format!("{place} in {}", file.display()))),
        [one] if same(&one.said, row.command) => *one,
        [one] => return Err(changed(&format!("{place} in {}", file.display()), &one.said)),
        many => match many.iter().filter(|e| same(&e.said, row.command)).collect::<Vec<_>>().as_slice() {
            [one] => **one,
            _ => return Err(refused(format!("{} entries of {} are {place}: remove the one meant by hand", many.len(), file.display()))),
        },
    };
    iis_plain(&entry.name, "the name of the entry")?;
    if let Some(element) = &entry.element {
        // (what is inside the quotes of `[name='…']`, `[path='…',verb='…']`)
        for value in element.split('\'').skip(1).step_by(2) {
            iis_plain(value, "the entry")?;
        }
    }
    // what IIS calls the place the file configures, and where the tool writes
    let (folder_path, commit) = if of_the_server {
        (String::new(), Some("apphost".to_string()))
    } else {
        let folder = folder.as_path();
        let config = sys.file_text(&server).ok_or_else(|| refused(format!("the configuration of IIS ({}) cannot be read now, so faramir cannot tell which site {} is of", server.display(), file.display())))?;
        let path = iis_path_of(&config, folder, sys).ok_or_else(|| refused(format!("no site of IIS is served from {} now: its web.config configures nothing. If the file is to go, remove it by hand", folder.display())))?;
        iis_plain(&path, "the path of the site")?;
        // (an entry inside a `location` of the file is written where the file is)
        let commit = (!entry.location.is_empty()).then(|| path.clone());
        (path, commit)
    };
    let target = match (folder_path.is_empty(), entry.location.is_empty()) {
        (true, true) => String::new(),
        (true, false) => entry.location.clone(),
        (false, true) => folder_path.clone(),
        (false, false) => format!("{}/{}", folder_path.trim_end_matches('/'), entry.location.trim_matches('/')),
    };
    if !target.is_empty() {
        iis_plain(&target, "the path of the site")?;
    }
    let change = |verb: &[&str], target: &str, section: &str, element: Option<&str>| {
        let mut args: Vec<String> = verb.iter().map(|v| v.to_string()).collect();
        if !target.is_empty() {
            args.push(target.to_string());
        }
        args.push(format!("-section:{section}"));
        if let Some(element) = element {
            args.push(format!("/-{element}"));
        }
        if let Some(commit) = &commit {
            args.push(format!("/commit:{commit}"));
        }
        Step::IisConfig { file: file.clone(), args }
    };
    let copy = backup.join(&file_name);
    let mut steps = vec![Step::CopyFile { from: file.clone(), to: copy.clone() }];
    let effect = match which {
        Iis::MachineKey => {
            if target.is_empty() {
                return Err(refused(format!("the keys of ASP.NET are written for the whole server in {}: faramir does not take them out there. Edit the file by hand", file.display())));
            }
            steps.push(change(&["clear", "config"], &target, entry.section, None));
            "The keys written in the configuration are taken out, and ASP.NET goes back to keys it generates by itself: whoever holds the old keys can no longer sign what the site trusts. Sessions and sign-ins made with the old keys stop being valid (users sign in again). On a farm of several servers, each server then generates its own: set a new shared key there instead.".to_string()
        }
        Iis::Module if entry.section.ends_with("/globalModules") => {
            // IIS does not start a site whose list of modules names one that is not installed
            for location in iis_switched_on(&text, &entry.name) {
                if !location.is_empty() {
                    iis_plain(&location, "the path of the site")?;
                }
                steps.push(change(&["set", "config"], &location, "system.webServer/modules", entry.element.as_deref()));
            }
            steps.push(change(&["set", "config"], "", entry.section, entry.element.as_deref()));
            "The module is taken out of the lists of modules that name it and out of the modules of the server: IIS no longer loads its library into the processes that answer requests (IIS starts them again by itself). The library stays on disk.".to_string()
        }
        Iis::Module => {
            steps.push(change(&["set", "config"], &target, entry.section, entry.element.as_deref()));
            "The module is taken out of the configuration: IIS no longer runs its class on the requests of that site (IIS starts the application again by itself). Its file stays on disk.".to_string()
        }
        Iis::Handler => {
            steps.push(change(&["set", "config"], &target, entry.section, entry.element.as_deref()));
            "The handler is taken out of the configuration: IIS no longer answers those requests with it (IIS starts the application again by itself). What it ran stays on disk.".to_string()
        }
    };
    Ok(Plan {
        name: entry.name.clone(),
        runs: entry.said.clone(),
        what: format!("the IIS {kind} {}, which runs {}", entry.name, entry.said),
        place: format!("{}: {}", file.display(), entry.place),
        steps,
        effect,
        restore: format!("copy the file in the backup folder back over {} (the whole file goes back as it was when it was copied: what was changed in it since is lost).", file.display()),
        undo: format!("copy /y \"{}\" \"{}\"", copy.display(), file.display()),
        backup: backup.to_path_buf(),
    })
}

/// The value lines `reg query` prints: those of the first key alone, or
/// (`below`) those of every key printed.
fn read_values(printed: &str, below: bool) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut in_key = false;
    for line in printed.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with("HKEY_") {
            if in_key && !below {
                break; // (a sub-key: its values are not this key's)
            }
            in_key = true;
        } else if in_key {
            if let Some(rest) = line.strip_prefix("    ") {
                if let Some(at) = rest.find("    REG_") {
                    let after = &rest[at + 4..];
                    let data = after.split_once("    ").map(|(_, d)| d).unwrap_or("");
                    out.push((rest[..at].to_string(), data.to_string()));
                }
            }
        }
    }
    out
}

/// The values `reg query <key>` prints for the key itself: (name, data).
pub fn parse_values(printed: &str) -> Vec<(String, String)> {
    read_values(printed, false)
}

/// The values `reg query <key> /s` prints, of the key and of every key under it: (name, data).
pub fn parse_tree_values(printed: &str) -> Vec<(String, String)> {
    read_values(printed, true)
}

/// The profiles `reg query …\ProfileList /s /v ProfileImagePath` prints: (SID, folder).
pub fn parse_profiles(printed: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut sid = String::new();
    for line in printed.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with("HKEY_") {
            sid = line.rsplit('\\').next().unwrap_or("").to_string();
        } else if let Some((_, folder)) = line.trim_start().strip_prefix("ProfileImagePath").and_then(|r| r.trim_start().split_once("    ")) {
            if sid.starts_with("S-1-") {
                out.push((sid.clone(), folder.trim().to_string()));
            }
        }
    }
    out
}

#[cfg(windows)]
mod sys {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Output};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// The running Windows.
    pub struct Windows;

    pub fn system32() -> PathBuf {
        Windows.windows().join("System32")
    }

    pub fn run(program: &str, args: &[&str]) -> std::io::Result<Output> {
        Command::new(system32().join(program)).args(args).creation_flags(CREATE_NO_WINDOW).output()
    }

    fn ok(program: &str, args: &[&str]) -> bool {
        run(program, args).map(|o| o.status.success()).unwrap_or(false)
    }

    fn printed(program: &str, args: &[&str]) -> String {
        run(program, args).ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default()
    }

    impl System for Windows {
        fn key_exists(&self, key: &str) -> bool {
            ok("reg.exe", &["query", key, "/ve", "/reg:64"]) || ok("reg.exe", &["query", key, "/reg:64"])
        }
        fn value_exists(&self, key: &str, name: &str) -> bool {
            ok("reg.exe", &["query", key, "/v", name, "/reg:64"])
        }
        fn values(&self, key: &str) -> Vec<(String, String)> {
            parse_values(&printed("reg.exe", &["query", key, "/reg:64"]))
        }
        fn default_value(&self, key: &str) -> Option<String> {
            // (asked for by `/ve` and not by its name, which Windows prints in its own language)
            parse_values(&printed("reg.exe", &["query", key, "/ve", "/reg:64"])).into_iter().next().map(|(_, data)| data)
        }
        fn tree_values(&self, key: &str) -> Vec<(String, String)> {
            parse_tree_values(&printed("reg.exe", &["query", key, "/s", "/reg:64"]))
        }
        fn profiles(&self) -> Vec<(String, String)> {
            parse_profiles(&printed("reg.exe", &["query", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", "/s", "/v", "ProfileImagePath", "/reg:64"]))
        }
        fn file_exists(&self, path: &Path) -> bool {
            path.is_file()
        }
        fn task_xml(&self, name: &str) -> Option<String> {
            run("schtasks.exe", &["/query", "/tn", name, "/xml"]).ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        }
        fn drive(&self) -> String {
            let drive = std::env::var("SystemDrive").unwrap_or_default();
            if drive.len() == 2 && drive.as_bytes()[0].is_ascii_alphabetic() && drive.ends_with(':') {
                drive
            } else {
                "C:".to_string()
            }
        }
        fn windows(&self) -> PathBuf {
            std::env::var_os("SystemRoot").map(PathBuf::from).filter(|p| p.is_absolute()).unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        }
        fn file_text(&self, path: &Path) -> Option<String> {
            // (a configuration is tens of KiB of XML: what is far larger is not one)
            if path.metadata().ok()?.len() > 64 << 20 {
                return None;
            }
            std::fs::read(path).ok().map(|bytes| crate::windows::techniques::task_xml_text(&bytes))
        }
    }

    /// Does one step. `Err` says what the program answered.
    pub fn step(step: &Step) -> Result<(), String> {
        let said = |o: std::io::Result<Output>| -> Result<(), String> {
            match o {
                Ok(o) if o.status.success() => Ok(()),
                Ok(o) => Err(format!("{} {}", String::from_utf8_lossy(&o.stdout).trim(), String::from_utf8_lossy(&o.stderr).trim()).trim().to_string()),
                Err(e) => Err(e.to_string()),
            }
        };
        match step {
            Step::ExportKey { key, file } => said(run("reg.exe", &["export", key, &file.to_string_lossy(), "/y", "/reg:64"])).and_then(|()| if file.is_file() { Ok(()) } else { Err("the export wrote no file".into()) }),
            Step::DeleteValue { key, value } if value.eq_ignore_ascii_case(DEFAULT_VALUE) => said(run("reg.exe", &["delete", key, "/ve", "/f", "/reg:64"])),
            Step::DeleteValue { key, value } => said(run("reg.exe", &["delete", key, "/v", value, "/f", "/reg:64"])),
            Step::DeleteKey { key } => said(run("reg.exe", &["delete", key, "/f", "/reg:64"])),
            Step::CopyFile { from, to } => std::fs::copy(from, to).map(|_| ()).map_err(|e| e.to_string()),
            Step::MoveFile { from, to } => std::fs::rename(from, to).or_else(|_| std::fs::copy(from, to).and_then(|_| std::fs::remove_file(from))).map_err(|e| e.to_string()),
            Step::ExportTask { name, file } => match run("schtasks.exe", &["/query", "/tn", name, "/xml"]) {
                // (the bytes as Windows printed them: what `schtasks /query /xml > task.xml` leaves)
                Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).contains("<Task") => std::fs::write(file, &o.stdout).map_err(|e| e.to_string()),
                Ok(o) => Err(format!("Windows gave no XML of the task. {}", String::from_utf8_lossy(&o.stderr).trim()).trim().to_string()),
                Err(e) => Err(e.to_string()),
            },
            Step::DeleteTask { name } => said(run("schtasks.exe", &["/delete", "/tn", name, "/f"])),
            Step::StopService { name } => {
                let _ = run("sc.exe", &["stop", name]);
                Ok(())
            }
            Step::DeleteService { name } => said(run("sc.exe", &["delete", name])),
            Step::IisConfig { args, .. } => said(run(APPCMD, &args.iter().map(String::as_str).collect::<Vec<_>>())),
        }
    }
}

#[cfg(windows)]
pub use sys::Windows;

/// Plans the removal of `row` on the machine faramir runs on.
pub fn plan_here(row: Row<'_>) -> Result<Plan, FaramirError> {
    #[cfg(windows)]
    {
        let slug = slug_of(row.artifact).unwrap_or("entry");
        plan(row, &Windows, &backup_folder(slug)).map_err(|e| match e {
            // without administrator rights, what is not seen may well be there
            FaramirError::LiveRemoveRefused(why) if why.contains("not there now") && !crate::live::is_elevated() => {
                FaramirError::LiveRemoveRefused(format!("{why}. Or it is there and cannot be seen without administrator rights: this faramir does not have them"))
            }
            other => other,
        })
    }
    #[cfg(not(windows))]
    {
        let _ = row;
        Err(crate::live::unsupported())
    }
}

/// Does what the plan says, in order, and stops at the first step that fails:
/// what was copied stays copied, and nothing after the failure is done. The
/// plan is checked once more before anything is done (`guard`). The copies go
/// to a folder made for this removal alone; the plan is written beside them,
/// and under it every step as it is done, or the one that failed. Returns the
/// steps done, as their commands.
pub fn carry_out(plan: &Plan) -> Result<Vec<String>, FaramirError> {
    #[cfg(windows)]
    {
        guard(&plan.steps)?;
        let made = match plan.backup.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => std::fs::create_dir_all(parent).and_then(|()| std::fs::create_dir(&plan.backup)),
            _ => std::fs::create_dir(&plan.backup),
        };
        // (a folder that is already there holds the copies of another removal: they are not written over)
        made.map_err(|e| FaramirError::LiveRemoveFailed(format!("the folder for the copies could not be made ({}): {e}. Nothing was removed", plan.backup.display())))?;
        let note = plan.backup.join("what-was-removed.txt");
        let mut record = format!("{}\nWhat was done:\n", plan.text());
        let _ = std::fs::write(&note, &record);
        let mut done = Vec::new();
        for s in &plan.steps {
            if let Err(why) = sys::step(s) {
                let why = if why.is_empty() { "no reason given".to_string() } else { why };
                record.push_str(&format!("  FAILED  {}\n          {why}\n          (no step after it was done)\n", s.command_line()));
                let _ = std::fs::write(&note, &record);
                let changed = plan.steps.iter().take(done.len()).any(Step::changes);
                return Err(FaramirError::LiveRemoveFailed(format!(
                    "`{}` failed: {why}. {}",
                    s.command_line(),
                    if changed { format!("The steps before it were done; the copies are in {}", plan.backup.display()) } else { "Nothing was removed".to_string() }
                )));
            }
            record.push_str(&format!("  done    {}\n", s.command_line()));
            let _ = std::fs::write(&note, &record);
            done.push(s.command_line());
        }
        Ok(done)
    }
    #[cfg(not(windows))]
    {
        let _ = plan;
        Err(crate::live::unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    const SERVICES: &str = "HKLM\\SYSTEM\\CurrentControlSet\\Services";

    /// A system that is described.
    #[derive(Default)]
    struct Fake {
        keys: BTreeMap<String, Vec<(String, String)>>,
        profiles: Vec<(String, String)>,
        files: BTreeSet<PathBuf>,
        /// The XML the Task Scheduler gives of each task.
        tasks: BTreeMap<String, String>,
        /// The configuration files of IIS, by their path in lower case.
        texts: BTreeMap<String, String>,
    }

    impl Fake {
        fn key(mut self, key: &str, values: &[(&str, &str)]) -> Self {
            self.keys.insert(key.to_ascii_lowercase(), values.iter().map(|(n, d)| (n.to_string(), d.to_string())).collect());
            self
        }
        fn ana(self) -> Self {
            let mut s = self.key("HKU\\S-1-5-21-1-2-3-1001", &[]);
            s.profiles.push(("S-1-5-21-1-2-3-1001".into(), "C:\\Users\\ana".into()));
            s
        }
        fn task(mut self, name: &str, xml: &str) -> Self {
            self.tasks.insert(name.to_string(), xml.to_string());
            self
        }
        fn text(mut self, path: &str, text: &str) -> Self {
            self.texts.insert(path.to_ascii_lowercase(), text.to_string());
            self
        }
        /// A service as its key has it: `kind` and `start` as `reg query` prints them.
        fn service(self, name: &str, display: &str, image: &str, kind: &str, start: &str) -> Self {
            self.key(&format!("{SERVICES}\\{name}"), &[("DisplayName", display), ("ImagePath", image), ("Type", kind), ("Start", start)])
        }
    }

    impl System for Fake {
        fn key_exists(&self, key: &str) -> bool {
            self.keys.contains_key(&key.to_ascii_lowercase())
        }
        fn value_exists(&self, key: &str, name: &str) -> bool {
            self.values(key).iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
        }
        fn values(&self, key: &str) -> Vec<(String, String)> {
            self.keys.get(&key.to_ascii_lowercase()).cloned().unwrap_or_default()
        }
        fn default_value(&self, key: &str) -> Option<String> {
            self.values(key).into_iter().find(|(n, _)| n == DEFAULT_VALUE).map(|(_, d)| d)
        }
        fn tree_values(&self, key: &str) -> Vec<(String, String)> {
            let key = key.to_ascii_lowercase();
            let under = format!("{key}\\");
            self.keys.iter().filter(|(k, _)| **k == key || k.starts_with(&under)).flat_map(|(_, values)| values.clone()).collect()
        }
        fn profiles(&self) -> Vec<(String, String)> {
            self.profiles.clone()
        }
        fn file_exists(&self, path: &Path) -> bool {
            self.files.contains(path)
        }
        fn task_xml(&self, name: &str) -> Option<String> {
            self.tasks.get(name).cloned()
        }
        fn drive(&self) -> String {
            "C:".into()
        }
        fn windows(&self) -> PathBuf {
            PathBuf::from("C:\\Windows")
        }
        fn file_text(&self, path: &Path) -> Option<String> {
            self.texts.get(&path.to_string_lossy().to_ascii_lowercase()).cloned()
        }
    }

    fn row<'a>(slug: &'a str, source: &'a str, command: &'a str) -> Row<'a> {
        Row { artifact: slug, source, command }
    }

    fn b() -> PathBuf {
        PathBuf::from("B")
    }

    fn why(r: Result<Plan, FaramirError>) -> String {
        let e = r.unwrap_err();
        assert_eq!(e.code(), "ERR_LIVE_REMOVE_REFUSED");
        e.to_string()
    }

    /// The XML of a task with these actions: (command, arguments).
    fn xml(actions: &[(&str, &str)]) -> String {
        let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n  <Settings>\r\n    <ExecutionTimeLimit>PT72H</ExecutionTimeLimit>\r\n  </Settings>\r\n  <Actions Context=\"Author\">\r\n");
        for (command, arguments) in actions {
            out.push_str(&format!("    <Exec>\r\n      <Command>{command}</Command>\r\n"));
            if !arguments.is_empty() {
                out.push_str(&format!("      <Arguments>{arguments}</Arguments>\r\n"));
            }
            out.push_str("    </Exec>\r\n");
        }
        out.push_str("  </Actions>\r\n</Task>\r\n");
        out
    }

    #[test]
    fn a_run_value_is_found_by_what_it_runs_and_copied_before_it_goes() {
        let sys = Fake::default().ana().key("HKU\\S-1-5-21-1-2-3-1001\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", &[("OneDrive", "\"C:\\od.exe\" /background"), ("Updater", "C:\\Users\\Public\\u.exe")]);
        let p = plan(row("windows:persistence:registry_run_key", "partition_0\\Users\\ana_NTUSER.DAT", "C:\\Users\\Public\\u.exe"), &sys, &b()).unwrap();
        let key = "HKU\\S-1-5-21-1-2-3-1001\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run".to_string();
        assert_eq!(p.steps, [Step::ExportKey { key: key.clone(), file: b().join("key.reg") }, Step::DeleteValue { key: key.clone(), value: "Updater".into() }]);
        assert!(!p.steps[0].changes() && p.steps[1].changes(), "the copy comes first and changes nothing");
        assert_eq!(p.steps[1].command_line(), format!("reg delete \"{key}\" /v \"Updater\" /f /reg:64"));
        assert!(p.text().contains("What this does: The value is deleted") && p.text().contains("Backup folder: B") && p.text().contains("To put it back: double-click key.reg") && p.text().contains("\n  reg import \""), "{}", p.text());
        assert!(p.restore.contains("the whole key back as it was"), "the plan says what a restore writes over: {}", p.restore);
    }

    #[test]
    fn a_run_value_of_the_machine_is_looked_for_in_both_views() {
        let sys = Fake::default().key("HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", &[("x", "x.exe")]);
        let p = plan(row("windows:persistence:registry_run_key", "partition_0\\config\\SOFTWARE", "x.exe"), &sys, &b()).unwrap();
        assert_eq!(p.place, "HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run\\x");
    }

    #[test]
    fn what_is_not_found_exactly_once_is_not_removed() {
        let run = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
        let r = row("windows:persistence:registry_run_key", "partition_0\\config\\SOFTWARE", "x.exe");
        assert!(why(plan(r, &Fake::default().key(run, &[("x", "y.exe")]), &b())).contains("removed or changed since"));
        assert!(why(plan(r, &Fake::default().key(run, &[("a", "x.exe"), ("b", "x.exe")]), &b())).contains("2 values run exactly this"));
    }

    #[test]
    fn the_registry_of_a_user_who_is_not_logged_on_is_not_touched() {
        let mut sys = Fake::default();
        sys.profiles.push(("S-1-5-21-9".into(), "C:\\Users\\bob".into()));
        let r = row("windows:persistence:registry_run_key", "partition_0\\Users\\bob_NTUSER.DAT", "x.exe");
        assert!(why(plan(r, &sys, &b())).contains("not loaded"));
        let nobody = row("windows:persistence:registry_run_key", "partition_0\\Users\\eve_NTUSER.DAT", "x.exe");
        assert!(why(plan(nobody, &sys, &b())).contains("no profile"));
    }

    #[test]
    fn a_key_or_a_value_the_row_names_is_removed_as_what_it_is() {
        let sys = Fake::default()
            .key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\evil.exe", &[(DEFAULT_VALUE, "C:\\ProgramData\\e.exe"), ("Path", "C:\\ProgramData")])
            .key("HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\NetSh", &[("2", "ifmon.dll"), ("9", "n.dll")])
            .key("HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler", &[("FailureCommand", "f.exe")]);
        let key = plan(row("windows:persistence:app_paths", "partition_0\\config\\SOFTWARE:Microsoft\\Windows\\CurrentVersion\\App Paths\\evil.exe", "C:\\ProgramData\\e.exe"), &sys, &b()).unwrap();
        assert_eq!(key.steps, [Step::ExportKey { key: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\evil.exe".into(), file: b().join("key.reg") }, Step::DeleteKey { key: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\evil.exe".into() }]);
        assert_eq!(key.runs, "C:\\ProgramData\\e.exe");
        let value = plan(row("windows:persistence:netsh_helper_dll", "partition_0\\config\\SOFTWARE:Wow6432Node\\Microsoft\\NetSh\\9", "n.dll"), &sys, &b()).unwrap();
        assert_eq!(value.steps[1], Step::DeleteValue { key: "HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\NetSh".into(), value: "9".into() });
        // the control set the hive names is the one in use on the running system
        let failure = plan(row("windows:persistence:service_failure_command", "partition_0\\config\\SYSTEM:ControlSet001\\Services\\Spooler\\FailureCommand", "f.exe"), &sys, &b()).unwrap();
        assert_eq!(failure.steps[1], Step::DeleteValue { key: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler".into(), value: "FailureCommand".into() });
        let gone = row("windows:persistence:app_paths", "partition_0\\config\\SOFTWARE:Microsoft\\Windows\\CurrentVersion\\App Paths\\other.exe", "e");
        assert!(why(plan(gone, &sys, &b())).contains("not there now"));
    }

    #[test]
    fn what_runs_something_else_now_is_not_removed() {
        let sys = Fake::default()
            .key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\evil.exe", &[(DEFAULT_VALUE, "C:\\Program Files\\Good\\good.exe")])
            .key("HKLM\\SOFTWARE\\Microsoft\\NetSh", &[("9", "other.dll")])
            .key("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe", &[("Debugger", "C:\\Windows\\System32\\cmd.exe")]);
        let key = why(plan(row("windows:persistence:app_paths", "partition_0\\config\\SOFTWARE:Microsoft\\Windows\\CurrentVersion\\App Paths\\evil.exe", "C:\\ProgramData\\e.exe"), &sys, &b()));
        assert!(key.contains("removed or changed since") && key.contains("good.exe"), "what is there now is said: {key}");
        let value = why(plan(row("windows:persistence:netsh_helper_dll", "partition_0\\config\\SOFTWARE:Microsoft\\NetSh\\9", "n.dll"), &sys, &b()));
        assert!(value.contains("removed or changed since") && value.contains("other.dll"), "{value}");
        // a part of what the row said is not what the row said
        let part = why(plan(row("windows:persistence:image_file_execution_options", "partition_0\\config\\SOFTWARE:Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe\\Debugger", "C:\\Windows\\System32\\cmd.exe /c evil.bat"), &sys, &b()));
        assert!(part.contains("removed or changed since"), "{part}");
        let same_now = plan(row("windows:persistence:image_file_execution_options", "partition_0\\config\\SOFTWARE:Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe\\Debugger", "c:\\windows\\system32\\cmd.exe"), &sys, &b()).unwrap();
        assert_eq!(same_now.steps[1], Step::DeleteValue { key: "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe".into(), value: "Debugger".into() });
    }

    #[test]
    fn a_row_that_points_outside_the_keys_of_its_technique_is_refused() {
        // everything a crafted row could name is there, and runs what the row says
        let sys = Fake::default()
            .key("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", &[("Shell", "explorer.exe")])
            .key("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell", &[(DEFAULT_VALUE, "explorer.exe")])
            .key("HKLM\\SOFTWARE\\Microsoft", &[(DEFAULT_VALUE, "explorer.exe")])
            .key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths", &[(DEFAULT_VALUE, "explorer.exe")])
            .key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\a.exe\\deeper", &[(DEFAULT_VALUE, "explorer.exe")])
            .key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", &[(DEFAULT_VALUE, "explorer.exe")])
            .service("RpcSs", "Remote Procedure Call (RPC)", "explorer.exe", "0x20", "0x2");
        for source in [
            "partition_0\\config\\SOFTWARE:Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell",
            "partition_0\\config\\SOFTWARE:Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            "partition_0\\config\\SOFTWARE:Microsoft",
            "partition_0\\config\\SOFTWARE:Microsoft\\Windows\\CurrentVersion\\Run",
            "partition_0\\config\\SYSTEM:Services\\RpcSs",
            "partition_0\\config\\SYSTEM:ControlSet001\\Services\\RpcSs",
            // the key the technique reads is not an entry of it, and neither is what lies deeper or beside
            "partition_0\\config\\SOFTWARE:Microsoft\\Windows\\CurrentVersion\\App Paths",
            "partition_0\\config\\SOFTWARE:Microsoft\\Windows\\CurrentVersion\\App Paths\\a.exe\\deeper",
            "partition_0\\config\\SOFTWARE:Microsoft\\Windows\\CurrentVersion\\App Paths\\..\\Run",
        ] {
            for slug in ["app_paths", "netsh_helper_dll", "image_file_execution_options", "service_failure_command", "shell_extension___bho"] {
                let said = why(plan(row(&format!("windows:persistence:{slug}"), source, "explorer.exe"), &sys, &b()));
                assert!(said.contains("is not under the keys") && said.contains("by hand"), "{slug} at {source}: {said}");
            }
        }
    }

    #[test]
    fn every_registry_kind_has_the_keys_it_is_removed_under_and_never_the_key_itself() {
        for slug in REGISTRY_KINDS {
            assert_eq!(kind_of(slug), Some(Kind::Registry), "{slug}");
            let all = places(slug);
            assert!(!all.is_empty(), "{slug} has no place");
            for place in &all {
                assert!(!place.forms.is_empty() && place.forms.iter().all(|f| f.depth >= 1), "{slug} at {}", place.path);
                // the key the technique reads is never what a row of it reaches
                assert!(reach(slug, place.root, &place.path).is_none() || place.path.is_empty(), "{slug} reaches {} itself", place.path);
            }
        }
        // and nothing is removed as a registry kind that is not in that list
        for slug in ["winlogon_shell_property", "group_policy_extension_dll", "appinit_dlls", "lsa_packages"] {
            assert!(places(slug).is_empty() && kind_of(slug).is_none(), "{slug}");
        }
    }

    #[test]
    fn no_step_deletes_what_windows_needs_or_what_was_not_copied() {
        let refused_at = |key: &str, whole: bool| critical(key, whole).is_err();
        for key in [
            "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\GPExtensions\\{1}",
            "HKU\\S-1-5-21-1\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager",
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa",
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\OSConfig",
        ] {
            assert!(refused_at(key, true) && refused_at(key, false), "{key}");
        }
        for key in ["HKLM\\SYSTEM\\CurrentControlSet\\Services\\RpcSs", "HKLM\\SYSTEM\\CurrentControlSet\\Services", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "HKU\\S-1-5-21-1\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKLM\\SOFTWARE\\Microsoft"] {
            assert!(refused_at(key, true), "{key} is not deleted whole");
        }
        assert!(refused_at("HKLM\\SOFTWARE", false) && refused_at("HKLM", true));
        // a value of a Run key or of a service, and a key below what a technique reads, are deleted
        assert!(!refused_at("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", false));
        assert!(!refused_at("HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler", false));
        assert!(!refused_at("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\evil.exe", true));
        let key = "HKLM\\SOFTWARE\\Microsoft\\NetSh".to_string();
        let copy = Step::ExportKey { key: key.clone(), file: b().join("key.reg") };
        let delete = Step::DeleteValue { key: key.clone(), value: "9".into() };
        assert!(guard(&[copy.clone(), delete.clone()]).is_ok());
        assert!(guard(std::slice::from_ref(&delete)).unwrap_err().to_string().contains("no copy made before it"));
        assert!(guard(&[delete, copy]).is_err(), "a copy made after is no copy");
        assert!(guard(&[Step::DeleteTask { name: "\\T".into() }]).is_err());
        assert!(guard(&[Step::ExportTask { name: "\\Other".into(), file: b().join("task.xml") }, Step::DeleteTask { name: "\\T".into() }]).is_err());
        assert!(guard(&[Step::StopService { name: "S".into() }, Step::DeleteService { name: "S".into() }]).is_err());
        assert!(guard(&[Step::ExportKey { key: format!("{SERVICES}\\Winlogon"), file: b().join("k.reg") }, Step::DeleteKey { key: format!("{SERVICES}\\Winlogon") }]).is_err());
    }

    #[test]
    fn a_task_is_removed_when_it_runs_what_the_row_said_with_its_xml_copied_first() {
        let sys = Fake::default().task("\\Updates\\Sync", &xml(&[("C:\\ProgramData\\p.exe", "-q &amp; x")]));
        let cache = "partition_0\\config\\SOFTWARE:Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\{70244735-7694-4238-9E33-CC84690935BB} (\\Updates\\Sync)";
        for source in [cache, "partition_0\\System32_Tasks\\Updates\\Sync"] {
            let p = plan(row(if source == cache { "windows:persistence:scheduled_task" } else { "windows:persistence:scheduled_task__xml_" }, source, "C:\\ProgramData\\p.exe -q & x"), &sys, &b()).unwrap();
            assert_eq!(p.steps, [Step::ExportTask { name: "\\Updates\\Sync".into(), file: b().join("task.xml") }, Step::DeleteTask { name: "\\Updates\\Sync".into() }], "{source}");
            assert!(!p.steps[0].changes() && p.steps[0].command_line().starts_with("schtasks /query /tn \"\\Updates\\Sync\" /xml > "), "{}", p.steps[0].command_line());
            assert!(p.undo.starts_with("schtasks /create /tn \"\\Updates\\Sync\" /xml"));
            assert_eq!(p.runs, "C:\\ProgramData\\p.exe -q & x");
            assert!(!p.text().contains("Warning"), "{}", p.text());
        }
        assert!(why(plan(row("windows:persistence:scheduled_task__xml_", "partition_0\\System32_Tasks\\Gone", "p.exe"), &sys, &b())).contains("not there now"));
    }

    #[test]
    fn a_task_with_several_actions_is_found_by_any_of_them_or_by_all() {
        let sys = Fake::default().task("\\Two", &xml(&[("a.exe", ""), ("b.exe", "/x")]));
        // the row of the task's XML has one action; the row of the TaskCache has them all
        for (slug, source, command) in [
            ("scheduled_task__xml_", "partition_0\\System32_Tasks\\Two", "b.exe /x"),
            ("scheduled_task__xml_", "partition_0\\System32_Tasks\\Two", "a.exe"),
            ("scheduled_task", "partition_0\\config\\SOFTWARE:Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\{1} (\\Two)", "a.exe ; b.exe /x"),
        ] {
            let p = plan(row(&format!("windows:persistence:{slug}"), source, command), &sys, &b()).unwrap();
            assert_eq!(p.runs, "a.exe ; b.exe /x", "{command}");
        }
    }

    #[test]
    fn a_task_whose_xml_does_not_carry_the_command_of_the_row_is_refused() {
        let sys = Fake::default().task("\\Updates\\Sync", &xml(&[("C:\\Program Files\\Good\\sync.exe", "")]));
        let said = why(plan(row("windows:persistence:scheduled_task__xml_", "partition_0\\System32_Tasks\\Updates\\Sync", "C:\\ProgramData\\p.exe"), &sys, &b()));
        assert!(said.contains("removed or changed since") && said.contains("sync.exe"), "what it runs now is said: {said}");
        // a row that only has the task's name for a command says nothing to compare
        let cache = "partition_0\\config\\SOFTWARE:Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\{1} (\\Updates\\Sync)";
        assert!(why(plan(row("windows:persistence:scheduled_task", cache, "\\Updates\\Sync"), &sys, &b())).contains("removed or changed since"));
    }

    #[test]
    fn a_task_windows_gives_no_xml_of_is_refused_since_it_could_not_be_put_back() {
        let sys = Fake::default().task("\\NoXml", "").task("\\Odd", "ERROR: The task XML is malformed.");
        for name in ["NoXml", "Odd"] {
            let source = format!("partition_0\\System32_Tasks\\{name}");
            let said = why(plan(row("windows:persistence:scheduled_task__xml_", &source, "p.exe"), &sys, &b()));
            assert!(said.contains("gives no XML") && said.contains("by hand"), "{said}");
        }
    }

    #[test]
    fn a_task_that_came_with_windows_is_planned_with_a_warning() {
        let sys = Fake::default().task("\\Microsoft\\Windows\\Defrag\\ScheduledDefrag", &xml(&[("%windir%\\system32\\defrag.exe", "-c -h -o")]));
        let p = plan(row("windows:persistence:scheduled_task__xml_", "partition_0\\System32_Tasks\\Microsoft\\Windows\\Defrag\\ScheduledDefrag", "%windir%\\system32\\defrag.exe -c -h -o"), &sys, &b()).unwrap();
        assert!(p.text().contains("What this does: Warning: this task is under \\Microsoft\\Windows\\") && p.text().contains("be sure it is the one to remove"), "{}", p.text());
        assert_eq!(p.steps.len(), 2, "warned of, and not refused");
    }

    #[test]
    fn the_name_of_a_task_is_what_follows_its_guid() {
        let sys = Fake::default().task("\\A (\\B)", &xml(&[("p.exe", "")]));
        let p = plan(row("windows:persistence:scheduled_task", "partition_0\\config\\SOFTWARE:Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\{70244735-7694-4238-9E33-CC84690935BB} (\\A (\\B))", "p.exe"), &sys, &b()).unwrap();
        assert_eq!(p.steps[1], Step::DeleteTask { name: "\\A (\\B)".into() });
        assert!(why(plan(row("windows:persistence:scheduled_task", "partition_0\\config\\SOFTWARE:Microsoft\\Elsewhere\\{1} (\\A)", "p.exe"), &sys, &b())).contains("does not name the task"));
    }

    #[test]
    fn a_service_someone_put_there_is_removed_with_its_key_copied_first() {
        let sys = Fake::default().service("WinUpdateSvc", "Windows Update Helper", "C:\\ProgramData\\w.exe", "0x10", "0x2");
        let p = plan(row("windows:persistence:windows_service", "partition_0\\config\\SYSTEM:Services\\WinUpdateSvc (Windows Update Helper)", "C:\\ProgramData\\w.exe"), &sys, &b()).unwrap();
        assert_eq!(
            p.steps,
            [
                Step::ExportKey { key: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinUpdateSvc".into(), file: b().join("service.reg") },
                Step::StopService { name: "WinUpdateSvc".into() },
                Step::DeleteService { name: "WinUpdateSvc".into() }
            ]
        );
        assert_eq!((p.name.as_str(), p.runs.as_str()), ("WinUpdateSvc", "C:\\ProgramData\\w.exe"));
        // a service with no display name is named by the row as it is
        let bare = Fake::default().key(&format!("{SERVICES}\\PSEXESVC"), &[("ImagePath", "%SystemRoot%\\PSEXESVC.exe"), ("Type", "0x10"), ("Start", "0x3")]);
        assert!(plan(row("windows:persistence:windows_service", "partition_0\\config\\SYSTEM:ControlSet001\\Services\\PSEXESVC", "%SystemRoot%\\PSEXESVC.exe"), &bare, &b()).is_ok(), "the Windows folder itself is not System32");
    }

    #[test]
    fn a_service_of_windows_itself_is_refused_whatever_the_row_says() {
        let sys = Fake::default()
            .service("RpcSs", "Remote Procedure Call (RPC)", "%SystemRoot%\\system32\\svchost.exe -k rpcss -p", "0x20", "0x2")
            .service("Spooler", "Print Spooler", "C:\\Windows\\System32\\spoolsv.exe", "0x110", "0x2")
            .service("Old", "Old", "\"C:\\Windows\\SysWOW64\\old.exe\" /s", "0x10", "0x3")
            .service("Hosted", "Hosted", "C:\\ProgramData\\host.exe", "0x10", "0x2")
            .key(&format!("{SERVICES}\\Hosted\\Parameters"), &[("ServiceDll", "%SystemRoot%\\System32\\hosted.dll")]);
        for (name, display, image) in [
            ("RpcSs", "Remote Procedure Call (RPC)", "%SystemRoot%\\system32\\svchost.exe -k rpcss -p"),
            ("Spooler", "Print Spooler", "C:\\Windows\\System32\\spoolsv.exe"),
            ("Old", "Old", "\"C:\\Windows\\SysWOW64\\old.exe\" /s"),
            ("Hosted", "Hosted", "C:\\ProgramData\\host.exe"),
        ] {
            let source = format!("partition_0\\config\\SYSTEM:Services\\{name} ({display})");
            let said = why(plan(row("windows:persistence:windows_service", &source, image), &sys, &b()));
            assert!(said.contains("a service of Windows itself") && said.contains("by hand if you are sure"), "{name}: {said}");
            // and the row cannot talk faramir into it: what the registry says now is what counts
            let lied = why(plan(row("windows:persistence:windows_service", &source, "C:\\ProgramData\\w.exe"), &sys, &b()));
            assert!(lied.contains("a service of Windows itself"), "{name}: {lied}");
        }
    }

    #[test]
    fn a_driver_and_what_starts_with_the_boot_are_refused_by_what_the_registry_says_now() {
        let sys = Fake::default()
            .service("amdgpio2", "@amdgpio2.inf,%GPIO.SvcDesc%;AMD GPIO Client Driver", "\\SystemRoot\\System32\\drivers\\amdgpio2.sys", "0x1", "0x3")
            .service("fsdrv", "fsdrv", "C:\\ProgramData\\fs.bin", "0x2", "0x2")
            .service("early", "early", "C:\\ProgramData\\early.exe", "0x10", "0x0")
            .service("named", "named", "C:\\ProgramData\\named.sys", "0x10", "0x2")
            .key(&format!("{SERVICES}\\typeless"), &[("ImagePath", "C:\\ProgramData\\t.exe"), ("Start", "0x2")]);
        let asked = |name: &str, display: &str, image: &str| {
            let source = format!("partition_0\\config\\SYSTEM:Services\\{name} ({display})");
            why(plan(row("windows:persistence:windows_service", &source, image), &sys, &b()))
        };
        assert!(asked("amdgpio2", "@amdgpio2.inf,%GPIO.SvcDesc%;AMD GPIO Client Driver", "\\SystemRoot\\System32\\drivers\\amdgpio2.sys").contains("will not remove drivers"));
        // the row says a program; the Type on the system says a driver
        assert!(asked("fsdrv", "fsdrv", "C:\\ProgramData\\fs.bin").contains("will not remove drivers"));
        assert!(asked("named", "named", "C:\\ProgramData\\named.sys").contains("will not remove drivers"));
        assert!(asked("early", "early", "C:\\ProgramData\\early.exe").contains("starts with the boot of Windows"));
        let source = "partition_0\\config\\SYSTEM:Services\\typeless";
        assert!(why(plan(row("windows:persistence:windows_service", source, "C:\\ProgramData\\t.exe"), &sys, &b())).contains("cannot tell it from a driver"));
    }

    #[test]
    fn a_note_after_the_name_of_a_service_never_reaches_another_service() {
        let sys = Fake::default().service("Spooler", "Print Spooler", "C:\\ProgramData\\s.exe", "0x10", "0x2").service("Odd (name)", "Odd", "C:\\ProgramData\\odd.exe", "0x10", "0x2").service("Odd", "name", "C:\\ProgramData\\other.exe", "0x10", "0x2");
        // `Spooler (x)` is not Spooler: no service has that name, and Spooler's display name is not `x`
        let said = why(plan(row("windows:persistence:windows_service", "partition_0\\config\\SYSTEM:Services\\Spooler (x)", "C:\\ProgramData\\s.exe"), &sys, &b()));
        assert!(said.contains("not there now") && said.contains("Spooler (x)"), "{said}");
        // with its own display name, it is
        let p = plan(row("windows:persistence:windows_service", "partition_0\\config\\SYSTEM:Services\\Spooler (Print Spooler)", "C:\\ProgramData\\s.exe"), &sys, &b()).unwrap();
        assert_eq!(p.steps[2], Step::DeleteService { name: "Spooler".into() });
        // and a service whose whole name is the text is that service, not the one of the shorter name
        let exact = plan(row("windows:persistence:windows_service", "partition_0\\config\\SYSTEM:Services\\Odd (name)", "C:\\ProgramData\\odd.exe"), &sys, &b()).unwrap();
        assert_eq!(exact.steps[2], Step::DeleteService { name: "Odd (name)".into() });
        // a display name with a path in it is still a note
        let noted = Fake::default().service("Svc", "@%SystemRoot%\\system32\\svc.dll,-100", "C:\\ProgramData\\svc.exe", "0x10", "0x2");
        assert!(plan(row("windows:persistence:windows_service", "partition_0\\config\\SYSTEM:Services\\Svc (@%SystemRoot%\\system32\\svc.dll,-100)", "C:\\ProgramData\\svc.exe"), &noted, &b()).is_ok());
    }

    #[test]
    fn a_service_whose_image_changed_since_is_not_removed() {
        let sys = Fake::default().service("WinUpdateSvc", "Helper", "C:\\Program Files\\Vendor\\real.exe", "0x10", "0x2");
        let said = why(plan(row("windows:persistence:windows_service", "partition_0\\config\\SYSTEM:Services\\WinUpdateSvc (Helper)", "C:\\ProgramData\\w.exe"), &sys, &b()));
        assert!(said.contains("removed or changed since") && said.contains("real.exe"), "{said}");
        assert!(why(plan(row("windows:persistence:windows_service", "partition_0\\config\\SYSTEM:Services\\Gone", "C:\\ProgramData\\w.exe"), &sys, &b())).contains("not there now"));
        assert!(why(plan(row("windows:persistence:windows_service", "partition_0\\config\\SOFTWARE:Services\\WinUpdateSvc", "c"), &sys, &b())).contains("does not name a service"));
    }

    #[test]
    fn a_class_is_compared_by_the_library_it_loads_now() {
        let clsid = "{11111111-2222-3333-4444-555555555555}";
        let handler = "HKLM\\SOFTWARE\\Classes\\Directory\\shellex\\ContextMenuHandlers\\Sync";
        let class = format!("HKLM\\SOFTWARE\\Classes\\CLSID\\{clsid}\\InprocServer32");
        let source = "partition_0\\config\\SOFTWARE:Classes\\Directory\\shellex\\ContextMenuHandlers\\Sync";
        let said = format!("Sync = {clsid} -> C:\\ProgramData\\o.dll");
        let sys = Fake::default().key(handler, &[(DEFAULT_VALUE, clsid)]).key(&class, &[(DEFAULT_VALUE, "C:\\ProgramData\\o.dll")]);
        let p = plan(row("windows:persistence:shell_extension___bho", source, &said), &sys, &b()).unwrap();
        assert_eq!(p.runs, "C:\\ProgramData\\o.dll");
        assert_eq!(p.steps[1], Step::DeleteKey { key: handler.into() }, "the handler goes, not the class");
        // the class loads another library now: it is not what the row was about
        let other = Fake::default().key(handler, &[(DEFAULT_VALUE, clsid)]).key(&class, &[(DEFAULT_VALUE, "C:\\Windows\\System32\\shell32.dll")]);
        assert!(why(plan(row("windows:persistence:shell_extension___bho", source, &said), &other, &b())).contains("removed or changed since"));
        // a value that is a class: ShellServiceObjectDelayLoad
        let ssodl = Fake::default().key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\ShellServiceObjectDelayLoad", &[("WebCheck", clsid)]).key(&class, &[(DEFAULT_VALUE, "C:\\ProgramData\\o.dll")]);
        let v = plan(row("windows:persistence:shellserviceobjectdelayload", "partition_0\\config\\SOFTWARE:Microsoft\\Windows\\CurrentVersion\\ShellServiceObjectDelayLoad\\WebCheck", &format!("{clsid} -> C:\\ProgramData\\o.dll")), &ssodl, &b()).unwrap();
        assert_eq!(v.steps[1], Step::DeleteValue { key: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\ShellServiceObjectDelayLoad".into(), value: "WebCheck".into() });
        // a key named by its class, with no value of its own, and no library the reading found
        let bho = format!("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects\\{clsid}");
        let named = Fake::default().key(&bho, &[]);
        let source = format!("partition_0\\config\\SOFTWARE:Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects\\{clsid}");
        assert!(plan(row("windows:persistence:shell_extension___bho", &source, clsid), &named, &b()).is_ok());
    }

    #[test]
    fn a_row_that_names_a_key_for_one_of_its_values_loses_that_value_alone() {
        let component = "HKLM\\SOFTWARE\\Microsoft\\Active Setup\\Installed Components\\{AAAAAAAA-0000-0000-0000-000000000001}";
        let sys = Fake::default().key(component, &[("StubPath", "C:\\ProgramData\\s.exe"), ("Version", "1,0")]);
        let source = "partition_0\\config\\SOFTWARE:Microsoft\\Active Setup\\Installed Components\\{AAAAAAAA-0000-0000-0000-000000000001}";
        let p = plan(row("windows:persistence:active_setup_stubpath", source, "C:\\ProgramData\\s.exe"), &sys, &b()).unwrap();
        assert_eq!(p.steps, [Step::ExportKey { key: component.into(), file: b().join("key.reg") }, Step::DeleteValue { key: component.into(), value: "StubPath".into() }]);
        assert!(why(plan(row("windows:persistence:active_setup_stubpath", source, "C:\\ProgramData\\other.exe"), &sys, &b())).contains("removed or changed since"));
        // an applied shim is a value whose name is all there is to it
        let custom = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Custom\\notepad.exe";
        let shim = Fake::default().key(custom, &[("{1}.sdb", "0x1dc5a3b2c4d5e6f")]);
        let s = plan(row("windows:persistence:application_shim_database", "partition_0\\config\\SOFTWARE:Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Custom\\notepad.exe\\{1}.sdb", "notepad.exe [shimmed by {1}.sdb]"), &shim, &b()).unwrap();
        assert_eq!(s.steps[1], Step::DeleteValue { key: custom.into(), value: "{1}.sdb".into() });
    }

    #[test]
    fn a_logon_script_of_a_user_is_found_in_their_environment() {
        let sys = Fake::default().ana().key("HKU\\S-1-5-21-1-2-3-1001\\Environment", &[("TEMP", "%USERPROFILE%\\Temp"), ("UserInitMprLogonScript", "C:\\Users\\Public\\l.bat")]);
        let p = plan(row("windows:persistence:user_init_mpr_logon_script", "partition_0\\Users\\ana_NTUSER.DAT:UserInitMprLogonScript C:\\Users\\Public\\l.bat", "C:\\Users\\Public\\l.bat"), &sys, &b()).unwrap();
        let key = "HKU\\S-1-5-21-1-2-3-1001\\Environment".to_string();
        assert_eq!(p.steps, [Step::ExportKey { key: key.clone(), file: b().join("key.reg") }, Step::DeleteValue { key, value: "UserInitMprLogonScript".into() }]);
        let other = row("windows:persistence:user_init_mpr_logon_script", "partition_0\\Users\\ana_NTUSER.DAT:UserInitMprLogonScript C:\\x.bat", "C:\\x.bat");
        assert!(why(plan(other, &sys, &b())).contains("removed or changed since"));
    }

    #[test]
    fn the_unnamed_value_of_a_key_is_deleted_as_reg_names_it() {
        let perf = "HKU\\S-1-5-21-1-2-3-1001\\SOFTWARE\\Microsoft\\Office test\\Special\\Perf";
        let sys = Fake::default().ana().key(perf, &[(DEFAULT_VALUE, "C:\\Users\\Public\\o.dll")]);
        let p = plan(row("windows:persistence:office_test_dll", "partition_0\\Users\\ana_NTUSER.DAT:SOFTWARE\\Microsoft\\Office test\\Special\\Perf\\(Default)", "C:\\Users\\Public\\o.dll"), &sys, &b()).unwrap();
        assert_eq!(p.steps[1], Step::DeleteValue { key: perf.into(), value: DEFAULT_VALUE.into() });
        assert_eq!(p.steps[1].command_line(), format!("reg delete \"{perf}\" /ve /f /reg:64"));
    }

    // ─── the configuration of IIS ───────────────────────────────────────────

    const APPHOST: &str = r"C:\Windows\System32\inetsrv\config\applicationHost.config";
    const APPHOST_ROW: &str = r"partition_0\Windows\System32\inetsrv\config\applicationHost.config";

    /// A configuration of the server: two sites (one outside inetpub, with an
    /// application and a virtual directory), a native module switched on for
    /// the server and for one site, and entries inside a `location`.
    fn apphost() -> String {
        r#"<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/"><virtualDirectory path="/" physicalPath="%SystemDrive%\inetpub\wwwroot" /></application>
      </site>
      <site name="Portal" id="2">
        <application path="/"><virtualDirectory path="/" physicalPath="D:\Sites\Portal" /></application>
        <application path="/shop">
          <virtualDirectory path="/" physicalPath="C:\Sites\Shop" />
          <virtualDirectory path="/img" physicalPath="C:\Sites\Images" />
        </application>
      </site>
    </sites>
  </system.applicationHost>
  <system.webServer>
    <globalModules>
      <add name="StaticFileModule" image="%windir%\System32\inetsrv\static.dll" />
      <add name="CacheHelper" image="C:\ProgramData\cache\helper.dll" />
    </globalModules>
    <modules>
      <add name="StaticFileModule" lockItem="true" />
      <add name="CacheHelper" />
    </modules>
    <handlers>
      <add name="Uploader" path="*.upl" verb="*" type="Portal.Uploader, Portal" />
    </handlers>
  </system.webServer>
  <location path="Portal/shop">
    <system.webServer>
      <modules><add name="CacheHelper" /><add name="Audit" type="Shop.Audit, Shop" /></modules>
      <handlers><add name="Export" path="export.axd" verb="GET" type="Shop.Export, Shop" /></handlers>
    </system.webServer>
    <system.web><machineKey validationKey="0123456789ABCDEF0123456789ABCDEF" decryptionKey="AutoGenerate" validation="SHA1" /></system.web>
  </location>
</configuration>"#
            .to_string()
    }

    fn site_config() -> String {
        r#"<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.web>
    <machineKey validationKey="0123456789ABCDEF0123456789ABCDEF" decryptionKey="FEDCBA9876543210" validation="SHA1" decryption="AES" />
    <httpHandlers><add path="*.old" verb="GET,POST" type="Legacy.Handler, Legacy" /></httpHandlers>
  </system.web>
  <system.webServer>
    <handlers><add name="Thumb" path="*.png" verb="*" type="System.Web.UI.PageHandlerFactory" /></handlers>
    <modules><add name="Tracker" type="Shop.Tracker, Shop" /></modules>
  </system.webServer>
  <location path="admin">
    <system.webServer><handlers><add name="Panel" path="panel.axd" verb="*" type="Shop.Panel, Shop" /></handlers></system.webServer>
  </location>
</configuration>"#
            .to_string()
    }

    fn iis() -> Fake {
        Fake::default().text(APPHOST, &apphost()).text(r"C:\Sites\Shop\web.config", &site_config()).text(r"C:\Sites\Shop\reports\web.config", &site_config()).text(r"C:\inetpub\wwwroot\web.config", &site_config())
    }

    /// The steps of a plan after the copy of the file, as the commands they are.
    fn tool(p: &Plan, file: &str) -> Vec<String> {
        assert_eq!(p.steps[0], Step::CopyFile { from: PathBuf::from(file), to: b().join(folder_and_name(Path::new(file)).1) }, "the whole file is copied first");
        p.steps[1..].iter().map(|s| s.command_line().replace(r"%windir%\system32\inetsrv\appcmd.exe ", "")).collect()
    }

    #[test]
    fn a_handler_of_a_site_outside_inetpub_is_taken_out_by_the_tool_of_iis_with_the_file_copied_first() {
        let sys = iis();
        let p = plan(row("windows:persistence:iis_handler", r"partition_0\Sites\Shop\web.config:handlers\Thumb [path *.png, verb *]", "*.png -> System.Web.UI.PageHandlerFactory"), &sys, &b()).unwrap();
        assert_eq!(tool(&p, r"C:\Sites\Shop\web.config"), [r#"set config Portal/shop -section:system.webServer/handlers "/-[name='Thumb']""#]);
        assert_eq!(p.name, "Thumb");
        assert_eq!(p.undo, format!("copy /y \"{}\" \"C:\\Sites\\Shop\\web.config\"", b().join("web.config").display()));
        assert!(p.text().contains("(a copy, before anything is removed)") && p.effect.contains("no longer answers"), "{}", p.text());
        // the site of inetpub, whose folder the configuration writes with a variable
        let p = plan(row("windows:persistence:iis_handler", r"partition_0\inetpub\wwwroot\web.config:handlers\Thumb [path *.png, verb *]", "*.png -> System.Web.UI.PageHandlerFactory"), &sys, &b()).unwrap();
        assert_eq!(tool(&p, r"C:\inetpub\wwwroot\web.config"), [r#"set config "Default Web Site/" -section:system.webServer/handlers "/-[name='Thumb']""#]);
        // a folder below the one that is served is a path of the site
        let p = plan(row("windows:persistence:iis_handler", r"partition_0\Sites\Shop\reports\web.config:handlers\Thumb [path *.png, verb *]", "*.png -> System.Web.UI.PageHandlerFactory"), &sys, &b()).unwrap();
        assert_eq!(tool(&p, r"C:\Sites\Shop\reports\web.config"), [r#"set config Portal/shop/reports -section:system.webServer/handlers "/-[name='Thumb']""#]);
    }

    #[test]
    fn an_entry_inside_a_location_is_written_where_its_file_is() {
        let sys = iis();
        // of a web.config: the path is the site's plus the location's, and the file is the site's
        let p = plan(row("windows:persistence:iis_handler", r"partition_0\Sites\Shop\web.config:handlers\Panel [path panel.axd, verb *, location admin]", "panel.axd -> Shop.Panel, Shop"), &sys, &b()).unwrap();
        assert_eq!(tool(&p, r"C:\Sites\Shop\web.config"), [r#"set config Portal/shop/admin -section:system.webServer/handlers "/-[name='Panel']" /commit:Portal/shop"#]);
        // of the configuration of the server
        let p = plan(row("windows:persistence:iis_handler", &format!(r"{APPHOST_ROW}:handlers\Export [path export.axd, verb GET, location Portal/shop]"), "export.axd -> Shop.Export, Shop"), &sys, &b()).unwrap();
        assert_eq!(tool(&p, APPHOST), [r#"set config Portal/shop -section:system.webServer/handlers "/-[name='Export']" /commit:apphost"#]);
        let p = plan(row("windows:persistence:iis_handler", &format!(r"{APPHOST_ROW}:handlers\Uploader [path *.upl, verb *]"), "*.upl -> Portal.Uploader, Portal"), &sys, &b()).unwrap();
        assert_eq!(tool(&p, APPHOST), [r#"set config -section:system.webServer/handlers "/-[name='Uploader']" /commit:apphost"#]);
    }

    #[test]
    fn a_handler_of_the_classic_pipeline_is_named_by_its_path_and_its_verb() {
        let p = plan(row("windows:persistence:iis_handler", r"partition_0\Sites\Shop\web.config:httpHandlers\*.old [path *.old, verb GET,POST]", "*.old -> Legacy.Handler, Legacy"), &iis(), &b());
        // (a verb list has a comma, which is what separates the attributes for the tool)
        assert!(why(p).contains("does not pass to the tool of IIS"));
        let one = Fake::default().text(APPHOST, &apphost()).text(r"C:\Sites\Shop\web.config", &site_config().replace("GET,POST", "GET"));
        let p = plan(row("windows:persistence:iis_handler", r"partition_0\Sites\Shop\web.config:httpHandlers\*.old [path *.old, verb GET]", "*.old -> Legacy.Handler, Legacy"), &one, &b()).unwrap();
        assert_eq!(tool(&p, r"C:\Sites\Shop\web.config"), [r#"set config Portal/shop -section:system.web/httpHandlers "/-[path='*.old',verb='GET']""#]);
    }

    #[test]
    fn a_module_goes_out_of_every_list_that_names_it_before_it_goes_out_of_the_server() {
        let sys = iis();
        let p = plan(row("windows:persistence:iis_module", &format!(r"{APPHOST_ROW}:globalModules\CacheHelper"), r"C:\ProgramData\cache\helper.dll"), &sys, &b()).unwrap();
        assert_eq!(
            tool(&p, APPHOST),
            [
                r#"set config -section:system.webServer/modules "/-[name='CacheHelper']" /commit:apphost"#,
                r#"set config Portal/shop -section:system.webServer/modules "/-[name='CacheHelper']" /commit:apphost"#,
                r#"set config -section:system.webServer/globalModules "/-[name='CacheHelper']" /commit:apphost"#,
            ],
            "a list that names a module that is not installed stops the site"
        );
        // a managed module: one entry, where it is declared
        let p = plan(row("windows:persistence:iis_module", &format!(r"{APPHOST_ROW}:modules\Audit (location Portal/shop)"), "Shop.Audit, Shop"), &sys, &b()).unwrap();
        assert_eq!(tool(&p, APPHOST), [r#"set config Portal/shop -section:system.webServer/modules "/-[name='Audit']" /commit:apphost"#]);
        let p = plan(row("windows:persistence:iis_module", r"partition_0\Sites\Shop\web.config:modules\Tracker", "Shop.Tracker, Shop"), &sys, &b()).unwrap();
        assert_eq!(tool(&p, r"C:\Sites\Shop\web.config"), [r#"set config Portal/shop -section:system.webServer/modules "/-[name='Tracker']""#]);
    }

    #[test]
    fn the_keys_of_asp_net_are_cleared_and_the_plan_says_what_that_does() {
        let sys = iis();
        let said = "machineKey: validationKey set by hand (32 characters), decryptionKey set by hand (16 characters), validation SHA1, decryption AES";
        let p = plan(row("windows:persistence:iis_machine_key", r"partition_0\Sites\Shop\web.config:machineKey", said), &sys, &b()).unwrap();
        assert_eq!(tool(&p, r"C:\Sites\Shop\web.config"), ["clear config Portal/shop -section:system.web/machineKey"]);
        assert!(p.effect.contains("sign in again") && p.effect.contains("farm"), "{}", p.effect);
        assert!(!p.text().contains("0123456789ABCDEF"), "the keys are never written in a plan");
        let inside = "machineKey: validationKey set by hand (32 characters), decryptionKey generated by ASP.NET, validation SHA1";
        let p = plan(row("windows:persistence:iis_machine_key", &format!(r"{APPHOST_ROW}:machineKey (location Portal/shop)"), inside), &sys, &b()).unwrap();
        assert_eq!(tool(&p, APPHOST), ["clear config Portal/shop -section:system.web/machineKey /commit:apphost"]);
    }

    #[test]
    fn an_entry_of_iis_that_is_gone_changed_or_not_of_a_site_is_refused() {
        let sys = iis();
        let handler = |source: &str, runs: &str| plan(row("windows:persistence:iis_handler", source, runs), &sys, &b());
        assert!(why(handler(r"partition_0\Sites\Shop\web.config:handlers\Ghost [path *.x, verb *]", "*.x -> A.B")).contains("not there now"));
        assert!(why(handler(r"partition_0\Sites\Shop\web.config:handlers\Thumb [path *.png, verb *]", "*.png -> Some.Other, Thing")).contains("does not run what the row says now"));
        assert!(why(handler(r"partition_0\Sites\Gone\web.config:handlers\Thumb [path *.png, verb *]", "*.png -> System.Web.UI.PageHandlerFactory")).contains("not there now"));
        // a copy of the history, the configuration of the Framework, a file that is no configuration of a site
        let old = r"partition_0\inetpub\history\CFGHISTORY_0000000004\applicationHost.config:removed by 2026-12-12 23:44:11: handlers\Thumb [path *.png, verb *]";
        assert!(why(handler(old, "*.png -> System.Web.UI.PageHandlerFactory")).contains("removed already"));
        let framework = r"partition_0\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config:httpHandlers\trace.axd [path trace.axd, verb *]";
        assert!(why(handler(framework, "trace.axd -> System.Web.Handlers.TraceHandler")).contains(".NET Framework"));
        assert!(why(handler(r"partition_0\Sites\Shop\other.config:handlers\Thumb [path *.png, verb *]", "x")).contains("not the configuration of the server nor the web.config of a site"));
        assert!(why(handler(r"partition_0\Sites\..\Windows\web.config:handlers\Thumb [path *.png, verb *]", "x")).contains("does not name a configuration file"));
        // a web.config in a folder no site is served from configures nothing
        let stray = Fake::default().text(APPHOST, &apphost()).text(r"C:\Temp\web.config", &site_config());
        let p = plan(row("windows:persistence:iis_handler", r"partition_0\Temp\web.config:handlers\Thumb [path *.png, verb *]", "*.png -> System.Web.UI.PageHandlerFactory"), &stray, &b());
        assert!(why(p).contains("no site of IIS is served from"));
    }

    #[test]
    fn a_name_that_would_say_something_else_to_the_tool_of_iis_is_refused() {
        let odd = site_config().replace("name=\"Thumb\"", "name=\"Th'] /+[name='x\"");
        let sys = Fake::default().text(APPHOST, &apphost()).text(r"C:\Sites\Shop\web.config", &odd);
        let p = plan(row("windows:persistence:iis_handler", r"partition_0\Sites\Shop\web.config:handlers\Th'] /+[name='x [path *.png, verb *]", "*.png -> System.Web.UI.PageHandlerFactory"), &sys, &b());
        assert!(why(p).contains("does not pass to the tool of IIS"));
    }

    #[test]
    fn a_path_of_the_machine_is_split_as_windows_splits_it() {
        let split = |p: &str| {
            let (folder, name) = folder_and_name(Path::new(p));
            (folder.to_string_lossy().to_string(), name)
        };
        assert_eq!(split(r"C:\Sites\Shop\web.config"), (r"C:\Sites\Shop".to_string(), "web.config".to_string()));
        assert_eq!(split(r"C:\Sites/Shop/web.config"), (r"C:\Sites/Shop".to_string(), "web.config".to_string()));
        assert_eq!(split(r"C:\Sites\Shop\"), (r"C:\Sites".to_string(), "Shop".to_string()), "a separator at the end names nothing");
        assert_eq!(split(r"C:\web.config"), (r"C:\".to_string(), "web.config".to_string()), "the folder of a file at the top of a drive is its root");
        assert_eq!(split("web.config"), (String::new(), "web.config".to_string()));
        // where `std::path` splits the paths of Windows, it says the same
        #[cfg(windows)]
        for p in [r"C:\Sites\Shop\web.config", r"C:\Sites/Shop/web.config", r"C:\Sites\Shop\", r"C:\web.config", r"C:\Users\ana\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\u.lnk", r"C:\Windows\System32\inetsrv\config\applicationHost.config"] {
            let (folder, name) = folder_and_name(Path::new(p));
            assert_eq!(Some(std::ffi::OsStr::new(&name)), Path::new(p).file_name(), "{p}");
            assert_eq!(Some(folder.as_path()), Path::new(p).parent(), "{p}");
        }
    }

    #[test]
    fn the_tool_of_iis_never_writes_a_file_that_was_not_copied() {
        let change = Step::IisConfig { file: PathBuf::from(APPHOST), args: vec!["set".into(), "config".into()] };
        assert!(guard(std::slice::from_ref(&change)).is_err());
        let other = Step::CopyFile { from: PathBuf::from(r"C:\Sites\Shop\web.config"), to: b().join("web.config") };
        assert!(guard(&[other, change.clone()]).is_err(), "the copy of another file is not a copy of this one");
        let copy = Step::CopyFile { from: PathBuf::from(APPHOST), to: b().join("applicationHost.config") };
        assert!(guard(&[copy, change.clone()]).is_ok());
        assert!(change.changes());
    }

    #[test]
    fn a_startup_file_is_moved_to_the_copies() {
        let mut sys = Fake::default();
        let file = PathBuf::from("C:\\Users\\ana\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\u.lnk");
        sys.files.insert(file.clone());
        let p = plan(row("windows:persistence:startup_folder", "partition_0\\Users\\ana\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\u.lnk", "u"), &sys, &b()).unwrap();
        assert_eq!(p.steps, [Step::MoveFile { from: file, to: b().join("u.lnk") }]);
        let elsewhere = row("windows:persistence:startup_folder", "partition_0\\Users\\ana\\Documents\\u.lnk", "u");
        assert!(why(plan(elsewhere, &sys, &b())).contains("not a file of a Startup folder"));
        let gone = row("windows:persistence:startup_folder", "partition_0\\Users\\ana\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\gone.lnk", "u");
        assert!(why(plan(gone, &sys, &b())).contains("not there now"));
    }

    #[test]
    fn what_could_stop_windows_from_starting_and_what_is_not_there_is_refused() {
        let sys = Fake::default();
        for slug in ["winlogon_userinit_property", "winlogon_shell_property", "boot_execute", "lsa_packages", "appinit_dlls", "servicedll_hijacking", "network_provider_dll", "credential_provider", "file_association_hijack", "group_policy_extension_dll"] {
            let artifact = format!("windows:persistence:{slug}");
            assert!(!removable(&artifact), "{slug}");
            assert!(why(plan(row(&artifact, "partition_0\\config\\SOFTWARE:x", "c"), &sys, &b())).contains("stop Windows from starting"), "{slug}");
        }
        // what would do no harm and is not removed yet says so, and not that Windows is at risk
        let said = why(plan(row("windows:persistence:browser_extension", "partition_0\\Users\\ana\\x", "c"), &sys, &b()));
        assert!(said.contains("cannot remove a browser extension yet") && !said.contains("stop Windows"), "{said}");
        for artifact in ["windows:persistence:deleted:windows_service", "windows:persistence:logged:windows_service", "windows:persistence:carved:registry_run_key", "linux:cron:user_spool"] {
            assert!(!removable(artifact), "{artifact}");
            assert!(why(plan(row(artifact, "x", "c"), &sys, &b())).contains("nothing to remove"), "{artifact}");
        }
        // every kind faramir knows how to remove is offered: what keeps it safe is the plan
        for slug in ["registry_run_key", "registry_runonce_key", "policies_explorer_run_key", "startup_folder", "scheduled_task", "scheduled_task__xml_", "windows_service"].into_iter().chain(REGISTRY_KINDS) {
            assert!(removable(&format!("windows:persistence:{slug}")), "{slug}");
        }
    }

    #[test]
    fn a_plan_names_the_entry_and_its_copies_go_to_a_folder_with_a_plain_name() {
        let sys = Fake::default().key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers\\   Sync", &[(DEFAULT_VALUE, "o.dll")]);
        let p = plan(row("windows:persistence:shell_extension___bho", "partition_0\\config\\SOFTWARE:Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers\\   Sync", "o.dll"), &sys, &b()).unwrap();
        assert_eq!((p.name.as_str(), p.runs.as_str()), ("Sync", "o.dll"), "the name is shown without the spaces that sort it first");
        assert!(p.place.ends_with("\\   Sync"), "and removed by its real name");
        let folder = backup_folder("shell_extension___bho");
        assert!(folder.file_name().unwrap().to_string_lossy().contains("-shell-extension-bho") && !folder.exists(), "{}", folder.display());
    }

    #[test]
    fn nothing_with_a_quote_reaches_a_command() {
        let sys = Fake::default().key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", &[("a\"b", "x.exe")]);
        assert!(why(plan(row("windows:persistence:registry_run_key", "partition_0\\config\\SOFTWARE", "x.exe"), &sys, &b())).contains("by hand"));
        let quoted = Fake::default().service("a\"b", "d", "C:\\ProgramData\\q.exe", "0x10", "0x2");
        assert!(plan(row("windows:persistence:windows_service", "partition_0\\config\\SYSTEM:Services\\a\"b", "C:\\ProgramData\\q.exe"), &quoted, &b()).is_err());
    }

    #[test]
    fn what_reg_prints_is_read() {
        let printed = "\r\nHKEY_CURRENT_USER\\Software\\X\r\n    (Default)    REG_SZ    d\r\n    My App    REG_EXPAND_SZ    \"%ProgramFiles%\\a b\\c.exe\" /x    y\r\n    Empty    REG_SZ    \r\n\r\nHKEY_CURRENT_USER\\Software\\X\\Sub\r\n    Other    REG_SZ    no\r\n";
        assert_eq!(
            parse_values(printed),
            [("(Default)".to_string(), "d".to_string()), ("My App".to_string(), "\"%ProgramFiles%\\a b\\c.exe\" /x    y".to_string()), ("Empty".to_string(), String::new())]
        );
        // with `/s`, the values of the keys under it too
        let tree = parse_tree_values(printed);
        assert_eq!(tree.len(), 4);
        assert_eq!(tree[3], ("Other".to_string(), "no".to_string()));
        let profiles = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-18\r\n    ProfileImagePath    REG_EXPAND_SZ    %systemroot%\\system32\\config\\systemprofile\r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1-2-3-1001\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\ana\r\n";
        assert_eq!(parse_profiles(profiles)[1], ("S-1-5-21-1-2-3-1001".to_string(), "C:\\Users\\ana".to_string()));
        assert_eq!((number("0x10"), number("2"), number("0x110"), number("x")), (Some(16), Some(2), Some(272), None));
    }

    #[test]
    fn the_actions_of_a_task_are_read_from_its_xml() {
        let text = xml(&[("\"C:\\Program Files\\a b\\c.exe\"", "/x &quot;y&quot; &amp;&amp; z"), ("powershell.exe", "")]);
        assert_eq!(task_actions(&text), ["\"C:\\Program Files\\a b\\c.exe\" /x \"y\" && z".to_string(), "powershell.exe".to_string()]);
        // a task that runs a class has no command, and `ExecutionTimeLimit` is not an action
        assert!(task_actions("<Task><Settings><ExecutionTimeLimit>PT1H</ExecutionTimeLimit></Settings><Actions><ComHandler><ClassId>{1}</ClassId></ComHandler></Actions></Task>").is_empty());
        assert_eq!(task_actions("<Task><Actions><Exec id=\"a\"><Command>x.exe</Command></Exec></Actions></Task>"), ["x.exe".to_string()]);
        assert!(task_actions("<Exec><Command>cut off").is_empty());
    }

    #[test]
    fn a_folder_of_windows_is_told_however_the_image_names_it() {
        let sys = Fake::default();
        for image in ["C:\\Windows\\System32\\spoolsv.exe", "\"c:\\windows\\system32\\x.exe\" -k", "%SystemRoot%\\System32\\svc.exe", "%windir%\\SysWOW64\\a.exe", "\\SystemRoot\\System32\\drivers\\d.sys", "\\??\\C:\\Windows\\system32\\e.exe", "system32\\DRIVERS\\f.sys"] {
            assert!(in_system_folder(image, &sys), "{image}");
        }
        for image in ["C:\\ProgramData\\w.exe", "C:\\Windows\\PSEXESVC.exe", "%SystemRoot%\\Temp\\t.exe", "C:\\Windows.old\\System32\\x.exe", "D:\\System32\\x.exe", ""] {
            assert!(!in_system_folder(image, &sys), "{image}");
        }
    }

    /// A scheduled task made for the test (it runs `cmd /c exit`, once, at
    /// an hour already gone) is found by the plan and removed by it. By hand, since it makes a
    /// task on the machine: `cargo test --release --lib remove -- --ignored`.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn by_hand_a_task_made_for_the_test_is_removed() {
        let name = format!("faramir-test-{}", std::process::id());
        let full = format!("\\{name}");
        let made = sys::run("schtasks.exe", &["/create", "/tn", &full, "/tr", "cmd /c exit", "/sc", "once", "/st", "00:00", "/f"]).unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let seen = Windows.task_xml(&full).unwrap_or_default();
        println!("{seen}");
        let dir = std::env::temp_dir().join(&name);
        let _ = std::fs::remove_dir_all(&dir);
        let source = format!("partition_0\\System32_Tasks\\{name}");
        let planned = plan(Row { artifact: "windows:persistence:scheduled_task__xml_", source: &source, command: "cmd /c exit" }, &Windows, &dir);
        let done = planned.as_ref().map_err(|e| e.to_string()).and_then(|p| {
            println!("{}", p.text());
            carry_out(p).map_err(|e| e.to_string())
        });
        let copied = dir.join("task.xml").is_file();
        let still = Windows.task_xml(&full).is_some();
        // the copy puts it back
        let back = copied && !still && sys::run("schtasks.exe", &["/create", "/tn", &full, "/xml", &dir.join("task.xml").to_string_lossy()]).map(|o| o.status.success()).unwrap_or(false);
        let _ = sys::run("schtasks.exe", &["/delete", "/tn", &full, "/f"]);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(done.is_ok() && copied && !still && back, "done {done:?}, copied {copied}, still there {still}, put back {back}");
    }

    /// The real thing, on a key and a file made for the test (never an
    /// autostart location): the copy is made, the value goes, the rest stays,
    /// and the copy puts it back.
    #[cfg(windows)]
    #[test]
    fn a_plan_is_carried_out_on_a_scratch_key_and_file() {
        let tag = format!("faramir-test-{}", std::process::id());
        let key = format!("HKCU\\Software\\{tag}");
        let dir = std::env::temp_dir().join(&tag);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let add = |name: &str, data: &str| assert!(sys::run("reg.exe", &["add", &key, "/v", name, "/t", "REG_SZ", "/d", data, "/f"]).unwrap().status.success());
        add("Keep me", "k.exe");
        add("Remove me", "r.exe");
        assert!(sys::run("reg.exe", &["add", &format!("{key}\\Sub"), "/ve", "/t", "REG_SZ", "/d", "below.dll", "/f"]).unwrap().status.success());
        let file = dir.join("u.lnk");
        std::fs::write(&file, b"x").unwrap();
        let backup = dir.join("backup");
        let plan = Plan {
            name: "test".into(),
            runs: String::new(),
            effect: String::new(),
            restore: String::new(),
            what: "a test".into(),
            place: key.clone(),
            steps: vec![Step::ExportKey { key: key.clone(), file: backup.join("key.reg") }, Step::DeleteValue { key: key.clone(), value: "Remove me".into() }, Step::MoveFile { from: file.clone(), to: backup.join("u.lnk") }],
            undo: String::new(),
            backup: backup.clone(),
        };
        assert_eq!(Windows.values(&key).len(), 2);
        // what the comparisons read: the unnamed value of a key, and the values under a key
        assert_eq!(Windows.default_value(&format!("{key}\\Sub")).as_deref(), Some("below.dll"));
        assert!(Windows.tree_values(&key).iter().any(|(_, d)| d == "below.dll") && Windows.tree_values(&key).len() == 3, "{:?}", Windows.tree_values(&key));
        let done = carry_out(&plan).unwrap();
        assert_eq!(done.len(), 3);
        assert_eq!(Windows.values(&key), [("Keep me".to_string(), "k.exe".to_string())]);
        assert!(Windows.key_exists(&key) && !Windows.value_exists(&key, "Remove me") && Windows.value_exists(&key, "Keep me"));
        assert!(!file.exists() && backup.join("u.lnk").is_file() && backup.join("what-was-removed.txt").is_file());
        let record = std::fs::read_to_string(backup.join("what-was-removed.txt")).unwrap();
        assert_eq!(record.matches("\n  done    ").count(), 3, "every step done is written beside the copies: {record}");
        // the copy puts it back
        assert!(sys::run("reg.exe", &["import", &backup.join("key.reg").to_string_lossy()]).unwrap().status.success());
        assert!(Windows.value_exists(&key, "Remove me"));
        // the copies of one removal are never written over by another
        let again = carry_out(&plan).unwrap_err();
        assert_eq!(again.code(), "ERR_LIVE_REMOVE_FAILED");
        assert!(again.to_string().contains("Nothing was removed") && Windows.value_exists(&key, "Remove me"), "{again}");
        // a step that fails stops the plan and says so
        let second = dir.join("backup-2");
        let bad = Plan {
            steps: vec![Step::ExportKey { key: key.clone(), file: second.join("key.reg") }, Step::DeleteValue { key: key.clone(), value: "Not there".into() }, Step::DeleteValue { key: key.clone(), value: "Keep me".into() }],
            backup: second.clone(),
            ..plan.clone()
        };
        let e = carry_out(&bad).unwrap_err();
        assert_eq!(e.code(), "ERR_LIVE_REMOVE_FAILED");
        assert!(e.to_string().contains("Nothing was removed") && Windows.value_exists(&key, "Keep me"), "{e}");
        assert!(std::fs::read_to_string(second.join("what-was-removed.txt")).unwrap().contains("  FAILED  reg delete"));
        // and a plan that would delete with no copy before it is not begun
        let third = dir.join("backup-3");
        let bare = Plan { steps: vec![Step::DeleteValue { key: key.clone(), value: "Keep me".into() }], backup: third.clone(), ..plan.clone() };
        assert_eq!(carry_out(&bare).unwrap_err().code(), "ERR_LIVE_REMOVE_REFUSED");
        assert!(Windows.value_exists(&key, "Keep me") && !third.exists());
        assert!(sys::run("reg.exe", &["delete", &key, "/f"]).unwrap().status.success());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
