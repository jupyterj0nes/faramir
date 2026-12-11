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
//! Three rules keep it safe:
//! - the entry is looked for on the system as it is **now**; if it is not
//!   found exactly once, nothing is planned;
//! - only kinds whose removal cannot leave Windows unable to start or to log
//!   on are removed (a Run value, a task, a service that is not a driver…);
//!   for the rest faramir says where the entry is and leaves it to a person;
//! - whatever is removed is copied first, and the plan says how to put it back.
//!
//! Every program run is Windows' own, by full path under the system folder.

use crate::errors::FaramirError;
use crate::windows::techniques::{KeyRoot, Root, POLICIES_RUN_ROOTS, RUNONCE_ROOTS, RUN_ROOTS};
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

/// One thing done to the system, or one copy made before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A key and all under it, exported to a `.reg` file (a double click puts it back).
    ExportKey { key: String, file: PathBuf },
    DeleteValue { key: String, value: String },
    DeleteKey { key: String },
    CopyFile { from: PathBuf, to: PathBuf },
    /// The file is moved into the backup folder: it is gone from where it ran.
    MoveFile { from: PathBuf, to: PathBuf },
    DeleteTask { name: String },
    /// Stopped if it is running; a service that was not running is no failure.
    StopService { name: String },
    DeleteService { name: String },
}

fn q(s: &str) -> String {
    format!("\"{s}\"")
}

impl Step {
    /// Does this step change the system (and not only copy out of it)?
    pub fn changes(&self) -> bool {
        !matches!(self, Step::ExportKey { .. } | Step::CopyFile { .. })
    }

    /// The step as the command an administrator would type.
    pub fn command_line(&self) -> String {
        match self {
            Step::ExportKey { key, file } => format!("reg export {} {} /y /reg:64", q(key), q(&file.to_string_lossy())),
            Step::DeleteValue { key, value } => format!("reg delete {} /v {} /f /reg:64", q(key), q(value)),
            Step::DeleteKey { key } => format!("reg delete {} /f /reg:64", q(key)),
            Step::CopyFile { from, to } => format!("copy {} {}", q(&from.to_string_lossy()), q(&to.to_string_lossy())),
            Step::MoveFile { from, to } => format!("move {} {}", q(&from.to_string_lossy()), q(&to.to_string_lossy())),
            Step::DeleteTask { name } => format!("schtasks /delete /tn {} /f", q(name)),
            Step::StopService { name } => format!("sc stop {}", q(name)),
            Step::DeleteService { name } => format!("sc delete {}", q(name)),
        }
    }
}

/// What would be done to remove one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The entry by its name alone: the value, the key, the task, the file.
    pub name: String,
    /// What it runs.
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
    /// The profiles of the machine: (SID, folder of the profile).
    fn profiles(&self) -> Vec<(String, String)>;
    fn file_exists(&self, path: &Path) -> bool;
    fn task_exists(&self, name: &str) -> bool;
    fn service_exists(&self, name: &str) -> bool;
    /// `C:`
    fn drive(&self) -> String;
    /// `C:\Windows`
    fn windows(&self) -> PathBuf;
}

/// How faramir removes a kind of entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A value among the values of an autostart key, found by what it runs.
    RunValue(&'static [KeyRoot]),
    /// The key or the value the row names.
    Registry,
    StartupFile,
    Task,
    Service,
}

/// Kinds faramir does not remove yet, and whose removal would not harm Windows.
const HARMLESS_BUT_NOT_YET: [&str; 8] = ["iis_module", "browser_extension", "bits_job", "wmi_event_subscription", "office_add-in", "outlook_home_page_or_macro", "powershell_profile_script", "windows_terminal_startonuserlogin"];

fn kind_of(slug: &str) -> Option<Kind> {
    Some(match slug {
        "registry_run_key" => Kind::RunValue(RUN_ROOTS),
        "registry_runonce_key" => Kind::RunValue(RUNONCE_ROOTS),
        "policies_explorer_run_key" => Kind::RunValue(POLICIES_RUN_ROOTS),
        "startup_folder" => Kind::StartupFile,
        "scheduled_task" | "scheduled_task__xml_" => Kind::Task,
        "windows_service" => Kind::Service,
        "app_paths" | "active_setup_stubpath" | "com_object_hijacking" | "com_treatas_redirect" | "netsh_helper_dll" | "shell_extension___bho" | "shellserviceobjectdelayload"
        | "service_failure_command" | "telemetry_controller_command" | "disk_cleanup_handler" | "application_shim_database" | "group_policy_extension_dll" | "image_file_execution_options"
        | "silent_process_exit_monitor" | "command_processor_autorun_key" | "user_init_mpr_logon_script" | "office_test_dll" => Kind::Registry,
        _ => return None,
    })
}

/// The technique of a row that is on the system now: `windows:persistence:<slug>`.
/// What was deleted, carved or only logged is not on the system: there is nothing to remove.
pub fn slug_of(artifact: &str) -> Option<&str> {
    let slug = artifact.strip_prefix("windows:persistence:")?;
    (!slug.is_empty() && !slug.contains(':')).then_some(slug)
}

/// Can faramir remove the entry of this row itself? (Whether it is still on
/// the system is found out by [`plan`].)
pub fn removable(artifact: &str) -> bool {
    slug_of(artifact).and_then(kind_of).is_some_and(released)
}

/// The kinds faramir removes by itself in this version: a value of a Run key,
/// found by what it runs and compared with the system as it is now, and a file
/// of a Startup folder, which is moved and not deleted. A task, a service and a
/// registry key are found by their name alone: until what is there now is
/// compared with what the row said, they are left to a person.
fn released(kind: Kind) -> bool {
    matches!(kind, Kind::RunValue(_) | Kind::StartupFile)
}

fn refused(why: impl Into<String>) -> FaramirError {
    FaramirError::LiveRemoveRefused(why.into())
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

/// What a row adds after the path to say more of it: ` (description)`, ` [note]`.
fn without_note(path: &str) -> &str {
    for (open, close) in [(" (", ')'), (" [", ']')] {
        if path.ends_with(close) {
            if let Some(at) = path.rfind(open) {
                return &path[..at];
            }
        }
    }
    path
}

fn plain(text: &str, what: &str) -> Result<(), FaramirError> {
    if text.contains(['"', '\r', '\n', '\0']) || text.is_empty() {
        return Err(refused(format!("{what} has a character faramir does not pass to a command: {text:?}. Remove it by hand")));
    }
    Ok(())
}

/// The folder the copies of one removal go to.
pub fn backup_folder(slug: &str) -> PathBuf {
    let kind = slug.split('_').filter(|w| !w.is_empty()).collect::<Vec<_>>().join("-");
    crate::live::home().join("removed").join(format!("{}-{kind}", chrono::Local::now().format("%Y%m%d-%H%M%S")))
}

/// Finds the entry of `row` on the running system and says what removing it
/// takes. Nothing is changed.
pub fn plan(row: Row<'_>, sys: &dyn System, backup: &Path) -> Result<Plan, FaramirError> {
    if let Some(slug) = slug_of(row.artifact) {
        if kind_of(slug).is_some_and(|k| !released(k)) {
            let name = slug.replace('_', " ");
            let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
            return Err(refused(format!("faramir does not remove a {name} by itself in this version: it removes values of the Run keys and files of the Startup folders. Remove it by hand. It is at {}", row.source)));
        }
    }
    plan_any(row, sys, backup)
}

/// The plan for any kind faramir knows how to remove, released or not.
fn plan_any(row: Row<'_>, sys: &dyn System, backup: &Path) -> Result<Plan, FaramirError> {
    let slug = slug_of(row.artifact).ok_or_else(|| refused("this entry is not on the system any more (it was deleted, or only a log mentions it): there is nothing to remove"))?;
    let kind = kind_of(slug).ok_or_else(|| {
        let name = slug.replace('_', " ");
        let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
        if HARMLESS_BUT_NOT_YET.contains(&slug) {
            refused(format!("faramir cannot remove a {name} yet. It is at {}", row.source))
        } else {
            refused(format!("faramir will not remove a {name}: a mistake here can stop Windows from starting. If you are sure, remove it by hand. It is at {}", row.source))
        }
    })?;
    let import = |file: &Path| format!("reg import \"{}\"", file.display());
    match kind {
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
            Ok(Plan {
                name: value.trim().to_string(),
                runs: row.command.to_string(),
                effect: "The value is deleted from the registry. The program it starts stays on disk; it just no longer starts by itself.".into(),
                restore: "double-click key.reg in the backup folder and accept; Windows writes the key back.".into(),
                what: format!("the value {value}, which runs {}", row.command),
                place: format!("{key}\\{value}"),
                steps: vec![Step::ExportKey { key: key.clone(), file: file.clone() }, Step::DeleteValue { key, value }],
                undo: import(&file),
                backup: backup.to_path_buf(),
            })
        }
        Kind::Registry => {
            let (hive, path) = hive_of(row.source).filter(|(_, p)| !p.is_empty()).ok_or_else(|| refused(format!("the row does not say which key it is: {}", row.source)))?;
            let root = live_root(&hive, sys)?;
            let mut tried = Vec::new();
            for candidate in [path, without_note(path)] {
                let inner = if hive == Hive::System { system_path(candidate) } else { candidate.to_string() };
                let full = format!("{root}\\{inner}");
                if tried.contains(&full) {
                    continue;
                }
                plain(&full, "the key")?;
                if sys.key_exists(&full) {
                    let file = backup.join("key.reg");
                    return Ok(Plan {
                        name: full.rsplit('\\').next().unwrap_or(&full).trim().to_string(),
                        runs: row.command.to_string(),
                        effect: "The key is deleted from the registry, with everything under it. The file it points to stays on disk; Windows just no longer loads it from here.".into(),
                        restore: "double-click key.reg in the backup folder and accept; Windows writes the key back.".into(),
                        what: format!("the key {}, which runs {}", full.rsplit('\\').next().unwrap_or(&full), row.command),
                        place: full.clone(),
                        steps: vec![Step::ExportKey { key: full.clone(), file: file.clone() }, Step::DeleteKey { key: full }],
                        undo: import(&file),
                        backup: backup.to_path_buf(),
                    });
                }
                if let Some((key, value)) = full.rsplit_once('\\') {
                    if sys.value_exists(key, value) {
                        let file = backup.join("key.reg");
                        return Ok(Plan {
                            name: value.trim().to_string(),
                            runs: row.command.to_string(),
                            effect: "The value is deleted from the registry. The program it starts stays on disk; it just no longer starts by itself.".into(),
                            restore: "double-click key.reg in the backup folder and accept; Windows writes the key back.".into(),
                            what: format!("the value {value}, which runs {}", row.command),
                            place: full.clone(),
                            steps: vec![Step::ExportKey { key: key.to_string(), file: file.clone() }, Step::DeleteValue { key: key.to_string(), value: value.to_string() }],
                            undo: import(&file),
                            backup: backup.to_path_buf(),
                        });
                    }
                }
                tried.push(full);
            }
            Err(refused(format!("neither a key nor a value is at {} now: it was removed since the machine was read, or the row names it in a way faramir cannot follow. Read this machine again", tried.join(" or "))))
        }
        Kind::StartupFile => {
            let rel = within_volume(row.source);
            let lower = rel.to_ascii_lowercase();
            if !(lower.starts_with("users\\") || lower.starts_with("programdata\\")) || !lower.contains("\\start menu\\programs\\startup\\") || rel.contains("..") {
                return Err(refused(format!("{} is not a file of a Startup folder", row.source)));
            }
            let from = PathBuf::from(format!("{}\\{rel}", sys.drive()));
            if !sys.file_exists(&from) {
                return Err(refused(format!("{} is not there now: it was removed since the machine was read", from.display())));
            }
            let to = backup.join(from.file_name().unwrap_or_default());
            Ok(Plan {
                name: from.file_name().unwrap_or_default().to_string_lossy().to_string(),
                runs: row.command.to_string(),
                effect: "The file is moved out of the Startup folder into the backup folder, so it no longer opens at logon. Nothing is deleted.".into(),
                restore: "move the file from the backup folder back to the Startup folder.".into(),
                what: format!("the Startup file {}", from.file_name().unwrap_or_default().to_string_lossy()),
                place: from.display().to_string(),
                undo: format!("move \"{}\" \"{}\"", to.display(), from.parent().unwrap_or(Path::new("")).display()),
                steps: vec![Step::MoveFile { from, to }],
                backup: backup.to_path_buf(),
            })
        }
        Kind::Task => {
            let rest = within_volume(row.source);
            let name = if let Some(under) = rest.strip_prefix("System32_Tasks") {
                under.to_string()
            } else {
                // `…\TaskCache\Tasks\{GUID} (\Folder\Name)`
                match rest.rfind(" (\\") {
                    Some(at) if rest.ends_with(')') => rest[at + 2..rest.len() - 1].to_string(),
                    _ => return Err(refused(format!("the row does not name the task: {}", row.source))),
                }
            };
            plain(&name, "the name of the task")?;
            if !name.starts_with('\\') || name.contains("..") {
                return Err(refused(format!("{name} is not the name of a task")));
            }
            if !sys.task_exists(&name) {
                return Err(refused(format!("the task {name} is not there now: it was removed since the machine was read")));
            }
            let xml = sys.windows().join("System32").join("Tasks").join(name.trim_start_matches('\\'));
            let file = backup.join("task.xml");
            let mut steps = Vec::new();
            if sys.file_exists(&xml) {
                steps.push(Step::CopyFile { from: xml, to: file.clone() });
            }
            let undo = if steps.is_empty() { "it has no file to copy: it cannot be put back".to_string() } else { format!("schtasks /create /tn \"{name}\" /xml \"{}\"", file.display()) };
            steps.push(Step::DeleteTask { name: name.clone() });
            let restore = if steps.len() == 1 { "it cannot be put back: Windows gave no file of the task to copy." } else { "run the restore command below (Show commands): it creates the task again from task.xml." }.to_string();
            Ok(Plan { name: name.trim_start_matches('\\').to_string(), runs: row.command.to_string(), effect: "The task is deleted from the Task Scheduler, so it no longer runs. The program or script it ran stays on disk.".into(), restore, what: format!("the scheduled task {name}, which runs {}", row.command), place: format!("Task Scheduler: {name}"), steps, undo, backup: backup.to_path_buf() })
        }
        Kind::Service => {
            let (hive, path) = hive_of(row.source).ok_or_else(|| refused(format!("the row does not say which service it is: {}", row.source)))?;
            let inner = system_path(without_note(path));
            let name = inner.strip_prefix("CurrentControlSet\\Services\\").filter(|n| hive == Hive::System && !n.is_empty() && !n.contains('\\')).ok_or_else(|| refused(format!("the row does not name a service: {}", row.source)))?;
            plain(name, "the name of the service")?;
            let image = row.command.trim().trim_matches('"').to_ascii_lowercase();
            if image.ends_with(".sys") || image.contains("\\drivers\\") {
                return Err(refused(format!("{name} is a driver ({}). faramir will not remove drivers: Windows may not start without one", row.command)));
            }
            if !sys.service_exists(name) {
                return Err(refused(format!("the service {name} is not there now: it was removed since the machine was read")));
            }
            let key = format!("HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}");
            let file = backup.join("service.reg");
            Ok(Plan {
                name: name.to_string(),
                runs: row.command.to_string(),
                effect: "The service is stopped and deleted, so it no longer starts with Windows. Its program stays on disk.".into(),
                restore: "double-click service.reg in the backup folder, accept, and restart Windows.".into(),
                what: format!("the service {name}, which runs {}", row.command),
                place: key.clone(),
                steps: vec![Step::ExportKey { key, file: file.clone() }, Step::StopService { name: name.to_string() }, Step::DeleteService { name: name.to_string() }],
                undo: format!("{}, then restart Windows", import(&file)),
                backup: backup.to_path_buf(),
            })
        }
    }
}

/// The values `reg query <key>` prints for the key itself: (name, data).
pub fn parse_values(printed: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut in_key = false;
    for line in printed.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with("HKEY_") {
            if in_key {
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
        fn profiles(&self) -> Vec<(String, String)> {
            parse_profiles(&printed("reg.exe", &["query", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", "/s", "/v", "ProfileImagePath", "/reg:64"]))
        }
        fn file_exists(&self, path: &Path) -> bool {
            path.is_file()
        }
        fn task_exists(&self, name: &str) -> bool {
            ok("schtasks.exe", &["/query", "/tn", name])
        }
        fn service_exists(&self, name: &str) -> bool {
            ok("sc.exe", &["qc", name])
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
            Step::DeleteValue { key, value } => said(run("reg.exe", &["delete", key, "/v", value, "/f", "/reg:64"])),
            Step::DeleteKey { key } => said(run("reg.exe", &["delete", key, "/f", "/reg:64"])),
            Step::CopyFile { from, to } => std::fs::copy(from, to).map(|_| ()).map_err(|e| e.to_string()),
            Step::MoveFile { from, to } => std::fs::rename(from, to).or_else(|_| std::fs::copy(from, to).and_then(|_| std::fs::remove_file(from))).map_err(|e| e.to_string()),
            Step::DeleteTask { name } => said(run("schtasks.exe", &["/delete", "/tn", name, "/f"])),
            Step::StopService { name } => {
                let _ = run("sc.exe", &["stop", name]);
                Ok(())
            }
            Step::DeleteService { name } => said(run("sc.exe", &["delete", name])),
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
            FaramirError::LiveRemoveRefused(why) if (why.contains("not there now") || why.contains("neither a key nor a value")) && !crate::live::is_elevated() => {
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
/// plan is written beside the copies. Returns the steps done, as their commands.
pub fn carry_out(plan: &Plan) -> Result<Vec<String>, FaramirError> {
    #[cfg(windows)]
    {
        std::fs::create_dir_all(&plan.backup).map_err(|e| FaramirError::LiveRemoveFailed(format!("the folder for the copies could not be made ({}): {e}. Nothing was removed", plan.backup.display())))?;
        let _ = std::fs::write(plan.backup.join("what-was-removed.txt"), plan.text());
        let mut done = Vec::new();
        for s in &plan.steps {
            if let Err(why) = sys::step(s) {
                let changed = plan.steps.iter().take(done.len()).any(Step::changes);
                return Err(FaramirError::LiveRemoveFailed(format!(
                    "`{}` failed: {}. {}",
                    s.command_line(),
                    if why.is_empty() { "no reason given" } else { &why },
                    if changed { format!("The steps before it were done; the copies are in {}", plan.backup.display()) } else { "Nothing was removed".to_string() }
                )));
            }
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

    /// A system that is described.
    #[derive(Default)]
    struct Fake {
        keys: BTreeMap<String, Vec<(String, String)>>,
        profiles: Vec<(String, String)>,
        files: BTreeSet<PathBuf>,
        tasks: BTreeSet<String>,
        services: BTreeSet<String>,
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
        fn profiles(&self) -> Vec<(String, String)> {
            self.profiles.clone()
        }
        fn file_exists(&self, path: &Path) -> bool {
            self.files.contains(path)
        }
        fn task_exists(&self, name: &str) -> bool {
            self.tasks.contains(name)
        }
        fn service_exists(&self, name: &str) -> bool {
            self.services.contains(name)
        }
        fn drive(&self) -> String {
            "C:".into()
        }
        fn windows(&self) -> PathBuf {
            PathBuf::from("C:\\Windows")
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

    #[test]
    fn a_run_value_is_found_by_what_it_runs_and_copied_before_it_goes() {
        let sys = Fake::default().ana().key("HKU\\S-1-5-21-1-2-3-1001\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", &[("OneDrive", "\"C:\\od.exe\" /background"), ("Updater", "C:\\Users\\Public\\u.exe")]);
        let p = plan_any(row("windows:persistence:registry_run_key", "partition_0\\Users\\ana_NTUSER.DAT", "C:\\Users\\Public\\u.exe"), &sys, &b()).unwrap();
        let key = "HKU\\S-1-5-21-1-2-3-1001\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run".to_string();
        assert_eq!(p.steps, [Step::ExportKey { key: key.clone(), file: b().join("key.reg") }, Step::DeleteValue { key: key.clone(), value: "Updater".into() }]);
        assert!(!p.steps[0].changes() && p.steps[1].changes(), "the copy comes first and changes nothing");
        assert_eq!(p.steps[1].command_line(), format!("reg delete \"{key}\" /v \"Updater\" /f /reg:64"));
        assert!(p.text().contains("What this does: The value is deleted") && p.text().contains("Backup folder: B") && p.text().contains("To put it back: double-click key.reg") && p.text().contains("\n  reg import \""), "{}", p.text());
    }

    #[test]
    fn a_run_value_of_the_machine_is_looked_for_in_both_views() {
        let sys = Fake::default().key("HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", &[("x", "x.exe")]);
        let p = plan_any(row("windows:persistence:registry_run_key", "partition_0\\config\\SOFTWARE", "x.exe"), &sys, &b()).unwrap();
        assert_eq!(p.place, "HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run\\x");
    }

    #[test]
    fn what_is_not_found_exactly_once_is_not_removed() {
        let run = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
        let r = row("windows:persistence:registry_run_key", "partition_0\\config\\SOFTWARE", "x.exe");
        assert!(why(plan_any(r, &Fake::default().key(run, &[("x", "y.exe")]), &b())).contains("removed or changed since"));
        assert!(why(plan_any(r, &Fake::default().key(run, &[("a", "x.exe"), ("b", "x.exe")]), &b())).contains("2 values run exactly this"));
    }

    #[test]
    fn the_registry_of_a_user_who_is_not_logged_on_is_not_touched() {
        let mut sys = Fake::default();
        sys.profiles.push(("S-1-5-21-9".into(), "C:\\Users\\bob".into()));
        let r = row("windows:persistence:registry_run_key", "partition_0\\Users\\bob_NTUSER.DAT", "x.exe");
        assert!(why(plan_any(r, &sys, &b())).contains("not loaded"));
        let nobody = row("windows:persistence:registry_run_key", "partition_0\\Users\\eve_NTUSER.DAT", "x.exe");
        assert!(why(plan_any(nobody, &sys, &b())).contains("no profile"));
    }

    #[test]
    fn a_key_or_a_value_the_row_names_is_removed_as_what_it_is() {
        let sys = Fake::default()
            .key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\evil.exe", &[])
            .key("HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\NetSh", &[("2", "ifmon.dll"), ("9", "n.dll")])
            .key("HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler", &[("FailureCommand", "f.exe")]);
        let key = plan_any(row("windows:persistence:app_paths", "partition_0\\config\\SOFTWARE:Microsoft\\Windows\\CurrentVersion\\App Paths\\evil.exe", "e"), &sys, &b()).unwrap();
        assert_eq!(key.steps[1], Step::DeleteKey { key: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\evil.exe".into() });
        let value = plan_any(row("windows:persistence:netsh_helper_dll", "partition_0\\config\\SOFTWARE:Wow6432Node\\Microsoft\\NetSh\\9", "n.dll"), &sys, &b()).unwrap();
        assert_eq!(value.steps[1], Step::DeleteValue { key: "HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\NetSh".into(), value: "9".into() });
        // the control set the hive names is the one in use on the running system
        let failure = plan_any(row("windows:persistence:service_failure_command", "partition_0\\config\\SYSTEM:ControlSet001\\Services\\Spooler\\FailureCommand", "f.exe"), &sys, &b()).unwrap();
        assert_eq!(failure.steps[1], Step::DeleteValue { key: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler".into(), value: "FailureCommand".into() });
        let gone = row("windows:persistence:app_paths", "partition_0\\config\\SOFTWARE:Microsoft\\Windows\\CurrentVersion\\App Paths\\other.exe", "e");
        assert!(why(plan_any(gone, &sys, &b())).contains("neither a key nor a value"));
    }

    #[test]
    fn a_task_is_removed_by_its_name_with_its_file_copied() {
        let mut sys = Fake::default();
        sys.tasks.insert("\\Updates\\Sync".into());
        sys.files.insert(PathBuf::from("C:\\Windows").join("System32").join("Tasks").join("Updates\\Sync"));
        let cache = "partition_0\\config\\SOFTWARE:Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\{70244735-7694-4238-9E33-CC84690935BB} (\\Updates\\Sync)";
        for source in [cache, "partition_0\\System32_Tasks\\Updates\\Sync"] {
            let p = plan_any(row(if source == cache { "windows:persistence:scheduled_task" } else { "windows:persistence:scheduled_task__xml_" }, source, "p.exe"), &sys, &b()).unwrap();
            assert!(matches!(&p.steps[0], Step::CopyFile { to, .. } if *to == b().join("task.xml")), "{source}");
            assert_eq!(p.steps[1], Step::DeleteTask { name: "\\Updates\\Sync".into() }, "{source}");
            assert!(p.undo.starts_with("schtasks /create /tn \"\\Updates\\Sync\" /xml"));
        }
        assert!(why(plan_any(row("windows:persistence:scheduled_task__xml_", "partition_0\\System32_Tasks\\Gone", "p.exe"), &sys, &b())).contains("not there now"));
    }

    #[test]
    fn a_service_is_removed_and_a_driver_is_not() {
        let mut sys = Fake::default();
        sys.services.insert("WinUpdateSvc".into());
        sys.services.insert("amdgpio2".into());
        let p = plan_any(row("windows:persistence:windows_service", "partition_0\\config\\SYSTEM:Services\\WinUpdateSvc (Windows Update Helper)", "C:\\ProgramData\\w.exe"), &sys, &b()).unwrap();
        assert_eq!(
            p.steps,
            [
                Step::ExportKey { key: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinUpdateSvc".into(), file: b().join("service.reg") },
                Step::StopService { name: "WinUpdateSvc".into() },
                Step::DeleteService { name: "WinUpdateSvc".into() }
            ]
        );
        let driver = row("windows:persistence:windows_service", "partition_0\\config\\SYSTEM:Services\\amdgpio2 (@amdgpio2.inf,%GPIO.SvcDesc%;AMD GPIO Client Driver)", "\\SystemRoot\\System32\\drivers\\amdgpio2.sys");
        assert!(why(plan_any(driver, &sys, &b())).contains("will not remove drivers"));
    }

    #[test]
    fn a_startup_file_is_moved_to_the_copies() {
        let mut sys = Fake::default();
        let file = PathBuf::from("C:\\Users\\ana\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\u.lnk");
        sys.files.insert(file.clone());
        let p = plan_any(row("windows:persistence:startup_folder", "partition_0\\Users\\ana\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\u.lnk", "u"), &sys, &b()).unwrap();
        assert_eq!(p.steps, [Step::MoveFile { from: file, to: b().join("u.lnk") }]);
        let elsewhere = row("windows:persistence:startup_folder", "partition_0\\Users\\ana\\Documents\\u.lnk", "u");
        assert!(why(plan_any(elsewhere, &sys, &b())).contains("not a file of a Startup folder"));
    }

    #[test]
    fn what_could_stop_windows_from_starting_and_what_is_not_there_is_refused() {
        let sys = Fake::default();
        for slug in ["winlogon_userinit_property", "winlogon_shell_property", "boot_execute", "lsa_packages", "appinit_dlls", "servicedll_hijacking", "network_provider_dll", "credential_provider", "file_association_hijack"] {
            let artifact = format!("windows:persistence:{slug}");
            assert!(!removable(&artifact), "{slug}");
            assert!(why(plan_any(row(&artifact, "partition_0\\config\\SOFTWARE:x", "c"), &sys, &b())).contains("stop Windows from starting"), "{slug}");
        }
        // what would do no harm and is not removed yet says so, and not that Windows is at risk
        let said = why(plan_any(row("windows:persistence:browser_extension", "partition_0\\Users\\ana\\x", "c"), &sys, &b()));
        assert!(said.contains("cannot remove a browser extension yet") && !said.contains("stop Windows"), "{said}");
        for artifact in ["windows:persistence:deleted:windows_service", "windows:persistence:logged:windows_service", "windows:persistence:carved:registry_run_key", "linux:cron:user_spool"] {
            assert!(!removable(artifact), "{artifact}");
            assert!(why(plan_any(row(artifact, "x", "c"), &sys, &b())).contains("nothing to remove"), "{artifact}");
        }
        assert!(removable("windows:persistence:registry_run_key") && removable("windows:persistence:startup_folder"));
    }

    /// This version removes Run values and Startup files; what is found by its
    /// name alone (a task, a service, a registry key) is left to a person, and
    /// the window does not offer it.
    #[test]
    fn only_what_is_compared_with_the_system_is_removed_in_this_version() {
        let sys = Fake::default();
        for slug in ["scheduled_task", "scheduled_task__xml_", "windows_service", "app_paths", "netsh_helper_dll", "service_failure_command", "image_file_execution_options", "user_init_mpr_logon_script"] {
            let artifact = format!("windows:persistence:{slug}");
            assert!(!removable(&artifact), "{slug}");
            let said = why(plan(row(&artifact, "partition_0\\config\\SYSTEM:Services\\RpcSs", "c"), &sys, &b()));
            assert!(said.contains("by itself in this version") && said.contains("by hand") && said.contains("RpcSs"), "{slug}: {said}");
        }
        for slug in ["registry_run_key", "registry_runonce_key", "policies_explorer_run_key", "startup_folder"] {
            assert!(removable(&format!("windows:persistence:{slug}")), "{slug}");
        }
        // and a released kind goes through the same plan as before
        let run = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
        let r = row("windows:persistence:registry_run_key", "partition_0\\config\\SOFTWARE", "x.exe");
        assert!(plan(r, &Fake::default().key(run, &[("a", "x.exe")]), &b()).is_ok());
    }

    #[test]
    fn a_plan_names_the_entry_and_its_copies_go_to_a_folder_with_a_plain_name() {
        let sys = Fake::default().key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers\\   Sync", &[]);
        let p = plan_any(row("windows:persistence:shell_extension___bho", "partition_0\\config\\SOFTWARE:Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers\\   Sync", "o.dll"), &sys, &b()).unwrap();
        assert_eq!((p.name.as_str(), p.runs.as_str()), ("Sync", "o.dll"), "the name is shown without the spaces that sort it first");
        assert!(p.place.ends_with("\\   Sync"), "and removed by its real name");
        let folder = backup_folder("shell_extension___bho");
        assert!(folder.file_name().unwrap().to_string_lossy().ends_with("-shell-extension-bho"), "{}", folder.display());
    }

    #[test]
    fn nothing_with_a_quote_reaches_a_command() {
        let sys = Fake::default().key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", &[("a\"b", "x.exe")]);
        assert!(why(plan_any(row("windows:persistence:registry_run_key", "partition_0\\config\\SOFTWARE", "x.exe"), &sys, &b())).contains("by hand"));
    }

    #[test]
    fn what_reg_prints_is_read() {
        let printed = "\r\nHKEY_CURRENT_USER\\Software\\X\r\n    (Default)    REG_SZ    d\r\n    My App    REG_EXPAND_SZ    \"%ProgramFiles%\\a b\\c.exe\" /x    y\r\n    Empty    REG_SZ    \r\n\r\nHKEY_CURRENT_USER\\Software\\X\\Sub\r\n    Other    REG_SZ    no\r\n";
        assert_eq!(
            parse_values(printed),
            [("(Default)".to_string(), "d".to_string()), ("My App".to_string(), "\"%ProgramFiles%\\a b\\c.exe\" /x    y".to_string()), ("Empty".to_string(), String::new())]
        );
        let profiles = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-18\r\n    ProfileImagePath    REG_EXPAND_SZ    %systemroot%\\system32\\config\\systemprofile\r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1-2-3-1001\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\ana\r\n";
        assert_eq!(parse_profiles(profiles)[1], ("S-1-5-21-1-2-3-1001".to_string(), "C:\\Users\\ana".to_string()));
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
        assert!(Windows.task_exists(&full));
        let dir = std::env::temp_dir().join(&name);
        let source = format!("partition_0\\System32_Tasks\\{name}");
        let p = plan_any(Row { artifact: "windows:persistence:scheduled_task__xml_", source: &source, command: "cmd /c exit" }, &Windows, &dir).unwrap();
        println!("{}", p.text());
        let done = carry_out(&p);
        let still = Windows.task_exists(&full);
        if still {
            let _ = sys::run("schtasks.exe", &["/delete", "/tn", &full, "/f"]);
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(done.is_ok() && !still, "{done:?}");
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
        let done = carry_out(&plan).unwrap();
        assert_eq!(done.len(), 3);
        assert_eq!(Windows.values(&key), [("Keep me".to_string(), "k.exe".to_string())]);
        assert!(Windows.key_exists(&key) && !Windows.value_exists(&key, "Remove me") && Windows.value_exists(&key, "Keep me"));
        assert!(!file.exists() && backup.join("u.lnk").is_file() && backup.join("what-was-removed.txt").is_file());
        // the copy puts it back
        assert!(sys::run("reg.exe", &["import", &backup.join("key.reg").to_string_lossy()]).unwrap().status.success());
        assert!(Windows.value_exists(&key, "Remove me"));
        // a step that fails stops the plan and says so
        let bad = Plan { steps: vec![Step::DeleteValue { key: key.clone(), value: "Not there".into() }, Step::DeleteKey { key: key.clone() }], ..plan.clone() };
        let e = carry_out(&bad).unwrap_err();
        assert_eq!(e.code(), "ERR_LIVE_REMOVE_FAILED");
        assert!(e.to_string().contains("Nothing was removed") && Windows.key_exists(&key), "{e}");
        assert!(sys::run("reg.exe", &["delete", &key, "/f"]).unwrap().status.success());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
