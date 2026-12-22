//! Windows persistence engine: hive handling and every registry/filesystem technique.

/// `println!` that honours `--silent` (see [`diag::set_quiet`]).
macro_rules! out {
    ($($t:tt)*) => {
        if !$crate::windows::diag::is_quiet() {
            println!($($t)*);
        }
    };
}

pub mod deleted;
pub mod diag;
pub mod drives;
pub mod eventlog;
pub mod extra;
pub mod hives;
pub mod logfile;
pub mod logged;
pub mod more;
pub mod bits;
pub mod repair;
pub mod rest;
pub mod techniques;
pub mod traces;
pub mod txlog;
pub mod vss;
pub mod wmi;

pub use hives::{classify_hive, discover_hives, open_hive, HiveInfo, HiveKind, RecoveryReport};
pub use techniques::{run_all, run_technique, HiveSet, KeyRoot, Persistence, Root, TechniqueId};
pub use vss::fold_vss_findings;

use crate::event::Event;
use std::path::Path;

const EXECUTABLE_EXTENSIONS: &[&str] = &[
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".scr", ".com", ".msi", ".ocx",
    ".sys", ".cpl", ".hta", ".pif", ".lnk", ".py", ".sh",
];

/// Process (file) name of a command line: the image path up to its extension,
/// with quotes, folders and arguments stripped. Switches like `/thfirstsetup`
/// and unquoted paths with spaces (`%ProgramFiles%\Windows Mail\wab.exe`) are handled.
pub fn process_name_of(command: &str) -> String {
    let v = command.trim();
    if v.is_empty() {
        return String::new();
    }
    // ASCII lowercase keeps every byte where it was: the offsets found in `lower`
    // are used on `v` (a full lowercase moves them: `İ` grows, the Kelvin sign shrinks)
    let lower = v.to_ascii_lowercase();
    let mut best: Option<usize> = None;
    for ext in EXECUTABLE_EXTENSIONS {
        if let Some(pos) = lower.find(ext) {
            let end = pos + ext.len();
            // the extension must end the token: followed by nothing, space, quote or comma
            let boundary = lower[end..].chars().next().map(|c| c.is_whitespace() || c == '"' || c == ',' || c == '\'').unwrap_or(true);
            if boundary && best.is_none_or(|b| end < b) {
                best = Some(end);
            }
        }
    }
    let head = match best {
        Some(end) => &v[..end],
        None => v.split_whitespace().next().unwrap_or(v),
    };
    head.trim_matches(|c| c == '"' || c == '\'')
        .rsplit('\\')
        .next()
        .unwrap_or(head)
        .trim_matches(|c| c == '"' || c == '\'')
        .to_string()
}

/// Convert a persistence finding into a timeline event. Paths in
/// `source_file` are left as the engine stamped them; see
/// [`persistence_to_event_in`] to make them relative to the evidence root.
pub fn persistence_to_event(p: &Persistence, computer_name: &str) -> Event {
    persistence_to_event_in(p, computer_name, None)
}

/// The `source_file` column of a finding: the file it was read from (the
/// hive, the task XML, the profile, the carved hive), made relative to the
/// evidence root when one is given, then `:` and the key inside it. A
/// finding whose path is the file itself (a startup-folder entry, a script)
/// gives the file alone; a finding stamped with no origin gives its path.
pub fn source_file_of(p: &Persistence, root: Option<&Path>) -> String {
    if p.origin.is_empty() {
        return p.path.clone();
    }
    let origin = relative_to(&p.origin, root);
    // the path may quote the file itself (a VSS or carved finding says which
    // copy it came from): the machine's extraction folder has no place there
    let path = match root {
        Some(r) => {
            let prefix = format!("{}{}", r.display(), std::path::MAIN_SEPARATOR);
            p.path.replace(&prefix, "")
        }
        None => p.path.clone(),
    };
    if path.is_empty() || path == origin {
        origin
    } else if path.contains(&origin) {
        path
    } else {
        format!("{origin}:{path}")
    }
}

/// `path` relative to `root` when it lies under it, as text; unchanged otherwise.
fn relative_to(path: &str, root: Option<&Path>) -> String {
    match root.and_then(|r| Path::new(path).strip_prefix(r).ok()) {
        Some(rel) if !rel.as_os_str().is_empty() => rel.to_string_lossy().to_string(),
        _ => path.to_string(),
    }
}

/// A file of a Startup folder as a path of Windows: `\ProgramData\Microsoft\Windows\Start
/// Menu\Programs\StartUp\x.cmd`, from where this run found it (a folder it copied an image out
/// to, a triage, a mounted volume). The path is kept whole from `ProgramData`, `Users` or
/// `Documents and Settings` down. No drive letter is put to it: nothing in the file or in
/// where it was found says which letter its volume had, and the timeline says only what the
/// evidence says. A drive is kept only when the path as found has one (a path Windows gave on
/// the machine itself, `C:\Users\...`), as it was written. None when the file is under none of
/// those folders.
pub fn startup_windows_path(found_at: &str) -> Option<String> {
    let parts: Vec<&str> = found_at.split(['/', '\\']).filter(|c| !c.is_empty()).collect();
    // the last such folder above the file, not the first: a run on Windows copies the file
    // out under `C:\Users\<analyst>\AppData\Local\Temp\...`, and that `Users` is the
    // analyst's, not the evidence's
    let above = parts.len().saturating_sub(1);
    let at = parts[..above].iter().rposition(|c| ["programdata", "users", "documents and settings"].contains(&c.to_ascii_lowercase().as_str()))?;
    let drive_written = at == 1 && parts[0].len() == 2 && parts[0].ends_with(':') && parts[0].as_bytes()[0].is_ascii_alphabetic();
    let drive = if drive_written { parts[0] } else { "" };
    Some(format!("{drive}\\{}", parts[at..].join("\\")))
}

/// The `commandline` of a file of a Startup folder: its path in Windows, after the name Windows
/// gave its volume when the SYSTEM hives of the same image say it ([`drives::volume_name`]:
/// `C:`, else `\\?\Volume{...}`), with no volume otherwise; its path in the evidence when it
/// is under no folder Windows keeps one in.
fn startup_commandline(found_at: &str, root: Option<&Path>) -> String {
    let at = relative_to(found_at, root);
    let Some(path) = startup_windows_path(&at) else { return at };
    // the folder of the volume it was copied out of, when it was copied out of an image
    let staged = root.filter(|r| Path::new(found_at).starts_with(r));
    let volume = staged.and_then(|r| {
        let dir = at.split(['/', '\\']).next().filter(|d| d.starts_with("partition_"))?;
        drives::volume_name(r, dir)
    });
    match volume {
        Some(v) => format!("{v}{path}"),
        None => path,
    }
}

/// The name a technique has in the `artifact` column of the timeline:
/// `Registry Run Key` is `registry_run_key`, `Shell Extension / BHO` is
/// `shell_extension___bho`.
pub fn technique_slug(label: &str) -> String {
    label.to_lowercase().replace([' ', '(', ')', '/', '.'], "_")
}

/// Convert a persistence finding into the timeline event, with the file in
/// `source_file` relative to `root` (the evidence directory or the folder an
/// image was extracted to), so the column reads the same on every machine.
pub fn persistence_to_event_in(p: &Persistence, computer_name: &str, root: Option<&Path>) -> Event {
    // (a handler of IIS says the requests it answers first, `*.png -> type`: what runs is after the arrow)
    let runs = if p.technique == techniques::TechniqueId::IisHandlers.label() { p.value.rsplit_once(" -> ").map(|x| x.1).unwrap_or(&p.value) } else { p.value.as_str() };
    let startup = p.technique == TechniqueId::StartupPrograms.label();
    // a file of a Startup folder is its own program: its name, whatever its extension, and
    // not the folder this run copied it out to
    let processname = if startup { p.value.rsplit(['/', '\\']).next().unwrap_or(&p.value).to_string() } else { process_name_of(runs) };

    let clean_tech = technique_slug(&p.technique);
    let artifact = if p.source.starts_with(crate::carve::SOURCE_CARVED_DELETED) {
        format!("windows:persistence:carved:deleted:{}", clean_tech)
    } else if p.source.starts_with(crate::carve::SOURCE_CARVED) {
        format!("windows:persistence:carved:{}", clean_tech)
    } else if p.source.starts_with("vss:") {
        format!("windows:persistence:removed_since_vss:{}", clean_tech)
    } else if p.source == deleted::SOURCE_DELETED {
        format!("windows:persistence:deleted:{}", clean_tech)
    } else if p.source == logged::SOURCE_LOGGED {
        format!("windows:persistence:logged:{}", clean_tech)
    } else if p.source == deleted::SOURCE_PREVIOUS {
        format!("windows:persistence:previous_version:{}", clean_tech)
    } else {
        format!("windows:persistence:{}", clean_tech)
    };

    Event {
        timestamp: p.timestamp.clone(),
        computer: computer_name.to_string(),
        artifact,
        event_id: 0,
        pid: 0,
        subject_username: p.access_gained.clone(),
        target_username: p.access_gained.clone(),
        processname,
        // a file of a Startup folder is its own command: its path as Windows has it (where it
        // is in the evidence is `source_file`); from the root of the evidence when it is under
        // no folder Windows keeps one in, never from where this run copied it out to
        commandline: Some(if startup { startup_commandline(&p.value, root) } else { p.value.clone() }),
        source_file: source_file_of(p, root),
        confidence: p.confidence.clone(),
        recovered_from: p.recovered_from.clone(),
    }
}

#[cfg(test)]
mod startup_path_tests {
    use super::startup_windows_path;

    #[test]
    fn a_startup_file_is_said_as_windows_has_it_with_no_drive_it_does_not_say() {
        // a volume that holds Windows: no letter is put to it either
        let d = std::env::temp_dir().join(format!("faramir_startup_path_{}", std::process::id()));
        std::fs::create_dir_all(d.join("partition_0/Windows/System32")).unwrap();
        let on_system = format!("{}/partition_0/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/a b.cmd", d.display());
        assert_eq!(startup_windows_path(&on_system).as_deref(), Some(r"\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\a b.cmd"));
        let elsewhere = format!("{}/partition_1/Users/ana/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/x.lnk", d.display());
        assert_eq!(startup_windows_path(&elsewhere).as_deref(), Some(r"\Users\ana\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk"));
        // a folder of a triage named after the drive is not a drive written in the path
        assert_eq!(startup_windows_path("/case/C/Users/bob/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/r.bat").as_deref(), Some(r"\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\r.bat"));
        // a path Windows gave on the machine itself keeps its drive, as written
        assert_eq!(startup_windows_path(r"c:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\r.bat").as_deref(), Some(r"c:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\r.bat"));
        assert_eq!(startup_windows_path(r"\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\run.bat").as_deref(), Some(r"\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\run.bat"));
        // copied out under the analyst's own profile on Windows: nothing of it, no drive
        assert_eq!(startup_windows_path(r"C:\Users\analyst\AppData\Local\Temp\faramir_img_1_2_0\WS01\partition_0\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\x.cmd").as_deref(), Some(r"\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\x.cmd"));
        assert_eq!(startup_windows_path(r"C:\Users\analyst\AppData\Local\Temp\faramir_img_1_2_0\WS01\partition_0\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\y.lnk").as_deref(), Some(r"\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\y.lnk"));
        // a file that is itself called like one of those folders is not where the path starts
        assert_eq!(startup_windows_path("partition_0/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/users").as_deref(), Some(r"\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\users"));
        assert_eq!(startup_windows_path("/somewhere/else/x.bat"), None);
        assert_eq!(startup_windows_path("partition_0/Users"), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod name_offset_tests {
    use super::process_name_of;

    /// A name whose lowercase has another length in bytes (`İ`, the Kelvin sign)
    /// is cut where the extension ends, not where it would end in the lowercase.
    #[test]
    fn a_process_name_with_letters_that_change_length_in_lowercase() {
        assert_eq!(process_name_of("C:\\Users\\\u{130}brahim\\a.exe -x"), "a.exe");
        assert_eq!(process_name_of("C:\\\u{212A}\u{212A}\u{212A}\\tool.EXE /q"), "tool.EXE");
        assert_eq!(process_name_of("\"C:\\Program Files\\\u{1E9E}\\b.dll\",Entry"), "b.dll");
        assert_eq!(process_name_of("\u{130}\u{130}\u{130}"), "\u{130}\u{130}\u{130}");
    }
}
