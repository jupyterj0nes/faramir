//! The machine faramir runs on, read as evidence (`--live`).
//!
//! A running Windows keeps its registry hives open and nobody else may read
//! them. faramir asks Windows for a Volume Shadow Copy of the system drive (a
//! frozen, consistent view of the volume: the same thing a backup uses), copies
//! out of it what it reads of a Windows volume (the hives, the tasks, the
//! Startup folders, the logs: what it takes out of a disk image), removes the
//! shadow copy at once, reads its own copy and removes that too. Nothing on
//! the drive itself is changed. Making a shadow copy needs administrator rights.
//!
//! What it runs is Windows' own, by full path under the system folder (never
//! by name through `PATH`: this is done elevated): `whoami`, PowerShell for
//! the `Win32_ShadowCopy` class, `vssadmin` to remove the copy.

use crate::errors::FaramirError;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The flag that asks for the machine itself.
pub const FLAG: &str = "--live";

/// The integrity levels that are an elevated process: high (an administrator
/// who said yes to the prompt) and system.
const ELEVATED_LEVELS: [&str; 2] = ["S-1-16-12288", "S-1-16-16384"];

/// Is this what `whoami /groups` says of an elevated process?
pub fn is_high_integrity(whoami_groups: &str) -> bool {
    ELEVATED_LEVELS.iter().any(|level| whoami_groups.contains(level))
}

/// What the script that makes the shadow copy prints, read: the id of the copy
/// (`{GUID}`) and the device it is on.
pub fn parse_created(printed: &str) -> Option<(String, String)> {
    let line = printed.lines().map(str::trim).find(|l| l.starts_with('{') && l.contains('|'))?;
    let (id, device) = line.split_once('|')?;
    let well_formed = id.len() == 38 && id.ends_with('}') && id[1..37].chars().all(|c| c.is_ascii_hexdigit() || c == '-');
    (well_formed && device.starts_with(r"\\?\GLOBALROOT\Device\")).then(|| (id.to_string(), device.to_string()))
}

/// One argument as the Windows command line wants it: quoted when it has a
/// space or a quote, with the backslashes before a quote doubled.
pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut slashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                slashes = 0;
                out.push('"');
                continue;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', slashes));
                slashes = 0;
            }
        }
        if c != '\\' {
            out.push(c);
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

/// The name of this machine, safe as a file name.
pub fn machine_name() -> String {
    let name = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default();
    let name: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')).collect();
    if name.is_empty() {
        "this-machine".to_string()
    } else {
        name
    }
}

/// Where faramir keeps what a live reading needs: the link to the shadow copy
/// and, when none is given, the case of this machine.
pub fn home() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join("faramir").join("live")
}

/// The case of this machine when the window is asked for it and given none.
pub fn default_case() -> PathBuf {
    home().join(format!("{}.faramir", machine_name()))
}

/// The link the shadow copy is read through.
pub fn link_path() -> PathBuf {
    home().join("shadow-copy")
}

/// The folder what faramir reads of this machine is copied to, and read from:
/// named as the machine, so its rows carry the machine's name. It holds the
/// registry of the machine: it is removed when the reading ends.
pub fn staged_path() -> PathBuf {
    home().join(machine_name())
}

/// Removes the copy of what was read of this machine. Only a folder faramir
/// made there: a link is left alone.
pub fn remove_staged() {
    let at = staged_path();
    if std::fs::symlink_metadata(&at).map(|m| m.file_type().is_dir() && !m.file_type().is_symlink()).unwrap_or(false) {
        let _ = std::fs::remove_dir_all(&at);
    }
}

/// Copies what faramir reads of this machine out of a shadow copy of its
/// system drive, into [`staged_path`]: the folder to read as evidence. The
/// shadow copy is removed before this returns, whatever happened. `say` is
/// told each step. Needs an elevated process.
pub fn stage(say: &dyn Fn(&str)) -> Result<PathBuf, FaramirError> {
    say("asking Windows for a shadow copy of the system drive");
    let snapshot = Snapshot::create()?;
    say("copying the registry, the tasks and the logs out of the shadow copy");
    let to = staged_path();
    let copied = crate::ingest::image::stage_live(&snapshot.folder, &to.join("partition_0"));
    let removed = snapshot.remove();
    let files = match copied {
        Ok(n) => n,
        Err(e) => {
            remove_staged();
            return Err(e);
        }
    };
    if files == 0 {
        remove_staged();
        return Err(FaramirError::LiveSnapshotFailed("the shadow copy held nothing faramir reads (no registry under Windows\\System32\\config)".into()));
    }
    say(&format!("{files} file(s) copied{}", if removed { "; the shadow copy is removed" } else { "; the shadow copy could not be removed now, the next reading removes it" }));
    Ok(to)
}

/// The file that remembers the shadow copy in use, so one that a killed run
/// left behind is removed by the next.
fn note_path() -> PathBuf {
    home().join("shadow-copy.txt")
}

#[cfg(windows)]
mod sys {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Output};

    /// No console window flashes when the window runs these.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn system32() -> PathBuf {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from).filter(|p| p.is_absolute()).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32")
    }

    fn powershell() -> PathBuf {
        system32().join("WindowsPowerShell").join("v1.0").join("powershell.exe")
    }

    fn run(program: PathBuf, args: &[&str]) -> std::io::Result<Output> {
        Command::new(program).args(args).creation_flags(CREATE_NO_WINDOW).output()
    }

    pub fn is_elevated() -> bool {
        run(system32().join("whoami.exe"), &["/groups", "/fo", "csv", "/nh"]).map(|o| is_high_integrity(&String::from_utf8_lossy(&o.stdout))).unwrap_or(false)
    }

    /// The drive Windows is on, as `C:\`.
    pub fn system_drive() -> String {
        let drive = std::env::var("SystemDrive").unwrap_or_default();
        let ok = drive.len() == 2 && drive.as_bytes()[0].is_ascii_alphabetic() && drive.ends_with(':');
        format!("{}\\", if ok { drive } else { "C:".to_string() })
    }

    pub fn create(drive: &str) -> Result<(String, String), FaramirError> {
        // (the drive is a letter and a colon: nothing of it can end the quoted string)
        let script = format!(
            "$ErrorActionPreference='Stop'; $r=(Get-WmiObject -List Win32_ShadowCopy).Create('{drive}','ClientAccessible'); if ($r.ReturnValue -ne 0) {{ Write-Output ('failed|' + $r.ReturnValue); exit 3 }}; $s=Get-WmiObject Win32_ShadowCopy | Where-Object {{ $_.ID -eq $r.ShadowID }}; Write-Output ($s.ID + '|' + $s.DeviceObject)"
        );
        let out = run(powershell(), &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script])
            .map_err(|e| FaramirError::LiveSnapshotFailed(format!("PowerShell could not be started: {e}")))?;
        let printed = String::from_utf8_lossy(&out.stdout);
        parse_created(&printed).ok_or_else(|| {
            let said = format!("{} {}", printed.trim(), String::from_utf8_lossy(&out.stderr).trim());
            FaramirError::LiveSnapshotFailed(format!(
                "Windows made no shadow copy of {drive} ({}). The Volume Shadow Copy service has to be allowed to start and the drive needs free space",
                said.trim().chars().take(300).collect::<String>()
            ))
        })
    }

    pub fn remove(id: &str) -> bool {
        run(system32().join("vssadmin.exe"), &["delete", "shadows", &format!("/shadow={id}"), "/quiet"]).map(|o| o.status.success()).unwrap_or(false)
    }

    pub fn link(device: &str, at: &Path) -> std::io::Result<()> {
        unlink(at);
        if let Some(parent) = at.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::os::windows::fs::symlink_dir(format!("{device}\\"), at)
    }

    /// Removes the link, never what it points at: only a link is removed.
    pub fn unlink(at: &Path) {
        if std::fs::symlink_metadata(at).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
            let _ = std::fs::remove_dir(at);
        }
    }

    pub fn relaunch_elevated(args: &[String]) -> Result<(), FaramirError> {
        let exe = std::env::current_exe().map_err(|e| FaramirError::LiveNotElevated(format!("faramir could not find itself to start again: {e}")))?;
        let line = args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ");
        // inside a single-quoted PowerShell string only the quote itself is special
        let ps = |s: &str| s.replace('\'', "''");
        let script = format!("Start-Process -FilePath '{}' -ArgumentList '{}' -Verb RunAs", ps(&exe.to_string_lossy()), ps(&line));
        let out = run(powershell(), &["-NoProfile", "-NonInteractive", "-Command", &script]).map_err(|e| FaramirError::LiveNotElevated(format!("PowerShell could not be started: {e}")))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(FaramirError::LiveNotElevated("the prompt of Windows was not accepted. Reading this machine needs administrator rights".into()))
        }
    }
}

/// Is this process elevated (an administrator who accepted the prompt, or the system)?
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        sys::is_elevated()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Starts faramir again with the same arguments, asking Windows for
/// administrator rights (the prompt of Windows is shown; the person answers it).
pub fn relaunch_elevated(args: &[String]) -> Result<(), FaramirError> {
    #[cfg(windows)]
    {
        sys::relaunch_elevated(args)
    }
    #[cfg(not(windows))]
    {
        let _ = args;
        Err(unsupported())
    }
}

/// What `--live` answers on a system that is not Windows.
pub fn unsupported() -> FaramirError {
    FaramirError::LiveUnsupported("--live reads a running Windows. On Linux, run faramir as root on the file system itself: `sudo faramir -d / -o timeline.csv`".into())
}

/// A shadow copy of the system drive, readable as a folder named as the machine.
#[derive(Debug)]
pub struct Snapshot {
    pub id: String,
    pub device: String,
    /// The folder to read: a link to the copy.
    pub folder: PathBuf,
}

impl Snapshot {
    /// Asks Windows for the copy. Needs an elevated process.
    pub fn create() -> Result<Snapshot, FaramirError> {
        #[cfg(windows)]
        {
            if !sys::is_elevated() {
                return Err(FaramirError::LiveNotElevated(
                    "reading this machine needs administrator rights: Windows keeps its registry open, and the copy faramir reads it from can only be asked for by an administrator. Start the console with \"Run as administrator\", or use `faramir --live --ui`, which asks for them".into(),
                ));
            }
            remove_stale();
            let drive = sys::system_drive();
            let (id, device) = sys::create(&drive)?;
            let folder = link_path();
            let _ = std::fs::create_dir_all(home());
            let _ = std::fs::write(note_path(), &id);
            if let Err(e) = sys::link(&device, &folder) {
                sys::remove(&id);
                let _ = std::fs::remove_file(note_path());
                return Err(FaramirError::LiveSnapshotFailed(format!("the shadow copy was made and could not be linked at {}: {e}", folder.display())));
            }
            Ok(Snapshot { id, device, folder })
        }
        #[cfg(not(windows))]
        {
            Err(unsupported())
        }
    }

    /// Removes the link and the copy. True when Windows removed the copy.
    pub fn remove(&self) -> bool {
        #[cfg(windows)]
        {
            sys::unlink(&self.folder);
            let gone = sys::remove(&self.id);
            if gone {
                let _ = std::fs::remove_file(note_path());
            }
            gone
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

/// Removes the copy a run that was killed left behind, if there is one.
pub fn remove_stale() {
    #[cfg(windows)]
    {
        if let Ok(id) = std::fs::read_to_string(note_path()) {
            let id = id.trim();
            // only what faramir itself wrote there, and only if it is the id of a copy
            if parse_created(&format!("{id}|\\\\?\\GLOBALROOT\\Device\\x")).is_some() {
                sys::remove(id);
            }
            let _ = std::fs::remove_file(note_path());
        }
        sys::unlink(&link_path());
        // (an earlier faramir linked the copy where the folder now goes)
        sys::unlink(&staged_path());
    }
    remove_staged();
}

/// The arguments this process was given, as text.
pub fn given_arguments() -> Vec<String> {
    std::env::args_os().skip(1).map(|a: OsString| a.to_string_lossy().to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_elevated_process_is_told_by_its_integrity_level() {
        let user = "\"Mandatory Label\\Medium Mandatory Level\",\"Label\",\"S-1-16-8192\",\"\"";
        let admin = "\"BUILTIN\\Administrators\",\"Alias\",\"S-1-5-32-544\",\"Group used for deny only\"\n\"Mandatory Label\\High Mandatory Level\",\"Label\",\"S-1-16-12288\",\"\"";
        let system = "\"Mandatory Label\\System Mandatory Level\",\"Label\",\"S-1-16-16384\",\"\"";
        assert!(!is_high_integrity(user), "an administrator who has not accepted the prompt is not elevated");
        assert!(is_high_integrity(admin));
        assert!(is_high_integrity(system));
        assert!(!is_high_integrity(""));
    }

    #[test]
    fn the_copy_windows_made_is_read_from_what_the_script_prints() {
        let ok = "\r\n{3F2504E0-4F89-11D3-9A0C-0305E82C3301}|\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy12\r\n";
        assert_eq!(parse_created(ok), Some(("{3F2504E0-4F89-11D3-9A0C-0305E82C3301}".to_string(), "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy12".to_string())));
        for bad in ["", "failed|10", "{nope}|\\\\?\\GLOBALROOT\\Device\\x", "{3F2504E0-4F89-11D3-9A0C-0305E82C3301}|C:\\Windows", "{3F2504E0-4F89-11D3-9A0C-0305E82C3301}"] {
            assert_eq!(parse_created(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_argument_is_quoted_as_the_windows_command_line_wants() {
        assert_eq!(quote_arg("--ui"), "--ui");
        assert_eq!(quote_arg(r"C:\cases\a.faramir"), r"C:\cases\a.faramir");
        assert_eq!(quote_arg(r"C:\my cases\a.faramir"), r#""C:\my cases\a.faramir""#);
        assert_eq!(quote_arg(r"C:\my cases\"), r#""C:\my cases\\""#, "a backslash before the closing quote is doubled");
        assert_eq!(quote_arg(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote_arg(""), "\"\"");
    }

    #[test]
    fn what_is_kept_for_a_live_reading_is_named_as_the_machine() {
        let name = machine_name();
        assert!(!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')));
        assert_eq!(staged_path().file_name().unwrap().to_string_lossy(), name);
        assert_ne!(link_path(), staged_path(), "the link to the shadow copy is not the folder that is read");
        assert_eq!(default_case().extension().unwrap(), "faramir");
        assert!(default_case().starts_with(home()));
    }

    /// What is read of a volume that is a folder is what is taken out of a disk
    /// image: the hives with their logs, each user's hives named after the
    /// user, the tasks, the Startup folders. What is not read is not copied.
    #[test]
    fn what_is_read_of_a_volume_is_copied_out_of_it() {
        let root = std::env::temp_dir().join(format!("faramir-live-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (volume, staged) = (root.join("volume"), root.join("staged").join("partition_0"));
        let put = |rel: &str| {
            let p = volume.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"x").unwrap();
        };
        for rel in [
            "Windows/System32/config/SOFTWARE",
            "Windows/System32/config/SOFTWARE.LOG1",
            "Windows/System32/config/SYSTEM",
            "Windows/System32/config/BBI",
            "Windows/System32/Tasks/Microsoft/Updater",
            "Windows/notepad.exe",
            "Users/ana/NTUSER.DAT",
            "Users/ana/ntuser.dat.LOG1",
            "Users/ana/Documents/report.docx",
            "Users/ana/AppData/Local/Microsoft/Windows/UsrClass.dat",
            "Users/ana/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/u.lnk",
            "ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/all.lnk",
        ] {
            put(rel);
        }
        let n = crate::ingest::image::stage_live(&volume, &staged).unwrap();
        for rel in ["config/SOFTWARE", "config/SOFTWARE.LOG1", "config/SYSTEM", "Users/ana_NTUSER.DAT", "Users/ana_ntuser.dat.LOG1", "Users/ana_UsrClass.dat", "System32_Tasks/Microsoft/Updater", "Users/ana/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/u.lnk", "ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/all.lnk"] {
            assert!(staged.join(rel).is_file(), "{rel} was not copied");
        }
        for rel in ["config/BBI", "Users/ana/Documents/report.docx", "Windows/notepad.exe", "notepad.exe"] {
            assert!(!staged.join(rel).exists(), "{rel} is not read and was copied");
        }
        assert_eq!(n, 9);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// How long copying out of the real system drive takes, without the
    /// registry (it is open: that is what the shadow copy is for). By hand:
    /// `cargo test --release --lib live -- --ignored --nocapture`.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn by_hand_how_long_the_copy_of_this_drive_takes() {
        let to = std::env::temp_dir().join(format!("faramir-live-drive-{}", std::process::id()));
        let started = std::time::Instant::now();
        let n = crate::ingest::image::stage_live(Path::new("C:\\"), &to.join("partition_0")).unwrap();
        println!("{n} file(s) in {:.1}s", started.elapsed().as_secs_f64());
        let _ = std::fs::remove_dir_all(&to);
    }

    /// Not elevated, nothing is asked of Windows: the error says what to do.
    #[cfg(windows)]
    #[test]
    fn without_administrator_rights_no_copy_is_asked_for() {
        if is_elevated() {
            return;
        }
        let e = Snapshot::create().unwrap_err();
        assert_eq!(e.code(), "ERR_LIVE_NOT_ELEVATED");
        assert!(e.to_string().contains("administrator"));
    }
}
