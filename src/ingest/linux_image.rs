//! What faramir takes from a Linux volume.
//!
//! The volume itself (ext2/3/4 or XFS, on a partition or on an LVM logical
//! volume) is read by the evidencefs crate, which hands it over as a file
//! system read in place. This module is faramir's part: the persistence
//! surface, the list of places where Linux starts things on its own, copied
//! into a staging folder that the parsers then read like any mounted evidence.
//! Links are followed to the file they name (a unit enabled through a `.wants`
//! link is the unit), never into another directory.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use evidencefs::{Entry, EntryKind, FileSystem};

use crate::errors::FaramirError;
use crate::windows::diag;

/// Largest single file copied out (units, crontabs and keys are tiny; this guards against a stray blob).
pub const MAX_FILE_BYTES: u64 = 16 << 20;
/// Deepest directory recursion below a listed directory.
pub const MAX_DEPTH: usize = 8;
/// Files copied per volume before stopping.
pub const MAX_FILES: usize = 50_000;
/// Links followed to reach one file.
const MAX_LINK_HOPS: usize = 16;

/// Directories copied recursively.
pub const LINUX_DIRS: &[&str] = &[
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/var/spool/cron",
    "/etc/systemd/system",
    "/etc/systemd/user",
    "/usr/lib/systemd/system",
    "/usr/lib/systemd/user",
    "/lib/systemd/system",
    "/run/systemd/system",
    "/etc/systemd/system-generators",
    "/usr/lib/systemd/system-generators",
    "/lib/systemd/system-generators",
    "/etc/init.d",
    "/etc/profile.d",
    "/etc/zsh",
    "/etc/ssh/sshd_config.d",
    "/etc/sudoers.d",
    "/etc/pam.d",
    "/etc/udev/rules.d",
    "/usr/lib/udev/rules.d",
    "/lib/udev/rules.d",
    "/etc/modules-load.d",
    "/etc/modprobe.d",
    "/etc/apt/apt.conf.d",
    "/etc/xdg/autostart",
    // the second pass over the catalogue
    "/var/spool/at",
    "/var/spool/atjobs",
    "/etc/rc.d",
    "/etc/update-motd.d",
    "/etc/NetworkManager/dispatcher.d",
    "/etc/network/if-pre-up.d",
    "/etc/network/if-up.d",
    "/etc/network/if-down.d",
    "/etc/network/if-post-down.d",
    "/etc/dhcp/dhclient-enter-hooks.d",
    "/etc/dhcp/dhclient-exit-hooks.d",
    "/etc/ld.so.conf.d",
    "/etc/sysctl.d",
    "/etc/X11/Xsession.d",
    "/etc/logrotate.d",
    "/etc/polkit-1/rules.d",
    "/etc/polkit-1/localauthority",
    "/var/lib/polkit-1/localauthority",
    "/usr/lib/yum-plugins",
    "/etc/default/grub.d",
];

/// Single files copied when present.
pub const LINUX_FILES: &[&str] = &[
    "/etc/crontab",
    "/etc/anacrontab",
    "/etc/rc.local",
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/environment",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/sysctl.conf",
    "/etc/ssh/sshrc",
    "/etc/logrotate.conf",
    "/etc/gitconfig",
    "/etc/default/grub",
    "/boot/grub/grub.cfg",
    "/boot/grub2/grub.cfg",
    "/etc/ssh/sshd_config",
    "/etc/sudoers",
    "/etc/modules",
    "/etc/passwd",
    "/etc/hostname",
    "/etc/os-release",
];

/// Files looked for in every home directory (and `/root`).
pub const HOME_FILES: &[&str] = &[".bashrc", ".profile", ".bash_profile", ".bash_login", ".zshrc", ".zprofile", ".ssh/authorized_keys", ".ssh/authorized_keys2", ".ssh/rc", ".bash_logout", ".zshenv", ".zlogin", ".xprofile", ".xsession", ".xinitrc", ".gitconfig", ".config/git/config"];
/// Directories looked for in every home directory.
pub const HOME_DIRS: &[&str] = &[".config/autostart", ".config/systemd/user"];

/// Progress of one volume's extraction.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Extracted {
    pub files: usize,
    pub bytes: u64,
    pub skipped_large: usize,
    pub errors: usize,
    pub hostname: Option<String>,
}

/// The entry a path names once every link on the way is followed: a link to an
/// absolute or a relative place, in any component, up to [`MAX_LINK_HOPS`] of
/// them. `None` when nothing is there or the links go round.
pub fn resolve(fs: &dyn FileSystem, path: &str) -> Option<Entry> {
    // the components still to walk, the next one last
    let mut pending: Vec<String> = path.split('/').filter(|c| !c.is_empty()).rev().map(String::from).collect();
    let mut at = String::new();
    let mut found: Option<Entry> = None;
    let mut hops = 0;
    while let Some(component) = pending.pop() {
        match component.as_str() {
            "." => continue,
            ".." => {
                at.truncate(at.rfind('/').unwrap_or(0));
                found = None;
                continue;
            }
            _ => {}
        }
        let candidate = format!("{at}/{component}");
        let entry = fs.metadata(&candidate).ok()?;
        if entry.kind == EntryKind::Symlink {
            hops += 1;
            if hops > MAX_LINK_HOPS {
                return None;
            }
            let target = entry.link_target.clone()?;
            if target.starts_with('/') {
                at.clear();
            }
            pending.extend(target.split('/').filter(|c| !c.is_empty()).rev().map(String::from));
            found = None;
            continue;
        }
        at = candidate;
        found = Some(entry);
    }
    match found {
        Some(e) => Some(e),
        None => fs.metadata(if at.is_empty() { "/" } else { &at }).ok(),
    }
}

/// `/lib`, `/bin`, `/sbin` pointing into `/usr` (usr-merge): their contents
/// are reached through `/usr/…`, so the duplicates are not copied.
fn usr_merged(fs: &dyn FileSystem, dir: &str) -> bool {
    ["/lib", "/bin", "/sbin", "/lib64"].iter().any(|top| (dir == *top || dir.starts_with(&format!("{top}/"))) && fs.metadata(top).is_ok_and(|e| e.kind == EntryKind::Symlink))
}

struct Copier<'a> {
    fs: &'a dyn FileSystem,
    out: &'a Path,
    label: &'a str,
    stats: Extracted,
    seen: HashSet<String>,
}

impl Copier<'_> {
    fn dest(&self, linux_path: &str) -> PathBuf {
        // (a name of the volume is the image's word: nothing in it leaves `out`)
        match super::safe_linux_relative(linux_path) {
            Some(rel) => self.out.join(rel),
            None => self.out.to_path_buf(),
        }
    }

    /// One file, at the path it is cited by (a link is copied as the file it names).
    fn copy_file(&mut self, linux_path: &str) {
        self.copy_file_up_to(linux_path, MAX_FILE_BYTES);
    }

    fn copy_file_up_to(&mut self, linux_path: &str, max: u64) {
        if self.stats.files >= MAX_FILES || !self.seen.insert(linux_path.to_string()) {
            return;
        }
        // absent, or a dangling link: nothing to copy
        let Some(entry) = resolve(self.fs, linux_path).filter(|e| e.kind == EntryKind::File && !e.deleted) else { return };
        if entry.size > max {
            self.stats.skipped_large += 1;
            diag::record(FaramirError::LinuxExtractError(format!("{}: {linux_path} is {} bytes, above the {} MB limit", self.label, entry.size, max >> 20)));
            return;
        }
        let dest = self.dest(linux_path);
        match evidencefs::extract_file(self.fs, &entry.path, None, &dest, true, None) {
            Ok(n) => {
                self.stats.files += 1;
                self.stats.bytes += n;
            }
            Err(e) => {
                self.stats.errors += 1;
                diag::record(FaramirError::LinuxExtractError(format!("{}: {linux_path}: {e}", self.label)));
            }
        }
    }

    /// The initramfs files of `/boot`: larger than anything else that is taken.
    fn copy_initramfs(&mut self) {
        let Some(boot) = resolve(self.fs, "/boot").filter(|e| e.kind == EntryKind::Dir) else { return };
        for child in self.fs.read_dir(&boot.path).unwrap_or_default() {
            let path = format!("/boot/{}", child.name);
            if !child.deleted && crate::parsers::linux::initramfs::is_initramfs(&path) {
                self.copy_file_up_to(&path, crate::parsers::linux::initramfs::MAX_INITRAMFS_BYTES);
            }
        }
    }

    /// A directory and what is under it. `profile`: a browser's profile, of which
    /// only the extension files are taken.
    fn copy_dir(&mut self, linux_dir: &str, depth: usize, profile: bool) {
        if depth > MAX_DEPTH || self.stats.files >= MAX_FILES {
            return;
        }
        let Some(dir) = resolve(self.fs, linux_dir).filter(|e| e.kind == EntryKind::Dir) else { return };
        let under_extensions = profile && linux_dir.to_lowercase().contains("/extensions/");
        for child in self.fs.read_dir(&dir.path).unwrap_or_default() {
            if child.deleted || child.name == "." || child.name == ".." {
                continue;
            }
            let path = format!("{}/{}", linux_dir.trim_end_matches('/'), child.name);
            // what the name leads to; a link to a directory is not followed
            let kind = match child.kind {
                EntryKind::Symlink => match resolve(self.fs, &child.path).map(|e| e.kind) {
                    Some(EntryKind::File) => EntryKind::File,
                    _ => continue,
                },
                other => other,
            };
            match kind {
                EntryKind::Dir if !(profile && crate::browser_ext::is_profile_dir_skipped(&child.name)) => self.copy_dir(&path, depth + 1, profile),
                EntryKind::File if !profile || crate::browser_ext::is_profile_file_wanted(&child.name, under_extensions) => self.copy_file(&path),
                _ => {}
            }
        }
    }
}

/// Copies the persistence surface of a Linux volume into `out_dir`, keeping
/// the tree, and says how much it took and what the host calls itself.
pub fn stage_linux(fs: &dyn FileSystem, out_dir: &Path, label: &str) -> Extracted {
    if let Err(e) = std::fs::create_dir_all(out_dir) {
        diag::record(FaramirError::StagingDirFailed(format!("{}: {e}", out_dir.display())));
        return Extracted::default();
    }
    let mut c = Copier { fs, out: out_dir, label, stats: Extracted::default(), seen: HashSet::new() };
    for f in LINUX_FILES {
        c.copy_file(f);
    }
    for d in LINUX_DIRS {
        if !usr_merged(fs, d) {
            c.copy_dir(d, 0, false);
        }
    }
    c.copy_initramfs();
    let mut homes: Vec<String> = vec!["/root".to_string()];
    homes.extend(fs.read_dir("/home").unwrap_or_default().into_iter().filter(|e| e.kind == EntryKind::Dir && !e.deleted).map(|e| format!("/home/{}", e.name)));
    for h in homes {
        for f in HOME_FILES {
            c.copy_file(&format!("{h}/{f}"));
        }
        for d in HOME_DIRS {
            c.copy_dir(&format!("{h}/{d}"), 0, false);
        }
        for d in crate::browser_ext::LINUX_BROWSER_HOME_DIRS {
            c.copy_dir(&format!("{h}/{d}"), 0, true);
        }
    }
    for d in crate::browser_ext::LINUX_BROWSER_POLICY_DIRS {
        c.copy_dir(d, 0, false);
    }
    c.stats.hostname = resolve(fs, "/etc/hostname").and_then(|e| fs.read_to_string(&e.path, 4096).ok()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    // (what the readers noted on the way is theirs: a file that could not be copied was said above)
    let _ = evidencefs::diag::drain();
    c.stats
}

/// Staging folder name for a Linux volume, or for a logical volume `(group,
/// name)` of an LVM partition; `_linux` is what the CLI keys on.
pub fn linux_dir_name(part_idx: usize, lv: Option<(&str, &str)>) -> String {
    match lv {
        Some((vg, name)) => format!("partition_{part_idx}_lvm_{}_{}_linux", sanitize(vg), sanitize(name)),
        None => format!("partition_{part_idx}_linux"),
    }
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' }).collect()
}

/// Is this staging folder a Linux volume written by [`linux_dir_name`]?
pub fn is_linux_volume_dir(name: &str) -> bool {
    name.starts_with("partition_") && name.ends_with("_linux")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_folder_names() {
        assert_eq!(linux_dir_name(1, None), "partition_1_linux");
        assert_eq!(linux_dir_name(0, Some(("ubuntu-vg", "root lv"))), "partition_0_lvm_ubuntu-vg_root_lv_linux");
        assert!(is_linux_volume_dir("partition_2_linux") && is_linux_volume_dir("partition_0_lvm_vg_root_linux"));
        assert!(!is_linux_volume_dir("partition_0") && !is_linux_volume_dir("partition_0_vss_1"));
    }
}
