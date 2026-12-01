//! Linux volumes inside disk images: ext2/ext3/ext4 partitions, plain or
//! inside LVM, with the persistence surface copied out into a staging
//! folder laid out like the original root (`etc/`, `home/`, `usr/lib/…`).
//!
//! The partition walk, the ext4 reader and the LVM handling follow masstin's
//! `parse_image_linux`; the differences are a shared reader instead of a raw
//! pointer, logical volumes read in place instead of dumped to a temp file,
//! and XFS, btrfs and LUKS volumes reported rather than passed over quietly.

use std::sync::{Arc, Mutex};
use std::collections::HashSet;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};


use ext4_view::{Ext4, Ext4Read};

use crate::errors::FaramirError;
use crate::windows::diag;

/// GPT type GUID of a Linux file system partition (0FC63DAF-8483-4772-8E79-3D69D8477DE4).
pub const GPT_LINUX_FS_GUID: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];
/// GPT type GUID of a Linux LVM partition (E6D6D379-F507-44C2-A23C-238F2A3DF928).
pub const GPT_LINUX_LVM_GUID: [u8; 16] = [
    0x79, 0xD3, 0xD6, 0xE6, 0x07, 0xF5, 0xC2, 0x44, 0xA2, 0x3C, 0x23, 0x8F, 0x2A, 0x3D, 0xF9, 0x28,
];
const EXT_SUPER_MAGIC: u16 = 0xEF53;
/// Largest single file copied out (units, crontabs and keys are tiny; this guards against a stray blob).
pub const MAX_FILE_BYTES: u64 = 16 << 20;
/// Deepest directory recursion below a listed directory.
pub const MAX_DEPTH: usize = 8;
/// Files copied per volume before stopping.
pub const MAX_FILES: usize = 50_000;

// ─── a reader several consumers can share ────────────────────────────────────

/// Clonable handle over one `Read + Seek`, so the NTFS extractor, the VSS
/// walker and the ext4 reader (which wants to own its reader) can all use
/// the same image without copying it. Every call seeks explicitly, so the
/// shared position never leaks between users.
pub struct SharedReader<R> {
    inner: Arc<Mutex<R>>,
    len: u64,
    offset: u64,
    pos: u64,
}

impl<R> Clone for SharedReader<R> {
    fn clone(&self) -> Self {
        SharedReader { inner: Arc::clone(&self.inner), offset: self.offset, len: self.len, pos: 0 }
    }
}

impl<R: Read + Seek> SharedReader<R> {
    pub fn new(mut reader: R) -> Self {
        let len = reader.seek(SeekFrom::End(0)).unwrap_or(0);
        SharedReader { inner: Arc::new(Mutex::new(reader)), offset: 0, len, pos: 0 }
    }

    /// A view starting `offset` bytes further in (a partition, a physical volume).
    pub fn at(&self, offset: u64) -> Self {
        SharedReader { inner: Arc::clone(&self.inner), offset: self.offset + offset, len: self.len.saturating_sub(offset), pos: 0 }
    }

    /// Absolute read, independent of the cursor.
    pub fn read_at(&self, start: u64, dst: &mut [u8]) -> io::Result<()> {
        let mut r = self.inner.lock().map_err(|_| io::Error::other("reader lock poisoned"))?;
        r.seek(SeekFrom::Start(self.offset + start))?;
        r.read_exact(dst)
    }
}

impl<R: Read + Seek> Read for SharedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut r = self.inner.lock().map_err(|_| io::Error::other("reader lock poisoned"))?;
        r.seek(SeekFrom::Start(self.offset + self.pos))?;
        let n = r.read(buf)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for SharedReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.pos = match pos {
            SeekFrom::Start(p) => p,
            SeekFrom::Current(d) => self.pos.checked_add_signed(d).ok_or_else(|| io::Error::other("seek before start"))?,
            SeekFrom::End(d) => {
                let end = self.inner.lock().map_err(|_| io::Error::other("reader lock poisoned"))?.seek(SeekFrom::End(0))?;
                end.saturating_sub(self.offset).checked_add_signed(d).ok_or_else(|| io::Error::other("seek before start"))?
            }
        };
        Ok(self.pos)
    }
}

/// The XFS driver wants a block device that answers positioned reads from a
/// shared reference; the mutex inside makes that the same call.
impl<R: Read + Seek + Send + 'static> fs_core::BlockRead for SharedReader<R> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> fs_core::Result<()> {
        SharedReader::read_at(self, offset, buf).map_err(fs_core::Error::Io)
    }

    fn size_bytes(&self) -> u64 {
        self.len
    }
}

impl<R: Read + Seek + 'static> Ext4Read for SharedReader<R> {
    fn read(&mut self, start_byte: u64, dst: &mut [u8]) -> Result<(), Box<dyn core::error::Error + Send + Sync + 'static>> {
        self.read_at(start_byte, dst).map_err(|e| -> Box<dyn core::error::Error + Send + Sync + 'static> { Box::new(e) })
    }
}

// ─── what is on a volume ─────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeKind {
    Ntfs,
    BitLocker,
    Ext,
    Xfs,
    Btrfs,
    F2fs,
    Swap,
    Lvm,
    Luks,
    Fat,
    Unknown,
}

impl VolumeKind {
    pub fn label(&self) -> &'static str {
        match self {
            VolumeKind::Ntfs => "NTFS",
            VolumeKind::BitLocker => "BitLocker",
            VolumeKind::Ext => "ext2/3/4",
            VolumeKind::Xfs => "XFS",
            VolumeKind::Btrfs => "btrfs",
            VolumeKind::F2fs => "F2FS",
            VolumeKind::Swap => "swap",
            VolumeKind::Lvm => "LVM2",
            VolumeKind::Luks => "LUKS",
            VolumeKind::Fat => "FAT",
            VolumeKind::Unknown => "unknown",
        }
    }

    /// Linux file systems Faramir reads today.
    pub fn is_readable_linux(&self) -> bool {
        matches!(self, VolumeKind::Ext | VolumeKind::Xfs)
    }

    /// Linux volumes recognised but not read (reported, never silent).
    pub fn is_unsupported_linux(&self) -> bool {
        matches!(self, VolumeKind::Btrfs | VolumeKind::F2fs)
    }
}

fn bytes_at<R: Read + Seek>(r: &SharedReader<R>, off: u64, n: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; n];
    r.read_at(off, &mut b).ok().map(|_| b)
}

/// Identify a volume by its on-disk signatures.
pub fn sniff<R: Read + Seek>(r: &SharedReader<R>, offset: u64) -> VolumeKind {
    let v = r.at(offset);
    if let Some(b) = bytes_at(&v, 0, 11) {
        if &b[3..11] == b"NTFS    " {
            return VolumeKind::Ntfs;
        }
        if &b[3..11] == b"-FVE-FS-" {
            return VolumeKind::BitLocker;
        }
        if &b[..4] == b"XFSB" {
            return VolumeKind::Xfs;
        }
        if &b[..6] == b"LUKS\xba\xbe" {
            return VolumeKind::Luks;
        }
    }
    if let Some(b) = bytes_at(&v, 0x438, 2) {
        if u16::from_le_bytes([b[0], b[1]]) == EXT_SUPER_MAGIC {
            return VolumeKind::Ext;
        }
    }
    if let Some(b) = bytes_at(&v, 512, 8) {
        if &b == b"LABELONE" {
            return VolumeKind::Lvm;
        }
    }
    if let Some(b) = bytes_at(&v, 0x10040, 8) {
        if &b == b"_BHRfS_M" {
            return VolumeKind::Btrfs;
        }
    }
    if let Some(b) = bytes_at(&v, 0x400, 4) {
        if b == [0x10, 0x20, 0xF5, 0xF2] {
            return VolumeKind::F2fs;
        }
    }
    if let Some(b) = bytes_at(&v, 4096 - 10, 10) {
        if &b == b"SWAPSPACE2" {
            return VolumeKind::Swap;
        }
    }
    if let Some(b) = bytes_at(&v, 0x36, 8) {
        if b.starts_with(b"FAT") {
            return VolumeKind::Fat;
        }
    }
    if let Some(b) = bytes_at(&v, 0x52, 8) {
        if b.starts_with(b"FAT32") {
            return VolumeKind::Fat;
        }
    }
    VolumeKind::Unknown
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    pub offset: u64,
    pub size: u64,
    pub kind: VolumeKind,
    /// `gpt`, `mbr` or `whole` (no partition table, the image is a volume).
    pub table: &'static str,
}

/// Every partition of the image with what it holds. GPT entries of any type
/// GUID and MBR entries of any type are sniffed; an image with no table is
/// sniffed at offset 0.
pub fn list_volumes<R: Read + Seek>(r: &SharedReader<R>, image_size: u64) -> Vec<Volume> {
    let mut out = Vec::new();
    let Some(mbr) = bytes_at(r, 0, 512) else { return out };
    if mbr[510] == 0x55 && mbr[511] == 0xAA {
        if mbr[446 + 4] == 0xEE {
            if let Some(h) = bytes_at(r, 512, 92) {
                if &h[..8] == b"EFI PART" {
                    let entry_lba = u64::from_le_bytes(h[72..80].try_into().unwrap_or([0; 8]));
                    let count = u32::from_le_bytes(h[80..84].try_into().unwrap_or([0; 4]));
                    let esize = u32::from_le_bytes(h[84..88].try_into().unwrap_or([0; 4])) as u64;
                    // an entry is 128 bytes (the format allows more, in sectors at most)
                    let count = if (128..=4096).contains(&esize) { count } else { 0 };
                    for i in 0..count.min(128) as u64 {
                        let Some(e) = bytes_at(r, entry_lba.saturating_mul(512).saturating_add(i * esize), esize as usize) else { break };
                        if e[..16].iter().all(|&b| b == 0) {
                            continue;
                        }
                        let first = u64::from_le_bytes(e[32..40].try_into().unwrap_or([0; 8]));
                        let last = u64::from_le_bytes(e[40..48].try_into().unwrap_or([0; 8]));
                        let offset = first.saturating_mul(512);
                        if offset == 0 || offset >= image_size || last < first {
                            continue;
                        }
                        out.push(Volume { offset, size: (last - first).saturating_add(1).saturating_mul(512), kind: sniff(r, offset), table: "gpt" });
                    }
                }
            }
        } else {
            for i in 0..4 {
                let e = &mbr[446 + i * 16..446 + (i + 1) * 16];
                let ptype = e[4];
                let lba = u32::from_le_bytes(e[8..12].try_into().unwrap_or([0; 4])) as u64;
                let sectors = u32::from_le_bytes(e[12..16].try_into().unwrap_or([0; 4])) as u64;
                if ptype == 0 || lba == 0 || lba * 512 >= image_size {
                    continue;
                }
                out.push(Volume { offset: lba * 512, size: sectors * 512, kind: sniff(r, lba * 512), table: "mbr" });
            }
        }
    }
    if out.is_empty() {
        let kind = sniff(r, 0);
        if kind != VolumeKind::Unknown {
            out.push(Volume { offset: 0, size: image_size, kind, table: "whole" });
        }
    }
    out
}

// ─── what to copy out ────────────────────────────────────────────────────────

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
    "/etc/ssh/sshd_config",
    "/etc/sudoers",
    "/etc/modules",
    "/etc/passwd",
    "/etc/hostname",
    "/etc/os-release",
];

/// Files looked for in every home directory (and `/root`).
pub const HOME_FILES: &[&str] = &[
    ".bashrc",
    ".profile",
    ".bash_profile",
    ".bash_login",
    ".zshrc",
    ".zprofile",
    ".ssh/authorized_keys",
    ".ssh/authorized_keys2",
];
/// Directories looked for in every home directory.
pub const HOME_DIRS: &[&str] = &[".config/autostart", ".config/systemd/user"];

/// `/lib`, `/bin`, `/sbin` pointing into `/usr` (usr-merge): their contents
/// are reached through `/usr/…`, so the duplicates are not copied.
fn usr_merged(fs: &Ext4, dir: &str) -> bool {
    for top in ["/lib", "/bin", "/sbin", "/lib64"] {
        if dir == top || dir.starts_with(&format!("{top}/")) {
            return fs.symlink_metadata(top).map(|m| m.is_symlink()).unwrap_or(false);
        }
    }
    false
}

/// Progress of one volume's extraction.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Extracted {
    pub files: usize,
    pub bytes: u64,
    pub skipped_large: usize,
    pub errors: usize,
    pub hostname: Option<String>,
}

struct Copier<'a> {
    fs: &'a Ext4,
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

    fn copy_file(&mut self, linux_path: &str) {
        if self.stats.files >= MAX_FILES || !self.seen.insert(linux_path.to_string()) {
            return;
        }
        let meta = match self.fs.metadata(linux_path) {
            Ok(m) => m,
            Err(_) => return, // absent, or a dangling link: nothing to copy
        };
        if !meta.file_type().is_regular_file() {
            return;
        }
        if meta.len() > MAX_FILE_BYTES {
            self.stats.skipped_large += 1;
            diag::record(FaramirError::LinuxExtractError(format!(
                "{}: {linux_path} is {} bytes, above the {} MB limit",
                self.label,
                meta.len(),
                MAX_FILE_BYTES >> 20
            )));
            return;
        }
        match self.fs.read(linux_path) {
            Ok(data) => {
                let dest = self.dest(linux_path);
                if let Some(p) = dest.parent() {
                    let _ = std::fs::create_dir_all(p);
                }
                match std::fs::write(&dest, &data) {
                    Ok(()) => {
                        self.stats.files += 1;
                        self.stats.bytes += data.len() as u64;
                        let secs = meta.modified().seconds();
                        if let Some(t) = std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(secs.max(0) as u64)) {
                            let _ = std::fs::File::options().write(true).open(&dest).and_then(|f| f.set_modified(t));
                        }
                    }
                    Err(e) => {
                        self.stats.errors += 1;
                        diag::record(FaramirError::LinuxExtractError(format!("{}: {linux_path} -> {}: {e}", self.label, dest.display())));
                    }
                }
            }
            Err(e) => {
                self.stats.errors += 1;
                diag::record(FaramirError::LinuxExtractError(format!("{}: {linux_path}: {e}", self.label)));
            }
        }
    }

    fn copy_dir(&mut self, linux_dir: &str, depth: usize) {
        self.copy_dir_inner(linux_dir, depth, false);
    }

    /// A browser profile tree: only extension files, caches skipped.
    fn copy_profile_dir(&mut self, linux_dir: &str) {
        self.copy_dir_inner(linux_dir, 0, true);
    }

    fn copy_dir_inner(&mut self, linux_dir: &str, depth: usize, profile: bool) {
        if depth > MAX_DEPTH || self.stats.files >= MAX_FILES {
            return;
        }
        let entries = match self.fs.read_dir(linux_dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        let under_extensions = profile && linux_dir.to_lowercase().contains("/extensions/");
        for entry in entries.flatten() {
            let name = match entry.file_name().as_str() {
                Ok(s) => s.to_string(),
                Err(_) => continue,
            };
            if name == "." || name == ".." {
                continue;
            }
            let path = format!("{}/{}", linux_dir.trim_end_matches('/'), name);
            // follow links to files (unit `.wants` entries) but not to directories
            let meta = match self.fs.metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.is_dir() {
                if profile && crate::browser_ext::is_profile_dir_skipped(&name) {
                    continue;
                }
                let is_link = self.fs.symlink_metadata(&path).map(|m| m.is_symlink()).unwrap_or(false);
                if !is_link {
                    self.copy_dir_inner(&path, depth + 1, profile);
                }
            } else if meta.file_type().is_regular_file() {
                if profile && !crate::browser_ext::is_profile_file_wanted(&name, under_extensions) {
                    continue;
                }
                self.copy_file(&path);
            }
        }
    }
}

/// Copy the persistence surface of an ext file system (at `offset` inside
/// `reader`) under `out_dir`, keeping the original tree.
pub fn extract_from_ext<R: Read + Seek + 'static>(reader: &SharedReader<R>, offset: u64, out_dir: &Path, label: &str) -> Result<Extracted, FaramirError> {
    let fs = Ext4::load(Box::new(reader.at(offset))).map_err(|e| FaramirError::ExtParseError(format!("{label}: {e}")))?;
    extract_from_fs(&fs, out_dir, label)
}

/// Same, for an already-open file system (logical volumes come here).
pub fn extract_from_fs(fs: &Ext4, out_dir: &Path, label: &str) -> Result<Extracted, FaramirError> {
    std::fs::create_dir_all(out_dir).map_err(|e| FaramirError::StagingDirFailed(format!("{}: {e}", out_dir.display())))?;
    let mut c = Copier { fs, out: out_dir, label, stats: Extracted::default(), seen: HashSet::new() };
    for f in LINUX_FILES {
        c.copy_file(f);
    }
    for d in LINUX_DIRS {
        if usr_merged(fs, d) {
            continue;
        }
        c.copy_dir(d, 0);
    }
    let mut homes: Vec<String> = vec!["/root".to_string()];
    if let Ok(entries) = fs.read_dir("/home") {
        for e in entries.flatten() {
            if let Ok(n) = e.file_name().as_str() {
                if n != "." && n != ".." && e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    homes.push(format!("/home/{n}"));
                }
            }
        }
    }
    for h in homes {
        for f in HOME_FILES {
            c.copy_file(&format!("{h}/{f}"));
        }
        for d in HOME_DIRS {
            c.copy_dir(&format!("{h}/{d}"), 0);
        }
        for d in crate::browser_ext::LINUX_BROWSER_HOME_DIRS {
            c.copy_profile_dir(&format!("{h}/{d}"));
        }
    }
    for d in crate::browser_ext::LINUX_BROWSER_POLICY_DIRS {
        c.copy_dir(d, 0);
    }
    c.stats.hostname = fs.read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    Ok(c.stats)
}

// ─── LVM ─────────────────────────────────────────────────────────────────────

/// Linear logical volume read in place: every access re-resolves the
/// extent map through the `lvm2` crate (cheap, no I/O) and reads from the
/// shared image. Striped, mirrored and thin layouts fail at seek time and
/// are reported by the caller.
struct LvReader<R: Read + Seek> {
    lvm: Arc<lvm2::Lvm2>,
    name: String,
    pv: SharedReader<R>,
}

impl<R: Read + Seek + 'static> Ext4Read for LvReader<R> {
    fn read(&mut self, start_byte: u64, dst: &mut [u8]) -> Result<(), Box<dyn core::error::Error + Send + Sync + 'static>> {
        let boxed = |e: String| -> Box<dyn core::error::Error + Send + Sync + 'static> { Box::new(io::Error::other(e)) };
        let mut lv = self.lvm.open_lv_by_name(&self.name, self.pv.clone()).ok_or_else(|| boxed(format!("LV {} vanished", self.name)))?;
        lv.seek(SeekFrom::Start(start_byte)).map_err(|e| boxed(e.to_string()))?;
        lv.read_exact(dst).map_err(|e| boxed(e.to_string()))?;
        Ok(())
    }
}

/// One logical volume of a physical volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalVolume {
    pub vg: String,
    pub name: String,
    pub size: u64,
    pub kind: VolumeKind,
}

/// What the LVM parser takes on trust, checked: the label's offset to the
/// physical volume header lies inside the label sector, the first metadata
/// area lies inside the image, and the metadata text it points at is of a size
/// LVM writes (a few KiB to a few MiB), not whatever the header says.
fn lvm_label_is_sane<R: Read + Seek>(reader: &SharedReader<R>, pv_offset: u64) -> Result<(), String> {
    const MAX_METADATA: u64 = 64 << 20;
    let le32 = |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize;
    let le64 = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]));
    let label = bytes_at(reader, pv_offset + 512, 512).ok_or("the label sector cannot be read")?;
    if &label[..8] != b"LABELONE" {
        return Err("no LVM label".to_string());
    }
    // label header: id[8] sector[8] crc[4] offset[4] type[8]; then the PV header:
    // uuid[32] size[8], data areas (offset, size)… ended by a zero pair, metadata
    // areas (offset, size)… ended by a zero pair
    let pvh = le32(&label, 20);
    if !(32..=512 - 40 - 16).contains(&pvh) {
        return Err(format!("the label points {pvh} bytes into its sector for the volume header"));
    }
    let mut at = pvh + 40;
    while at + 16 <= 512 && (le64(&label, at) != 0 || le64(&label, at + 8) != 0) {
        at += 16;
    }
    at += 16;
    if at + 16 > 512 {
        return Err("the volume header names no metadata area".to_string());
    }
    let (mda_offset, mda_size) = (le64(&label, at), le64(&label, at + 8));
    if mda_offset == 0 || mda_size == 0 {
        return Err("the volume header names no metadata area".to_string());
    }
    let Some(mda_at) = pv_offset.checked_add(mda_offset) else { return Err("the metadata area lies outside the image".to_string()) };
    let mda = bytes_at(reader, mda_at, 512).ok_or("the metadata area lies outside the image")?;
    // metadata area header: crc[4] magic[16] version[4] start[8] size[8], then
    // locations (offset[8] size[8] crc[4] flags[4])… ended by a zero one
    let mut loc = 40;
    while loc + 24 <= 512 {
        let (o, s) = (le64(&mda, loc), le64(&mda, loc + 8));
        if o == 0 && s == 0 {
            break;
        }
        if s > MAX_METADATA {
            return Err(format!("the metadata is said to be {s} bytes long"));
        }
        loc += 24;
    }
    Ok(())
}

/// Open the LVM physical volume at `offset` and describe its logical volumes.
pub fn list_logical_volumes<R: Read + Seek + 'static>(reader: &SharedReader<R>, offset: u64, label: &str) -> Result<(Arc<lvm2::Lvm2>, Vec<LogicalVolume>), FaramirError> {
    let pv = reader.at(offset);
    // The parser trusts the label: an offset past its sector makes it panic, and
    // it reads as much metadata as the header claims. Both are checked first.
    lvm_label_is_sane(reader, offset).map_err(|e| FaramirError::LvmParseError(format!("{label}: {e}")))?;
    let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lvm2::Lvm2::open(pv.clone())));
    let lvm = match opened {
        Ok(r) => r.map_err(|e| FaramirError::LvmParseError(format!("{label}: {e:?}")))?,
        Err(_) => return Err(FaramirError::LvmParseError(format!("{label}: the LVM metadata is damaged (its parser gave up)"))),
    };
    let lvm = Arc::new(lvm);
    let mut out = Vec::new();
    for lv in lvm.lvs() {
        let size = lv.size_in_extents() * lvm.extent_size();
        let name = lv.name().to_string();
        let kind = match lvm.open_lv_by_name(&name, pv.clone()) {
            Some(mut open) => {
                let mut magic = [0u8; 2];
                let ext = open.seek(SeekFrom::Start(0x438)).is_ok() && open.read_exact(&mut magic).is_ok() && u16::from_le_bytes(magic) == EXT_SUPER_MAGIC;
                if ext {
                    VolumeKind::Ext
                } else {
                    let mut head = [0u8; 4];
                    if open.seek(SeekFrom::Start(0)).is_ok() && open.read_exact(&mut head).is_ok() && &head == b"XFSB" {
                        VolumeKind::Xfs
                    } else {
                        VolumeKind::Unknown
                    }
                }
            }
            None => VolumeKind::Unknown,
        };
        out.push(LogicalVolume { vg: lvm.vg_name().to_string(), name, size, kind });
    }
    Ok((lvm, out))
}

impl<R: Read + Seek + Send + 'static> fs_core::BlockRead for LvReader<R> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> fs_core::Result<()> {
        let mut lv = self.lvm.open_lv_by_name(&self.name, self.pv.clone()).ok_or_else(|| fs_core::Error::Io(io::Error::other(format!("LV {} vanished", self.name))))?;
        lv.seek(SeekFrom::Start(offset)).map_err(fs_core::Error::Io)?;
        lv.read_exact(buf).map_err(fs_core::Error::Io)
    }

    fn size_bytes(&self) -> u64 {
        self.lvm.lvs().find(|l| l.name() == self.name).map(|l| l.size_in_extents() * self.lvm.extent_size()).unwrap_or(0)
    }
}

/// A logical volume as a block device, for the XFS driver.
pub fn lv_block_device<R: Read + Seek + Send + 'static>(reader: &SharedReader<R>, offset: u64, lvm: Arc<lvm2::Lvm2>, lv: &LogicalVolume) -> Arc<dyn fs_core::BlockRead> {
    Arc::new(LvReader { lvm, name: lv.name.clone(), pv: reader.at(offset) })
}

/// A positioned reader over a logical volume, for the journal recovery.
pub fn lv_ext4_reader<R: Read + Seek + 'static>(reader: &SharedReader<R>, offset: u64, lvm: Arc<lvm2::Lvm2>, lv: &LogicalVolume) -> Box<dyn Ext4Read> {
    Box::new(LvReader { lvm, name: lv.name.clone(), pv: reader.at(offset) })
}

/// Copy the persistence surface of an ext logical volume.
pub fn extract_from_lv<R: Read + Seek + 'static>(reader: &SharedReader<R>, offset: u64, lvm: Arc<lvm2::Lvm2>, lv: &LogicalVolume, out_dir: &Path, label: &str) -> Result<Extracted, FaramirError> {
    let src = LvReader { lvm, name: lv.name.clone(), pv: reader.at(offset) };
    let fs = Ext4::load(Box::new(src)).map_err(|e| {
        let text = e.to_string();
        if text.contains("not linear") || text.contains("stripes") || text.contains("not on this PV") || text.contains("no suitable segment") {
            FaramirError::LvmUnsupportedLayout(format!("{label}: {}/{}: {text}", lv.vg, lv.name))
        } else {
            FaramirError::ExtParseError(format!("{label}: {}/{}: {text}", lv.vg, lv.name))
        }
    })?;
    extract_from_fs(&fs, out_dir, label)
}

/// Staging folder name for a Linux volume; `_linux` is what the CLI keys on.
pub fn linux_dir_name(part_idx: usize, lv: Option<&LogicalVolume>) -> String {
    match lv {
        Some(l) => format!("partition_{part_idx}_lvm_{}_{}_linux", sanitize(&l.vg), sanitize(&l.name)),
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
