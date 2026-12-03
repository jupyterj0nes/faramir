//! Hive bins found on their own in raw bytes.
//!
//! A hive is a base block and, after it, bins of 4 KiB or a multiple. A hive
//! whose base block is gone (the file was deleted and its first cluster used
//! again), or that was never in one piece on the disk, is not found by its
//! `regf` signature. Its bins are: each starts with `hbin`, says how long it
//! is and where it was in its hive, and its cells fill it exactly, which is
//! what tells a bin from other bytes that start the same way.
//!
//! The pass that looks for hives keeps every such bin that is not a bin of a
//! hive already read ([`Loose::offer`]). Afterwards they are put back where
//! each says it was ([`Loose::assemblies`]): bins that would be on top of one
//! another were of different hives, or of the same hive at different times,
//! and go to different assemblies.
//!
//! An assembly that holds the root key of its hive is written as a hive
//! ([`Loose::rebuild`]): a base block made here, the bins where they were and
//! an empty bin wherever one is missing. The techniques then read it as they
//! read any carved hive, and what they find is given with low confidence.
//!
//! An assembly without its root key is read as the free space of a hive is:
//! every key it holds, with its values when its list is in a bin that came
//! back too. A key is then a row when what is left of its path says where it was. A bin
//! knows nothing of the hive it was in, and the keys above a key are seldom
//! in the same bins, so the path is often a tail (`CurrentVersion\Run`,
//! `Services\Updater`): it is matched to the end of a persistence location,
//! and a key with an `ImagePath` and a `Start` or a `Type` is a service
//! whatever is left of its path. All of it is given with low confidence.

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use blockcarve::source::BlockSource;

use super::hive::CarvedHive;
use crate::csv_out::CONFIDENCE_LOW;
use crate::windows::deleted;
use crate::windows::hives::{filetime_to_string, HiveHeader, HiveKind};
use crate::windows::techniques::{Persistence, TechniqueId};

/// A bin longer than this is not kept (almost every bin is 4 KiB).
pub const MAX_BIN: usize = 1 << 20;
/// Bytes of bins kept in one run.
pub const MAX_KEPT_BYTES: u64 = 512 << 20;
/// A bin that says it was further than this into its hive is not placed.
pub const MAX_SPAN: usize = 256 << 20;
/// Assemblies made in one run.
pub const MAX_ASSEMBLIES: usize = 64;
/// File the kept bins are written to, under the carving folder.
pub const BINS_FILE: &str = "loose_bins.bin";
/// `source` of a row read from loose bins.
pub const SOURCE_LOOSE: &str = "carved:hbin";

const BASE_BLOCK: usize = 4096;
const HEADER: usize = 32;

/// Is this a whole bin: `hbin`, a size that can be, and cells that fill it exactly?
/// Returns where it says it was in its hive.
pub fn valid_bin(bin: &[u8]) -> Option<u32> {
    if bin.len() < HEADER || &bin[..4] != b"hbin" {
        return None;
    }
    let offset = u32::from_le_bytes(bin[4..8].try_into().ok()?);
    let size = u32::from_le_bytes(bin[8..12].try_into().ok()?) as usize;
    if size != bin.len() || !size.is_multiple_of(4096) || !offset.is_multiple_of(4096) || offset as usize > MAX_SPAN {
        return None;
    }
    let mut at = HEADER;
    while at < size {
        let cell = i32::from_le_bytes(bin.get(at..at + 4)?.try_into().ok()?).unsigned_abs() as usize;
        if cell < 8 || !cell.is_multiple_of(8) || at + cell > size {
            return None;
        }
        at += cell;
    }
    Some(offset)
}

/// The size a bin header declares, when it can be one.
fn declared_size(header: &[u8]) -> Option<usize> {
    if header.len() < HEADER || &header[..4] != b"hbin" {
        return None;
    }
    let size = u32::from_le_bytes(header[8..12].try_into().ok()?) as usize;
    (size >= 4096 && size.is_multiple_of(4096) && size <= MAX_BIN).then_some(size)
}

/// The hash of every bin of the hives under `dir` (the ones already read by other means).
pub fn bins_of_hives_under(dir: &Path) -> HashSet<u64> {
    let mut known = HashSet::new();
    for entry in walkdir::WalkDir::new(dir).into_iter().flatten().filter(|e| e.file_type().is_file()) {
        if !blockcarve::hive::starts_with_regf(entry.path()) {
            continue;
        }
        let Ok(bytes) = std::fs::read(entry.path()) else { continue };
        let mut at = BASE_BLOCK;
        while let Some(size) = bytes.get(at..at + HEADER).and_then(declared_size) {
            let Some(bin) = bytes.get(at..at + size) else { break };
            known.insert(blockcarve::content_hash(bin));
            at += size;
        }
    }
    known
}

/// One bin kept: where it was found, where it says it was in its hive, how long it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    pub found_at: u64,
    pub offset: u32,
    pub size: u32,
    /// Where its bytes are in [`BINS_FILE`].
    at: u64,
}

/// The bins one scan keeps, and what it passed over.
pub struct Loose {
    known: HashSet<u64>,
    seen: HashSet<u64>,
    path: PathBuf,
    file: Option<std::fs::File>,
    written: u64,
    pub kept: Vec<Kept>,
    /// Bins that verified.
    pub valid: usize,
    /// Of them: a bin of a hive already read.
    pub in_hives: usize,
    /// Of them: seen before in this scan.
    pub repeated: usize,
    /// Of them: not kept because [`MAX_KEPT_BYTES`] were already.
    pub over_limit: usize,
}

impl Loose {
    /// `out_dir` is where the kept bins are written; `known` the bins of the hives already read.
    pub fn new(out_dir: &Path, known: HashSet<u64>) -> Self {
        Loose { known, seen: HashSet::new(), path: out_dir.join(BINS_FILE), file: None, written: 0, kept: Vec::new(), valid: 0, in_hives: 0, repeated: 0, over_limit: 0 }
    }

    /// The bins of a hive carved whole in this scan are known from then on.
    pub fn know(&mut self, hive: &[u8]) {
        let mut at = BASE_BLOCK;
        while let Some(size) = hive.get(at..at + HEADER).and_then(declared_size) {
            let Some(bin) = hive.get(at..at + size) else { break };
            self.known.insert(blockcarve::content_hash(bin));
            at += size;
        }
    }

    /// A window that starts with `hbin`, at `offset` of the source. Returns
    /// the size of the bin when it is one (kept or not): the scan goes on after it.
    pub fn offer(&mut self, src: &mut dyn BlockSource, offset: u64, window: &[u8]) -> Option<usize> {
        let size = declared_size(window)?;
        let read;
        let bin = if size <= window.len() {
            &window[..size]
        } else {
            read = src.read_block(offset, size).ok()?;
            read.as_slice()
        };
        let at_in_hive = valid_bin(bin)?;
        self.valid += 1;
        let hash = blockcarve::content_hash(bin);
        if self.known.contains(&hash) {
            self.in_hives += 1;
        } else if !self.seen.insert(hash) {
            self.repeated += 1;
        } else if self.written + size as u64 > MAX_KEPT_BYTES {
            self.over_limit += 1;
        } else {
            if self.file.is_none() {
                if let Some(parent) = self.path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                self.file = std::fs::OpenOptions::new().create(true).truncate(true).read(true).write(true).open(&self.path).ok();
            }
            if self.file.as_mut().is_some_and(|f| f.write_all(bin).is_ok()) {
                self.kept.push(Kept { found_at: offset, offset: at_in_hive, size: size as u32, at: self.written });
                self.written += size as u64;
            }
        }
        Some(size)
    }

    /// The kept bins, put where each says it was. A file in one piece has every bin at
    /// the same distance from where it says it is in the hive, so a bin joins the
    /// assembly that has bins at that distance; a bin at a new distance (another piece
    /// of a file, or another file) joins the assembly with room for it there whose bins
    /// are nearest on the disk, and starts a new one when none has room.
    pub fn assemblies(&self) -> Vec<Vec<Kept>> {
        let mut out: Vec<Vec<Kept>> = Vec::new();
        let mut starts: Vec<Vec<i64>> = Vec::new();
        let mut bins = self.kept.clone();
        bins.sort_by_key(|b| b.found_at);
        let overlaps = |a: &Kept, b: &Kept| (a.offset as u64) < b.offset as u64 + b.size as u64 && (b.offset as u64) < a.offset as u64 + a.size as u64;
        for bin in bins {
            let start = bin.found_at as i64 - bin.offset as i64;
            let room = |a: &Vec<Kept>| !a.iter().any(|b| overlaps(b, &bin));
            let same = (0..out.len()).find(|&i| starts[i].contains(&start) && room(&out[i]));
            let nearest = || (0..out.len()).filter(|&i| room(&out[i])).min_by_key(|&i| starts[i].iter().map(|s| (s - start).unsigned_abs()).min().unwrap_or(u64::MAX));
            match same.or_else(nearest) {
                Some(i) => {
                    out[i].push(bin);
                    if !starts[i].contains(&start) {
                        starts[i].push(start);
                    }
                }
                None if out.len() < MAX_ASSEMBLIES => {
                    out.push(vec![bin]);
                    starts.push(vec![start]);
                }
                None => {}
            }
        }
        out
    }

    /// The bytes of a hive made of the bins of one assembly: a base block that says
    /// nothing and the bins where they were. With `all_free` every cell is marked
    /// free, so that what reads the free space of a hive reads all of it.
    fn image_of(&mut self, assembly: &[Kept], all_free: bool) -> Option<Vec<u8>> {
        let span = assembly.iter().map(|b| b.offset as usize + b.size as usize).max()?;
        let mut image = vec![0u8; BASE_BLOCK + span];
        image[..4].copy_from_slice(b"regf");
        // no key is the root: no path is taken as whole unless the root key itself is here
        image[0x24..0x28].copy_from_slice(&u32::MAX.to_le_bytes());
        let file = self.file.as_mut()?;
        for bin in assembly {
            let start = BASE_BLOCK + bin.offset as usize;
            file.seek(SeekFrom::Start(bin.at)).ok()?;
            file.read_exact(&mut image[start..start + bin.size as usize]).ok()?;
            let end = start + bin.size as usize;
            let mut at = start + HEADER;
            while all_free && at + 4 <= end {
                let size = i32::from_le_bytes(image[at..at + 4].try_into().ok()?).unsigned_abs();
                if size < 8 {
                    break;
                }
                image[at..at + 4].copy_from_slice(&(size as i32).to_le_bytes());
                at += size as usize;
            }
        }
        Some(image)
    }

    /// Write an assembly as a hive, when the root key of its hive is in it: the bins
    /// where they were, an empty bin wherever one is missing, and a base block that
    /// names the root key and says which hive it looks like (by the keys under the root).
    pub fn rebuild(&mut self, assembly: &[Kept], out_dir: &Path, source: &str) -> Option<CarvedHive> {
        let mut image = self.image_of(assembly, false)?;
        let span = image.len() - BASE_BLOCK;
        // the keys in use: the root, and the names of the keys right under it
        let mut root: Option<u32> = None;
        let mut keys: Vec<(u32, String)> = Vec::new();
        for bin in assembly {
            let start = BASE_BLOCK + bin.offset as usize;
            let end = start + bin.size as usize;
            let mut at = start + HEADER;
            while at + 4 <= end {
                let raw = i32::from_le_bytes(image[at..at + 4].try_into().ok()?);
                let size = raw.unsigned_abs() as usize;
                if size < 8 || at + size > end {
                    break;
                }
                let cell = &image[at + 4..at + size];
                if raw < 0 && cell.len() >= 0x4c && &cell[..2] == b"nk" {
                    let flags = u16::from_le_bytes([cell[2], cell[3]]);
                    let parent = u32::from_le_bytes(cell[0x10..0x14].try_into().ok()?);
                    let length = u16::from_le_bytes([cell[0x48], cell[0x49]]) as usize;
                    if flags & 0x0004 != 0 && root.is_none() {
                        root = Some((at - BASE_BLOCK) as u32);
                    }
                    if let Some(name) = cell.get(0x4c..0x4c + length) {
                        // (names of the keys under the root are plain ASCII)
                        keys.push((parent, name.iter().map(|&c| c as char).collect()));
                    }
                }
                at += size;
            }
        }
        let root = root?;
        let under_root: Vec<String> = keys.into_iter().filter(|(parent, _)| *parent == root).map(|(_, name)| name.to_lowercase()).collect();
        let has = |name: &str| under_root.iter().any(|n| n == name);
        let name = if under_root.iter().any(|n| n.starts_with("controlset")) {
            r"emRoot\System32\Config\SYSTEM"
        } else if has("microsoft") && has("classes") {
            r"emRoot\System32\Config\SOFTWARE"
        } else if has("sam") {
            r"\SystemRoot\System32\Config\SAM"
        } else if has("policy") {
            r"emRoot\System32\Config\SECURITY"
        } else if has("software") {
            r"\??\C:\Users\unknown\ntuser.dat"
        } else if has("local settings") {
            r"\unknown\UsrClass.dat"
        } else {
            ""
        };
        // an empty bin wherever none came back, so that the hive can be walked
        let mut covered = vec![false; span / 4096];
        for bin in assembly {
            covered[bin.offset as usize / 4096..(bin.offset as usize + bin.size as usize) / 4096].fill(true);
        }
        for (page, _) in covered.iter().enumerate().filter(|(_, c)| !**c) {
            let at = BASE_BLOCK + page * 4096;
            image[at..at + 4].copy_from_slice(b"hbin");
            image[at + 4..at + 8].copy_from_slice(&((page * 4096) as u32).to_le_bytes());
            image[at + 8..at + 12].copy_from_slice(&4096u32.to_le_bytes());
            image[at + HEADER..at + HEADER + 4].copy_from_slice(&((4096 - HEADER) as i32).to_le_bytes());
        }
        // the base block: in step with itself, version 1.5, the root key, the size
        for (at, value) in [(4usize, 1u32), (8, 1), (0x14, 1), (0x18, 5), (0x1c, 0), (0x20, 1), (0x24, root), (0x28, span as u32), (0x2c, 1)] {
            image[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (i, unit) in name.encode_utf16().take(32).enumerate() {
            image[0x30 + 2 * i..0x32 + 2 * i].copy_from_slice(&unit.to_le_bytes());
        }
        let checksum = blockcarve::hive::base_block_checksum(&image[..BASE_BLOCK]);
        image[0x1fc..0x200].copy_from_slice(&checksum.to_le_bytes());

        let first = assembly.iter().map(|b| b.found_at).min()?;
        let header = HiveHeader::parse(&image, &format!("{source}: hive bins put back")).ok()?;
        let kept: usize = assembly.iter().map(|b| b.size as usize).sum();
        let raw = blockcarve::hive::RawCarve { content_hash: blockcarve::content_hash(&image), bins: assembly.len(), declared_len: image.len(), recovered_len: BASE_BLOCK + kept, complete: false, header_patched: true, bytes: image };
        let mut hive = super::hive::write_carved(out_dir, source, first, &header, &raw).ok()?;
        hive.rebuilt = true;
        let _: HiveKind = hive.kind;
        Some(hive)
    }

    /// Write the assemblies that can be hives under `out_dir` (the caller reads them as
    /// carved hives) and, of the others, give the keys that are persistence. `source`
    /// names the image in the rows, `live` are the findings of the same evidence (what
    /// one of them already says is not said again) and `only` the technique `--action`
    /// asks for.
    pub fn read(mut self, out_dir: &Path, source: &str, live: &[Persistence], only: Option<&str>) -> LooseReport {
        let mut report = LooseReport { valid: self.valid, in_hives: self.in_hives, repeated: self.repeated, over_limit: self.over_limit, kept: self.kept.len(), ..Default::default() };
        let known: HashSet<(String, String)> = live.iter().map(|p| (p.technique.clone(), p.value.trim().to_lowercase())).collect();
        let mut said: HashSet<(String, String, String)> = HashSet::new();
        let assemblies = self.assemblies();
        report.assemblies = assemblies.len();
        for assembly in &assemblies {
            if let Some(hive) = self.rebuild(assembly, out_dir, source) {
                report.rebuilt.push(hive);
                continue;
            }
            let Some(image) = self.image_of(assembly, true) else { continue };
            let Some(scan) = blockcarve::hive_cells::scan(&image) else { continue };
            for key in scan.deleted_keys.iter().filter(|k| !scan.is_interior(k.key.offset)) {
                report.keys += 1;
                let Some((technique, access, taken_as)) = place_of(key) else { continue };
                if only.is_some_and(|t| t != technique.label()) {
                    continue;
                }
                // the bin the key is in, and where that bin was found
                let Some(bin) = assembly.iter().find(|b| (b.offset..b.offset + b.size).contains(&key.key.offset)) else { continue };
                let found_at = bin.found_at + (key.key.offset - bin.offset) as u64;
                let service = technique == TechniqueId::WindowsServices;
                for value in &key.values {
                    let Some(text) = value.text().filter(|t| deleted::looks_executable(t)) else { continue };
                    // of a service, what it runs; not the name it shows or its description
                    if service && !["ImagePath", "ServiceDll"].iter().any(|n| value.name.eq_ignore_ascii_case(n)) {
                        continue;
                    }
                    if known.contains(&(technique.label().to_string(), text.trim().to_lowercase())) {
                        report.already_live += 1;
                        continue;
                    }
                    if !said.insert((technique.label().to_string(), key.path_tail().to_lowercase(), text.to_lowercase())) {
                        report.repeated_rows += 1;
                        continue;
                    }
                    let mut path = format!("{source}: hive bin found at {:#x}: key {}\\{}", bin.found_at, key.path, value.name);
                    if let Some(whole) = &taken_as {
                        path.push_str(&format!(" (taken as {whole})"));
                    }
                    report.findings.push(Persistence {
                        timestamp: filetime_to_string(key.key.timestamp_filetime),
                        technique: technique.label().to_string(),
                        path,
                        value: text,
                        access_gained: access.to_string(),
                        source: SOURCE_LOOSE.to_string(),
                        origin: String::new(),
                        confidence: CONFIDENCE_LOW.to_string(),
                        recovered_from: format!("carved:{found_at:#x}"),
                    });
                }
            }
        }
        drop(self.file.take());
        let _ = std::fs::remove_file(&self.path);
        report
    }
}

/// Where a key of a loose bin was, by what is left of its path or by what it holds:
/// the technique, the access it gives, and the whole path it is taken as when only
/// the end of it is there.
fn place_of(key: &blockcarve::hive_cells::DeletedKey) -> Option<(TechniqueId, &'static str, Option<String>)> {
    use crate::windows::hives::HiveKind;
    let whole = !key.path.starts_with(blockcarve::hive_cells::BROKEN_CHAIN_PREFIX);
    if whole {
        if let Some((id, access, _)) = deleted::locate_deleted_path(&key.path, HiveKind::Unknown) {
            return Some((id, access, None));
        }
    } else if let Some((id, access, taken_as)) = deleted::locate_tail(key.path_tail()) {
        return Some((id, access, Some(taken_as)));
    }
    // a key that says what to run and how it starts is a service, wherever it was
    let has = |name: &str| key.values.iter().any(|v| v.name.eq_ignore_ascii_case(name));
    (has("ImagePath") && (has("Start") || has("Type"))).then_some((TechniqueId::WindowsServices, "System", Some("a service: it has an ImagePath and how it starts".to_string())))
}

/// What the loose bins of a carving pass gave.
#[derive(Debug, Default)]
pub struct LooseReport {
    pub valid: usize,
    pub in_hives: usize,
    pub repeated: usize,
    pub over_limit: usize,
    pub kept: usize,
    pub assemblies: usize,
    /// Assemblies written as hives: the techniques read them.
    pub rebuilt: Vec<CarvedHive>,
    /// Keys read in the other assemblies.
    pub keys: usize,
    /// Rows left out because the evidence has the same thing where it should be.
    pub already_live: usize,
    /// Rows left out because another bin said the same.
    pub repeated_rows: usize,
    pub findings: Vec<Persistence>,
}

impl LooseReport {
    /// One line for the console.
    pub fn summary_line(&self) -> String {
        let mut parts = vec![format!("{} hive bin(s) verified", self.valid)];
        if self.in_hives > 0 {
            parts.push(format!("{} of hives already read", self.in_hives));
        }
        if self.repeated > 0 {
            parts.push(format!("{} repeated", self.repeated));
        }
        if self.over_limit > 0 {
            parts.push(format!("{} NOT kept (limit of {} MB)", self.over_limit, MAX_KEPT_BYTES >> 20));
        }
        parts.push(format!("{} on their own, put back as {} piece(s) of hive", self.kept, self.assemblies));
        if !self.rebuilt.is_empty() {
            parts.push(format!("{} of them with its root key, read as a hive", self.rebuilt.len()));
        }
        parts.push(format!("{} key(s) in the others", self.keys));
        if self.already_live > 0 {
            parts.push(format!("{} value(s) the evidence already has", self.already_live));
        }
        if self.repeated_rows > 0 {
            parts.push(format!("{} said twice", self.repeated_rows));
        }
        parts.push(format!("{} row(s)", self.findings.len()));
        parts.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Bytes(Vec<u8>);

    impl BlockSource for Bytes {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn label(&self) -> &str {
            "bytes"
        }
        fn read_block(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, blockcarve::source::BlockError> {
            let start = (offset as usize).min(self.0.len());
            Ok(self.0[start..(start + len).min(self.0.len())].to_vec())
        }
    }

    /// A bin of `size` bytes at `offset` of its hive, holding these cells (each as its
    /// payload; the cell is made allocated) and one free cell for the rest.
    fn bin(offset: u32, size: usize, cells: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0u8; size];
        b[..4].copy_from_slice(b"hbin");
        b[4..8].copy_from_slice(&offset.to_le_bytes());
        b[8..12].copy_from_slice(&(size as u32).to_le_bytes());
        let mut at = HEADER;
        for payload in cells {
            let cell = (4 + payload.len()).next_multiple_of(8);
            b[at..at + 4].copy_from_slice(&(-(cell as i32)).to_le_bytes());
            b[at + 4..at + 4 + payload.len()].copy_from_slice(payload);
            at += cell;
        }
        let rest = size - at;
        b[at..at + 4].copy_from_slice(&(rest as i32).to_le_bytes());
        b
    }

    #[test]
    fn a_bin_is_one_when_its_cells_fill_it_exactly() {
        let good = bin(0x3000, 4096, &[vec![1u8; 20], vec![2u8; 100]]);
        assert_eq!(valid_bin(&good), Some(0x3000));
        // a cell that runs past the end, a size that is not a multiple of 8, bytes of anything
        let mut bad = good.clone();
        bad[HEADER..HEADER + 4].copy_from_slice(&(-5000i32).to_le_bytes());
        assert!(valid_bin(&bad).is_none());
        let mut bad = good.clone();
        bad[HEADER..HEADER + 4].copy_from_slice(&(-27i32).to_le_bytes());
        assert!(valid_bin(&bad).is_none());
        let mut other = vec![0x5au8; 4096];
        other[..4].copy_from_slice(b"hbin");
        assert!(valid_bin(&other).is_none());
        // the size it says must be the size it has, and its place a multiple of 4096
        assert!(valid_bin(&good[..2048]).is_none());
        let mut odd = good.clone();
        odd[4..8].copy_from_slice(&0x3001u32.to_le_bytes());
        assert!(valid_bin(&odd).is_none());
    }

    #[test]
    fn only_bins_that_verify_and_are_of_no_hive_already_read_are_kept() {
        let dir = std::env::temp_dir().join(format!("faramir_bins_keep_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (a, b, big) = (bin(0, 4096, &[vec![1u8; 8]]), bin(0x1000, 4096, &[vec![2u8; 8]]), bin(0x2000, 0x20000, &[vec![3u8; 8]]));
        let mut known = HashSet::new();
        known.insert(blockcarve::content_hash(&a));
        let mut loose = Loose::new(&dir, known);
        let mut src = Bytes(big.clone());
        assert_eq!(loose.offer(&mut src, 0x9000, &a), Some(4096));
        assert_eq!(loose.offer(&mut src, 0xa000, &b), Some(4096));
        assert_eq!(loose.offer(&mut src, 0xb000, &b), Some(4096));
        // a bin longer than the window is read from the source
        assert_eq!(loose.offer(&mut src, 0, &big[..4096]), Some(0x20000));
        assert_eq!(loose.offer(&mut src, 0, &[0u8; 4096]), None);
        assert_eq!((loose.valid, loose.in_hives, loose.repeated, loose.kept.len()), (4, 1, 1, 2));
        assert_eq!((loose.kept[0].found_at, loose.kept[0].offset, loose.kept[1].size), (0xa000, 0x1000, 0x20000));
        drop(loose);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bins_that_cannot_be_of_one_hive_go_to_different_assemblies() {
        let dir = std::env::temp_dir().join(format!("faramir_bins_asm_{}", std::process::id()));
        let mut loose = Loose::new(&dir, HashSet::new());
        let k = |found_at: u64, offset: u32| Kept { found_at, offset, size: 4096, at: 0 };
        // two runs found one after the other that both say 0x1000 and 0x2000, and one bin far away
        loose.kept = vec![k(0x10000, 0x1000), k(0x11000, 0x2000), k(0x50000, 0x1000), k(0x51000, 0x2000), k(0x90000, 0x8000)];
        let a = loose.assemblies();
        assert_eq!(a.len(), 2, "{a:?}");
        assert_eq!(a[0].iter().map(|b| b.found_at).collect::<Vec<_>>(), [0x10000, 0x11000]);
        // the far one could be of either: it goes with the bins nearest to it on the disk
        assert_eq!(a[1].iter().map(|b| b.found_at).collect::<Vec<_>>(), [0x50000, 0x51000, 0x90000]);
        // bins of one file found after a gap still have the start of that file
        loose.kept = vec![k(0x10000, 0x1000), k(0x50000, 0x1000), k(0x13000, 0x4000), k(0x58000, 0x9000)];
        let a = loose.assemblies();
        assert_eq!(a.iter().map(|x| x.iter().map(|b| b.found_at).collect::<Vec<_>>()).collect::<Vec<_>>(), [vec![0x10000, 0x13000], vec![0x50000, 0x58000]]);
    }

    #[test]
    fn the_summary_says_what_was_left_out() {
        let r = LooseReport { valid: 100, in_hives: 90, repeated: 2, over_limit: 1, kept: 7, assemblies: 2, keys: 30, already_live: 4, repeated_rows: 1, ..Default::default() };
        let s = r.summary_line();
        for part in ["100 hive bin(s) verified", "90 of hives already read", "2 repeated", "1 NOT kept (limit of 512 MB)", "7 on their own, put back as 2 piece(s) of hive", "30 key(s) in the others", "4 value(s) the evidence already has", "1 said twice", "0 row(s)"] {
            assert!(s.contains(part), "{part}: {s}");
        }
    }
}
