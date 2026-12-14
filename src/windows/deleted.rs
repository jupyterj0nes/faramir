//! Recovery of deleted registry keys and values from the free cells of a hive.
//!
//! When a key or value is deleted, Windows only flips the sign of its cell
//! size: the bytes stay in place until the space is reused. This module walks
//! every hive bin with its own bounds-checked parser (free cells may hold
//! garbage, so nothing here trusts a count or an offset without checking it),
//! rebuilds the path of each deleted key through the parent chain, and reports
//! the ones that live under a persistence location, plus orphan deleted values
//! whose data looks like a command line.
//!
//! A free cell is read whole: the keys and values that were merged into it,
//! or left behind when part of it was used again, are recovered too and said
//! to be less certain (`medium`). A key found that way comes back by its path
//! and its time alone (the list that tied its values to it may have been
//! another key's since), so it is a row only when it is itself an entry of a
//! persistence location (a service, a debugger target), and its values are
//! rows as values of no known key. Text is taken from every type that holds
//! it: `REG_SZ`, `REG_EXPAND_SZ`, each string of a `REG_MULTI_SZ`, and the
//! paths a `REG_BINARY` carries (the actions of a scheduled task in
//! `TaskCache`), which are `low`: they are read out of bytes with no
//! structure of their own.

use std::path::Path;

use super::diag;
use super::hives::{filetime_to_string, open_hive, HiveInfo, HiveKind, BASE_BLOCK_SIZE};
use super::techniques::{HiveSet, KeyRoot, Persistence, Root, TechniqueId};
use crate::errors::FaramirError;

const HBIN_HEADER: usize = 32;

/// Marker placed in [`Persistence::source`] for recovered findings.
pub const SOURCE_DELETED: &str = "deleted";
/// Marker for what a slot held before: the value is still there, with other data.
pub const SOURCE_PREVIOUS: &str = "previous";
/// What `recovered_from` starts with for a finding read from a transaction log.
pub const PLACE_TXLOG: &str = "txlog";
/// Largest transaction log read for what the hive held before.
pub const MAX_LOG_BYTES: u64 = 256 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawKey {
    pub offset: u32,
    pub allocated: bool,
    pub name: String,
    pub parent: u32,
    pub timestamp_filetime: u64,
    pub values_count: u32,
    pub values_list: u32,
    pub is_root: bool,
    /// Found inside a free cell, not as a cell of its own.
    pub interior: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawValue {
    pub offset: u32,
    pub allocated: bool,
    pub name: String,
    pub data_type: u32,
    /// Text of the value: a `REG_SZ` / `REG_EXPAND_SZ`, the strings of a
    /// `REG_MULTI_SZ` joined with ` | `, the paths found in a `REG_BINARY`
    /// joined with ` ; `.
    pub data: Option<String>,
    /// Found inside a free cell, not as a cell of its own.
    pub interior: bool,
    /// The text was read out of binary data.
    pub from_binary: bool,
    /// The keys it may have been a value of, for a deleted value no deleted
    /// key holds: see [`Owner`]. One, most of the time; the one written last
    /// first.
    pub owners: Vec<Owner>,
}

/// The key a deleted value was in, when the list of values of a key in use
/// still points to the cell of the value.
///
/// Windows takes a value out of a key by moving up the entries of the list
/// that come after it and counting one less: the list keeps its size. When the
/// value was the last of the list (the one added last, which is what an entry
/// added and then taken away is), nothing is moved over its entry, and the
/// list still holds the offset of its cell past the entries it counts. That
/// ties the value to the key. And taking a value out writes the key: its last
/// write is the removal, or something done to the key after it.
///
/// A cell is used again: the value of one key is deleted, the cell is given to
/// a value of another key, and that one is deleted too. Then two lists point
/// to the cell, the first with what it held before. Nothing in the hive says
/// which of the two the value of today was in, so both are given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// Root-relative path of the key (`Microsoft\Windows\CurrentVersion\Run`).
    pub path: String,
    /// Last write of the key: the value was removed then, or before.
    pub timestamp_filetime: u64,
    /// Offset of the key cell.
    pub offset: u32,
    /// The names of the values the key has today, in lower case. A value
    /// whose name is among them was written again, not removed.
    pub has_today: Vec<String>,
}

/// How the row of a deleted value says its date is the last write of its key:
/// when the value was removed, not when it was set.
pub const REMOVED_BY_NOTE: &str = "(the last write of its key)";

/// More hops than a path has keys: a chain of parents that long is a loop.
const MAX_PARENTS: usize = 512;
/// More values than a key has.
const MAX_LIST_VALUES: usize = 100_000;
/// More keys pointing to one cell than are worth saying: past this the cell
/// has been through too many hands for a list to say anything.
pub const MAX_OWNERS: usize = 3;

/// For each of `orphans` (offsets of the cells of deleted values), the keys in
/// use whose list of values still points to it, past the entries the key
/// counts: the one written last first. A value more than [`MAX_OWNERS`] keys
/// point to is given to none.
pub fn owners_of(bytes: &[u8], orphans: &std::collections::HashSet<u32>) -> std::collections::HashMap<u32, Vec<Owner>> {
    use std::collections::HashMap;
    let mut out = HashMap::new();
    if orphans.is_empty() || bytes.len() < BASE_BLOCK_SIZE + HBIN_HEADER {
        return out;
    }
    let r = &bytes[BASE_BLOCK_SIZE..];
    let root = u32::from_le_bytes([bytes[0x24], bytes[0x25], bytes[0x26], bytes[0x27]]);
    let u16_at = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as usize;
    let u32_at = |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    // every key in use: its name and its parent, for the path of the few that are owners
    let mut keys: HashMap<u32, (String, u32, u64)> = HashMap::new();
    // (the value, the key)
    let mut found: Vec<(u32, u32)> = Vec::new();
    // the names of the values of each such key
    let mut names_of: HashMap<u32, Vec<String>> = HashMap::new();
    let value_name = |at: usize| -> Option<String> {
        let raw = i32::from_le_bytes(r.get(at..at + 4)?.try_into().ok()?);
        let p = r.get(at + 4..at + raw.unsigned_abs() as usize)?;
        if raw >= 0 || p.len() < 20 || &p[..2] != b"vk" {
            return None;
        }
        let len = u16_at(p, 2);
        let name = p.get(20..20 + len)?;
        Some(if len == 0 {
            "(default)".to_string()
        } else if u16_at(p, 16) & 1 != 0 {
            name.iter().map(|b| (*b as char).to_ascii_lowercase()).collect()
        } else {
            String::from_utf16_lossy(&name.chunks_exact(2).map(|u| u16::from_le_bytes([u[0], u[1]])).collect::<Vec<_>>()).to_lowercase()
        })
    };
    let mut pos = 0usize;
    while pos + HBIN_HEADER <= r.len() {
        let size = if &r[pos..pos + 4] == b"hbin" { u32_at(r, pos + 8) as usize } else { 0 };
        if size == 0 || !size.is_multiple_of(4096) || pos + size > r.len() {
            pos += 4096;
            continue;
        }
        let end = pos + size;
        let mut c = pos + HBIN_HEADER;
        while c + 8 <= end {
            let raw = i32::from_le_bytes([r[c], r[c + 1], r[c + 2], r[c + 3]]);
            let csize = raw.unsigned_abs() as usize;
            if csize < 8 || !csize.is_multiple_of(8) || c + csize > end {
                break;
            }
            let p = &r[c + 4..c + csize];
            if raw < 0 && p.len() >= 0x4c && &p[..2] == b"nk" {
                let name_len = u16_at(p, 0x48);
                if name_len > 0 && 0x4c + name_len <= p.len() {
                    let name: String = if u16_at(p, 2) & 0x20 != 0 {
                        p[0x4c..0x4c + name_len].iter().map(|b| *b as char).collect()
                    } else {
                        String::from_utf16_lossy(&p[0x4c..0x4c + name_len].chunks_exact(2).map(|u| u16::from_le_bytes([u[0], u[1]])).collect::<Vec<_>>())
                    };
                    let stamp = u64::from_le_bytes(p[4..12].try_into().unwrap());
                    keys.insert(c as u32, (name, u32_at(p, 0x10), stamp));
                    let (count, list) = (u32_at(p, 0x24) as usize, u32_at(p, 0x28) as usize);
                    // the list of the key: a cell in use, whole in the hive
                    if count > 0 && count < MAX_LIST_VALUES && list != u32::MAX as usize && list.is_multiple_of(8) && list + 4 <= r.len() {
                        let lraw = i32::from_le_bytes([r[list], r[list + 1], r[list + 2], r[list + 3]]);
                        let lsize = lraw.unsigned_abs() as usize;
                        if lraw < 0 && lsize >= 8 && list + lsize <= r.len() {
                            let slots = (lsize - 4) / 4;
                            for j in count..slots.min(MAX_LIST_VALUES) {
                                let v = u32_at(r, list + 4 + 4 * j);
                                if orphans.contains(&v) {
                                    found.push((v, c as u32));
                                    names_of.entry(c as u32).or_insert_with(|| (0..count.min(slots)).filter_map(|i| value_name(u32_at(r, list + 4 + 4 * i) as usize)).collect());
                                }
                            }
                        }
                    }
                }
            }
            c += csize;
        }
        pos = end;
    }
    let mut by_value: HashMap<u32, Vec<u32>> = HashMap::new();
    for (v, k) in found {
        let ks = by_value.entry(v).or_default();
        if !ks.contains(&k) {
            ks.push(k);
        }
    }
    for (v, k) in by_value.into_iter().filter(|(_, ks)| ks.len() <= MAX_OWNERS).flat_map(|(v, ks)| ks.into_iter().map(move |k| (v, k))) {
        let Some((name, parent, stamp)) = keys.get(&k) else { continue };
        // the path, through the parents, up to the root: a chain that does not
        // reach it names no key
        let mut parts = vec![name.as_str()];
        let (mut cur, mut whole) = (*parent, false);
        for _ in 0..MAX_PARENTS {
            if cur == root {
                whole = true;
                break;
            }
            match keys.get(&cur) {
                Some((n, up, _)) => {
                    parts.push(n.as_str());
                    cur = *up;
                }
                None => break,
            }
        }
        if !whole || k == root {
            continue;
        }
        parts.reverse();
        out.entry(v).or_insert_with(Vec::new).push(Owner { path: parts.join("\\"), timestamp_filetime: *stamp, offset: k, has_today: names_of.get(&k).cloned().unwrap_or_default() });
    }
    for owners in out.values_mut() {
        owners.sort_by(|a, b| b.timestamp_filetime.cmp(&a.timestamp_filetime).then(a.path.cmp(&b.path)));
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedKey {
    pub key: RawKey,
    /// Root-relative path (`Microsoft\Windows\CurrentVersion\Run`) or, when the
    /// parent chain is broken, `?\<reachable tail>`.
    pub path: String,
    pub values: Vec<RawValue>,
}

#[derive(Debug, Default, Clone)]
pub struct DeletedScan {
    pub bins: usize,
    pub cells: usize,
    pub live_keys: usize,
    pub deleted_keys: Vec<DeletedKey>,
    pub orphan_values: Vec<RawValue>,
}

fn key_from(k: blockcarve::hive_cells::RawKey, interior: bool) -> RawKey {
    RawKey {
        interior,
        offset: k.offset,
        allocated: k.allocated,
        name: k.name,
        parent: k.parent,
        timestamp_filetime: k.timestamp_filetime,
        values_count: k.values_count,
        values_list: k.values_list,
        is_root: k.is_root,
    }
}

fn value_from(v: blockcarve::hive_cells::RawValue, interior: bool) -> RawValue {
    use blockcarve::hive_cells::{REG_BINARY, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ};
    let (data, from_binary) = match v.data_type {
        REG_SZ | REG_EXPAND_SZ => (v.text(), false),
        REG_MULTI_SZ => (v.text().map(|t| t.replace('|', " | ")), false),
        REG_BINARY => (v.data.as_deref().and_then(binary_paths), true),
        _ => (None, false),
    };
    RawValue { offset: v.offset, allocated: v.allocated, name: v.name, data_type: v.data_type, data, interior, from_binary, owners: Vec::new() }
}

/// Paths and command lines found as UTF-16 text inside binary data, joined
/// with ` ; `; `None` when it holds none. The actions of a scheduled task are
/// kept this way in `TaskCache`.
pub fn binary_paths(data: &[u8]) -> Option<String> {
    let mut found: Vec<String> = Vec::new();
    let mut run: Vec<u16> = Vec::new();
    // `at`: where the run began. The texts of a task's actions are counted and
    // not ended (four bytes of length, then the text), so the length of the
    // next one reads as one more letter (`x.exeD`): a run that has its length
    // before it is cut to that length.
    let flush = |run: &mut Vec<u16>, found: &mut Vec<String>, at: usize| {
        if at >= 4 {
            let said = u32::from_le_bytes([data[at - 4], data[at - 3], data[at - 2], data[at - 1]]) as usize;
            if said.is_multiple_of(2) && (6..run.len()).contains(&(said / 2)) {
                run.truncate(said / 2);
            }
        }
        if run.len() >= 6 {
            let text = String::from_utf16_lossy(run);
            if looks_executable(&text) && !found.contains(&text) && found.len() < 8 {
                found.push(text);
            }
        }
        run.clear();
    };
    // both alignments: the text of a blob starts where its header ends
    for start in 0..2usize.min(data.len()) {
        let mut at = start;
        for (i, c) in data[start..].chunks_exact(2).enumerate() {
            let u = u16::from_le_bytes([c[0], c[1]]);
            if (0x20..0x7f).contains(&u) || (0xa0..0xd800).contains(&u) {
                if run.is_empty() {
                    at = start + i * 2;
                }
                run.push(u);
                if run.len() > 1024 {
                    flush(&mut run, &mut found, at);
                }
            } else {
                flush(&mut run, &mut found, at);
            }
        }
        flush(&mut run, &mut found, at);
    }
    (!found.is_empty()).then(|| found.join(" ; "))
}

/// Bounds-checked view over a hive's bytes. The cell walker is
/// `blockcarve::hive_cells`, shared with caarea and masstin; this type keeps
/// faramir's error codes and its pipeline entry point.
pub struct HiveImage {
    bytes: Vec<u8>,
}

impl HiveImage {
    pub fn new(bytes: Vec<u8>) -> Result<Self, FaramirError> {
        if bytes.len() < BASE_BLOCK_SIZE + HBIN_HEADER {
            return Err(FaramirError::HiveHeaderTruncated(format!("{} bytes", bytes.len())));
        }
        if &bytes[..4] != b"regf" {
            return Err(FaramirError::HiveSignatureInvalid("deleted-cell scan".into()));
        }
        Ok(HiveImage { bytes })
    }

    /// Bytes of a hive opened through the normal pipeline (transaction logs applied).
    pub fn from_info(info: &HiveInfo) -> Result<Self, FaramirError> {
        let opened = open_hive(info)?;
        Self::new(opened.bytes.as_ref().to_vec())
    }

    fn image(&self) -> blockcarve::hive_cells::HiveImage<'_> {
        blockcarve::hive_cells::HiveImage::new(&self.bytes).expect("checked in HiveImage::new")
    }

    /// Cell at `off` (relative to the hive bins data): (allocated, payload after the size field).
    pub fn cell(&self, off: u32) -> Option<(bool, &[u8])> {
        let r = &self.bytes[BASE_BLOCK_SIZE..];
        let o = off as usize;
        if o + 4 > r.len() || !o.is_multiple_of(8) {
            return None;
        }
        let raw = i32::from_le_bytes([r[o], r[o + 1], r[o + 2], r[o + 3]]);
        let size = raw.unsigned_abs() as usize;
        if size < 8 || !size.is_multiple_of(8) || o + size > r.len() {
            return None;
        }
        Some((raw < 0, &r[o + 4..o + size]))
    }

    /// Walk every hive bin and classify its cells.
    pub fn scan(&self) -> DeletedScan {
        let s = self.image().scan();
        let inside = s.interior;
        // the key each value of no deleted key was in, where a list still says it
        // (a value found inside a free cell is too old for a list to be believed)
        let loose: std::collections::HashSet<u32> = s.orphan_values.iter().map(|v| v.offset).filter(|o| !inside.contains(o)).collect();
        let mut owners = owners_of(&self.bytes, &loose);
        DeletedScan {
            bins: s.bins,
            cells: s.cells,
            live_keys: s.live_keys,
            deleted_keys: s
                .deleted_keys
                .into_iter()
                .map(|dk| {
                    let interior = inside.contains(&dk.key.offset);
                    DeletedKey { key: key_from(dk.key, interior), path: dk.path, values: dk.values.into_iter().map(|v| value_from(v, interior)).collect() }
                })
                .collect(),
            orphan_values: s
                .orphan_values
                .into_iter()
                .map(|v| {
                    let interior = inside.contains(&v.offset);
                    let owners = owners.remove(&v.offset).unwrap_or_default();
                    RawValue { owners, ..value_from(v, interior) }
                })
                .collect(),
        }
    }
}

// ─── matching against persistence locations ─────────────────────────────────

/// SYSTEM-hive locations, relative to `ControlSetNNN\`.
const SYSTEM_LOCATIONS: &[(&str, TechniqueId)] = &[
    (r"Services\W32Time\TimeProviders", TechniqueId::TimeProviders),
    (r"Control\Print\Monitors", TechniqueId::PrintMonitors),
    (r"Control\Session Manager\AppCertDlls", TechniqueId::AppCertDlls),
    (r"Control\Session Manager", TechniqueId::BootExecute),
    (r"Control\Lsa", TechniqueId::LsaPackages),
    (r"Control\ContentIndex\Language", TechniqueId::NldpDllOverridePath),
    (r"Control\SecurityProviders", TechniqueId::SecurityProviders),
    (r"Control\NetworkProvider", TechniqueId::NetworkProviders),
    (r"Control\Terminal Server", TechniqueId::TerminalServerPrograms),
    (r"Control\Session Manager\Environment", TechniqueId::CorProfiler),
    (r"Control\SafeBoot", TechniqueId::SafeBootAlternateShell),
    (r"Control\Print\Environments", TechniqueId::PrintProcessors),
    (r"Control\BootVerificationProgram", TechniqueId::BootVerificationProgram),
    (r"Control\LsaExtensionConfig", TechniqueId::ServerPluginDlls),
    (r"Services\NTDS", TechniqueId::ServerPluginDlls),
    (r"Services\DNS\Parameters", TechniqueId::ServerPluginDlls),
    (r"Services\WinSock2\Parameters", TechniqueId::AutodialDll),
    (r"Services\WinSock2\Parameters\Protocol_Catalog9", TechniqueId::WinsockProviders),
    (r"Services\WinSock2\Parameters\NameSpace_Catalog5", TechniqueId::WinsockProviders),
    (r"Services", TechniqueId::WindowsServices),
];

fn strip_control_set(path: &str) -> Option<&str> {
    let upper = path.to_uppercase();
    if !upper.starts_with("CONTROLSET") {
        return None;
    }
    let rest = &path[10..];
    let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    rest[digits..].strip_prefix('\\')
}

fn path_under(path: &str, root: &str) -> bool {
    let p = path.to_uppercase();
    let r = root.to_uppercase();
    p == r || p.starts_with(&format!("{r}\\"))
}

/// Which technique a deleted key path belongs to, for a hive of `kind`.
pub fn classify_deleted_path(path: &str, kind: HiveKind) -> Option<(TechniqueId, &'static str)> {
    locate_deleted_path(path, kind).map(|(id, access, _)| (id, access))
}

/// The technique a deleted key path belongs to, the access it gives and how
/// many keys below the persistence location the key is: 0 for the location
/// itself, 1 for an entry of it (`Services\EvilSvc`), more for what is inside
/// an entry.
pub fn locate_deleted_path(path: &str, kind: HiveKind) -> Option<(TechniqueId, &'static str, usize)> {
    let path = path.strip_prefix("?\\").unwrap_or(path);
    let below = |rest: &str, root: &str| rest[root.len()..].split('\\').filter(|c| !c.is_empty()).count();
    if kind == HiveKind::System || kind == HiveKind::Unknown {
        if let Some(rel) = strip_control_set(path) {
            // the longest location that holds it: `Session Manager\Environment` is not
            // `Session Manager`
            if let Some((loc, id)) = SYSTEM_LOCATIONS.iter().filter(|(loc, _)| path_under(rel, loc)).max_by_key(|(loc, _)| loc.len()) {
                return Some((*id, "System", below(rel, loc)));
            }
        }
    }
    let mut best: Option<(usize, TechniqueId, &'static str)> = None;
    for id in TechniqueId::ALL {
        for kr in id.roots() {
            if kr.root == Root::System || !kr.root.accepts(kind) || kr.path.is_empty() {
                continue;
            }
            if path_under(path, kr.path) && deleted_path_marker_ok(id, path) {
                let depth = kr.path.len();
                if best.is_none_or(|(d, _, _)| depth > d) {
                    best = Some((depth, id, kr.access));
                }
            }
        }
    }
    best.map(|(root_len, id, access)| (id, access, path[root_len..].split('\\').filter(|c| !c.is_empty()).count()))
}

/// The location the end of a path belongs to, when the keys above it are not
/// there (a key read from a hive bin found on its own): `CurrentVersion\Run\x`
/// is the end of `Microsoft\Windows\CurrentVersion\Run\x`. What is left of
/// the location must say something: its last two keys at least, or all of a
/// location of the SYSTEM hive but its control set (`Services\x`). Returns the
/// technique, the access and the whole path the tail is taken as.
pub fn locate_tail(tail: &str) -> Option<(TechniqueId, &'static str, String)> {
    let tail = tail.strip_prefix("?\\").unwrap_or(tail);
    let mut roots: Vec<(String, bool)> = SYSTEM_LOCATIONS.iter().map(|(location, _)| (format!("ControlSet001\\{location}"), true)).collect();
    for id in TechniqueId::ALL {
        roots.extend(id.roots().iter().filter(|kr| kr.root != Root::System && !kr.path.is_empty()).map(|kr| (kr.path.to_string(), false)));
    }
    let mut best: Option<(usize, TechniqueId, &'static str, String)> = None;
    for (root, system) in &roots {
        let keys: Vec<&str> = root.split('\\').collect();
        for missing in 1..keys.len() {
            let left = keys.len() - missing;
            if left < 2 && !(*system && missing == 1) {
                continue;
            }
            if !path_under(tail, &keys[missing..].join("\\")) {
                continue;
            }
            let whole = format!("{}\\{tail}", keys[..missing].join("\\"));
            if let Some((id, access, _)) = locate_deleted_path(&whole, HiveKind::Unknown) {
                if best.as_ref().is_none_or(|b| left > b.0) {
                    best = Some((left, id, access, whole));
                }
            }
        }
    }
    best.map(|(_, id, access, whole)| (id, access, whole))
}

/// Techniques rooted at a wide subtree (`Microsoft\Office`, `Classes`) only
/// claim a deleted key when the path shows the persistence location itself.
fn deleted_path_marker_ok(id: TechniqueId, path: &str) -> bool {
    let p = path.to_uppercase();
    let any = |markers: &[&str]| markers.iter().any(|m| p.contains(&m.to_uppercase()));
    match id {
        TechniqueId::OfficeAddins => any(&["\\ADDINS", "\\EXCEL\\OPTIONS"]),
        TechniqueId::FileAssociations => any(&["\\SHELL\\OPEN\\COMMAND"]),
        TechniqueId::ShellExtensions => any(&["\\SHELLEX\\", "BROWSER HELPER OBJECTS", "SHELLEXECUTEHOOKS", "SHELLICONOVERLAYIDENTIFIERS"]),
        TechniqueId::ComTreatAs => any(&["\\TREATAS"]),
        TechniqueId::OutlookPersistence => any(&["\\OUTLOOK\\WEBVIEW", "\\OUTLOOK\\TODAY", "\\OUTLOOK\\SECURITY"]),
        // (the value is in the key itself; what is below it is the framework's own set-up)
        TechniqueId::DotNetDebugger => p.trim_end_matches('\\').ends_with(".NETFRAMEWORK") || any(&["DBGMANAGEDDEBUGGER"]),
        TechniqueId::ComHijacking => any(&["SERVER32"]) || !any(&["\\TREATAS"]),
        _ => true,
    }
}

pub(crate) fn looks_executable(data: &str) -> bool {
    let d = data.trim().to_lowercase();
    if d.is_empty() {
        return false;
    }
    let ext = [".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".com", ".msi", ".hta", ".lnk"];
    ext.iter().any(|e| d.contains(e)) || (d.contains(":\\") && d.len() > 4)
}

/// Whether a value that no key says what it is reads as something that runs:
/// it names a program, a library or a script, and is none of the things a hive
/// is full of that only name one. A firewall rule (`v2.31|Action=Allow|...|App=x.exe|`),
/// a text taken from a library (`@%SystemRoot%\system32\x.dll,-101`) and the
/// way to uninstall a product name a file and start nothing; a folder names none.
///
/// It has to read as a command too, and not as a sentence that speaks of one
/// (`Adds, modifies, and removes applications provided as a Windows Installer
/// (*.msi, *.msp) package`, `To finish configuring this server using Windows
/// PowerShell, see http://...`): it starts with a path, a variable, or a
/// program, and the extension is where a name ends (`go.microsoft.com/fwlink`
/// and `%usb\vid_0409.compositedevice.devicedesc%` have none).
pub(crate) fn loose_value_runs(data: &str) -> bool {
    let d = data.trim().to_lowercase();
    let ext = [".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".com", ".msi", ".hta", ".lnk"];
    let ends_a_name = |e: &str| d.match_indices(e).any(|(i, _)| d[i + e.len()..].chars().next().is_none_or(|c| matches!(c, ' ' | '"' | '\'' | ',' | ';' | '|' | ')')));
    let at = d.trim_start_matches(['\'', '"']);
    let first = at.split_whitespace().next().unwrap_or("");
    let stem = first.trim_end_matches(".exe");
    let starts_as_a_command = (first.len() > 2 && first.as_bytes()[0].is_ascii_alphabetic() && first[1..].starts_with(":\\"))
        || first.starts_with('%')
        || first.starts_with('\\')
        || ext.iter().any(|e| first.trim_end_matches(['"', '\'', ',']).ends_with(e))
        || ["rundll32", "regsvr32", "cmd", "powershell", "pwsh", "mshta", "wscript", "cscript", "msiexec", "schtasks", "sc", "net", "reg", "wmic", "certutil", "bitsadmin"].contains(&stem);
    ext.iter().any(|e| ends_a_name(e)) && starts_as_a_command && !at.starts_with('@') && !d.contains("|action=") && !d.contains("\\currentversion\\uninstall")
}

/// Whether the name of a value of no known key says it is a record of an
/// installed product, which names a file and starts nothing by itself. Windows
/// Installer keeps one value per product and component, named with the
/// product's code as 32 hex digits and holding the path of a file of it
/// (`Installer\UserData\<sid>\Components\<component>`); removing a product
/// deletes them by the hundred. The way to uninstall, repair or hide a product
/// is run when the user asks for it.
pub(crate) fn loose_name_is_a_product_record(name: &str) -> bool {
    (name.len() == 32 && name.bytes().all(|b| b.is_ascii_hexdigit()))
        || ["LocalPackage", "UninstallString", "QuietUninstallString", "ModifyPath", "ReinstallCommand", "HideIconsCommand", "ShowIconsCommand", "DisplayIcon", "InstallSource", "InstallLocation"]
            .iter()
            .any(|n| n.eq_ignore_ascii_case(name))
}

/// Whether the name of a value of no known key says it holds a resource and
/// not a command: the file an event source takes its messages from, an icon,
/// the file of a type library (`win32`, `win64`).
pub(crate) fn loose_name_is_a_resource(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["eventmessagefile", "categorymessagefile", "parametermessagefile", "displaynamefile", "win32", "win64"].contains(&n.as_str()) || n.ends_with("icon") || n.starts_with("icon")
}

/// Whether the data of a value of no known key points at a resource inside a
/// file: a path, a comma and a number (`C:\Windows\Installer\{..}\wordicon.exe,1`,
/// `OUTLOOK.EXE,-9403`, `FM20.DLL, 1`). It is how an icon or a bitmap is named;
/// nothing is started. A program given a library and an entry point
/// (`rundll32 x.dll,1`) is a command.
pub(crate) fn loose_value_is_a_resource(data: &str) -> bool {
    let d = data.trim().trim_matches('"').to_lowercase();
    let Some((file, index)) = d.rsplit_once(',') else { return false };
    let index = index.trim();
    let digits = index.strip_prefix('-').unwrap_or(index);
    let file = file.trim().trim_matches('"');
    let first = file.split_whitespace().next().unwrap_or("").rsplit('\\').next().unwrap_or("").trim_end_matches(".exe");
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && [".exe", ".dll", ".ico", ".cpl", ".ocx"].iter().any(|e| file.ends_with(e))
        && !file.contains(".exe ")
        && !file.contains(".exe\" ")
        && !["rundll32", "regsvr32", "cmd", "powershell", "pwsh", "mshta", "wscript", "cscript", "msiexec"].contains(&first)
}

/// The values the system reads of a persistence location that has others
/// beside them: of `Session Manager`, what it runs at boot and not, say, the
/// files it is to rename (`PendingFileRenameOperations`). `below` is how many
/// keys under the location the value's key is.
pub(crate) fn value_is_read(id: TechniqueId, below: usize, name: &str) -> bool {
    match id {
        TechniqueId::BootExecute if below == 0 => ["BootExecute", "SetupExecute", "BootExecuteNoPnpSync"].iter().any(|n| n.eq_ignore_ascii_case(name)),
        // (of `Terminal Server`, the program a session starts with, not the settings of the cluster)
        TechniqueId::TerminalServerPrograms => ["InitialProgram", "StartupPrograms"].iter().any(|n| n.eq_ignore_ascii_case(name)),
        _ => true,
    }
}

/// Where a recovered cell was: a free cell of its own, or the inside of one.
fn cell_place(offset: u32, interior: bool) -> String {
    format!("{}:{offset:#x}", if interior { "hive_free_space" } else { "hive_cell" })
}

/// How sure a recovered key is: `high` when it is still a cell of its own and
/// its path reaches the root, `medium` otherwise; `low` for text read out of
/// binary data.
fn key_confidence(dk: &DeletedKey, from_binary: bool) -> &'static str {
    use crate::csv_out::{CONFIDENCE_HIGH, CONFIDENCE_LOW, CONFIDENCE_MEDIUM};
    if from_binary {
        CONFIDENCE_LOW
    } else if dk.key.interior || dk.path.starts_with("?\\") {
        CONFIDENCE_MEDIUM
    } else {
        CONFIDENCE_HIGH
    }
}

/// Deleted persistence found in one hive, as findings.
pub fn findings_for_hive(info: &HiveInfo, scan: &DeletedScan) -> Vec<Persistence> {
    let origin = info.path.to_string_lossy().to_string();
    let mut out = Vec::new();
    for dk in &scan.deleted_keys {
        let Some((id, access, below)) = locate_deleted_path(&dk.path, info.kind) else { continue };
        let ts = filetime_to_string(dk.key.timestamp_filetime);
        let place = cell_place(dk.key.offset, dk.key.interior);
        let strings: Vec<&RawValue> = dk.values.iter().filter(|v| v.data.as_deref().is_some_and(|d| !d.trim().is_empty())).collect();
        if strings.is_empty() {
            // A key with nothing to run in it is a row by its name alone. One found
            // inside a free cell is that only when it is an entry of the location (a
            // service, a debugger target): what is deeper is the inside of an entry.
            if dk.key.interior && below != 1 {
                continue;
            }
            out!("\t[deleted key] {}", dk.path);
            out.push(Persistence {
                timestamp: ts,
                technique: id.label().to_string(),
                path: format!("deleted key {}", dk.path),
                value: dk.key.name.clone(),
                access_gained: access.to_string(),
                source: SOURCE_DELETED.to_string(),
                origin: origin.clone(),
                confidence: key_confidence(dk, false).to_string(),
                recovered_from: place.clone(),
            });
            continue;
        }
        for v in strings {
            if !value_is_read(id, below, &v.name) {
                continue;
            }
            let data = v.data.clone().unwrap_or_default();
            out!("\t[deleted key] {} \\ {} = {}", dk.path, v.name, data);
            out.push(Persistence {
                timestamp: ts.clone(),
                technique: id.label().to_string(),
                path: format!("deleted key {}\\{}", dk.path, v.name),
                value: data,
                access_gained: access.to_string(),
                source: SOURCE_DELETED.to_string(),
                origin: origin.clone(),
                confidence: key_confidence(dk, v.from_binary).to_string(),
                recovered_from: place.clone(),
            });
        }
    }
    for v in &scan.orphan_values {
        let Some(data) = &v.data else { continue };
        // The key is known when its list of values still points to the cell. Then
        // the value is read as a value of that key is: under a persistence
        // location it is an entry of the location, whatever its text looks like.
        // Its date is the last write of the key, which is the removal or
        // something done to the key after it: the row says so. When the lists of
        // more than one key point to the cell, the value is read as one of the
        // key that is a persistence location (the one written last, among
        // several), the others are named, and it is `low`.
        let place_of = |o: &Owner| locate_deleted_path(&o.path, info.kind).filter(|(id, _, below)| value_is_read(*id, *below, &v.name));
        // (a key that has a value of this name today wrote it again: Windows
        // does that with whole keys, a task registered again, a service set
        // again. The value was not removed from that key, and the key is not
        // said: with no other key, the value is read as one of no known key)
        let named_today = |o: &Owner| o.has_today.iter().any(|n| n.eq_ignore_ascii_case(&v.name));
        let owners: Vec<&Owner> = v.owners.iter().filter(|o| !named_today(o)).collect();
        if let Some(owner) = owners.iter().find(|o| place_of(o).is_some()).or(owners.first()).copied() {
            let ts = filetime_to_string(owner.timestamp_filetime);
            let others: Vec<&str> = owners.iter().filter(|o| o.offset != owner.offset).map(|o| o.path.as_str()).collect();
            let mut said = format!("deleted value {}\\{}, removed by {} {REMOVED_BY_NOTE}", owner.path, v.name, if ts.is_empty() { "an unknown date" } else { ts.as_str() });
            if !others.is_empty() {
                said.push_str(&format!("; or a value of {} (its list points to the same cell)", others.join(", of ")));
            }
            // what is said is what runs something: a location holds other values
            // too (the security descriptor of a task, the description of a service)
            let runs = loose_value_runs(data) && !loose_name_is_a_resource(&v.name) && !loose_value_is_a_resource(data);
            let entry = match place_of(owner) {
                Some((id, access, _)) if runs => Some((id.label().to_string(), access.to_string())),
                None if runs && !v.from_binary => Some((TechniqueId::DeletedRegistry.label().to_string(), "Unknown".to_string())),
                _ => None,
            };
            if let Some((technique, access_gained)) = entry {
                out!("\t[deleted value] {} \\ {} = {}", owner.path, v.name, data);
                out.push(Persistence {
                    timestamp: ts,
                    technique,
                    path: said,
                    value: data.clone(),
                    access_gained,
                    source: SOURCE_DELETED.to_string(),
                    origin: origin.clone(),
                    // (the list ties the cell to the key, not what is in the cell
                    // today: a cell used again and freed again would still be pointed to)
                    confidence: if v.from_binary || !others.is_empty() { crate::csv_out::CONFIDENCE_LOW } else { crate::csv_out::CONFIDENCE_MEDIUM }.to_string(),
                    recovered_from: cell_place(v.offset, v.interior),
                });
            }
            continue;
        }
        // (text read out of binary data is taken only where a key says what it is)
        if v.from_binary || !loose_value_runs(data) || loose_name_is_a_product_record(&v.name) || loose_name_is_a_resource(&v.name) || loose_value_is_a_resource(data) {
            continue;
        }
        out!("\t[deleted value] {} = {}", v.name, data);
        out.push(Persistence {
            timestamp: String::new(),
            technique: TechniqueId::DeletedRegistry.label().to_string(),
            path: format!("deleted value {} (key unknown)", v.name),
            value: data.clone(),
            access_gained: "Unknown".to_string(),
            source: SOURCE_DELETED.to_string(),
            origin: origin.clone(),
            // a value of no key: what it ran is there, where it ran from is not
            confidence: if v.from_binary { crate::csv_out::CONFIDENCE_LOW } else { crate::csv_out::CONFIDENCE_MEDIUM }.to_string(),
            recovered_from: cell_place(v.offset, v.interior),
        });
    }
    out
}

/// What the transaction logs of a hive still carry of it and the hive no
/// longer has, as findings: a value of a persistence location that held other
/// data (`previous`), one that is gone, a key that is gone. Each entry of a
/// log is authenticated by its hashes, so what it carries is the hive as it
/// was written once; the row says which entry (`txlog:<sequence>`).
pub fn past_findings(info: &HiveInfo, history: &blockcarve::hive_history::History) -> Vec<Persistence> {
    use crate::csv_out::{CONFIDENCE_HIGH, CONFIDENCE_LOW, CONFIDENCE_MEDIUM};
    use blockcarve::hive_history::Fate;
    let origin = info.path.to_string_lossy().to_string();
    let mut out = Vec::new();
    for v in &history.values {
        let place = format!("{PLACE_TXLOG}:{}", v.sequence);
        let read = value_from(v.value.clone(), false);
        let Some(data) = read.data.filter(|d| !d.trim().is_empty()) else { continue };
        match &v.key_path {
            Some(key) => {
                // a value of the location, of an entry of it or of the key under an entry
                // (`Services\X\Parameters`): what is deeper is the inside of an entry
                let Some((id, access, below @ 0..=2)) = locate_deleted_path(key, info.kind) else { continue };
                if !value_is_read(id, below, &read.name) {
                    continue;
                }
                let (what, source) = match v.fate {
                    Fate::Changed => ("earlier value of", SOURCE_PREVIOUS),
                    Fate::Gone => ("deleted value", SOURCE_DELETED),
                };
                let confidence = if read.from_binary {
                    CONFIDENCE_LOW
                } else if key.starts_with("?\\") {
                    CONFIDENCE_MEDIUM
                } else {
                    CONFIDENCE_HIGH
                };
                out!("\t[{what}] {key} \\ {} = {data}", read.name);
                out.push(Persistence {
                    timestamp: v.key_timestamp.map(filetime_to_string).unwrap_or_default(),
                    technique: id.label().to_string(),
                    path: format!("{what} {key}\\{}, transaction log entry {}", read.name, v.sequence),
                    value: data,
                    access_gained: access.to_string(),
                    source: source.to_string(),
                    origin: origin.clone(),
                    confidence: confidence.to_string(),
                    recovered_from: place,
                });
            }
            // a value of no known key: as with free cells, only what looks like a command
            None if v.fate == Fate::Gone && !read.from_binary && loose_value_runs(&data) && !loose_name_is_a_product_record(&read.name) && !loose_name_is_a_resource(&read.name) && !loose_value_is_a_resource(&data) => {
                out!("\t[deleted value] {} = {data}", read.name);
                out.push(Persistence {
                    timestamp: String::new(),
                    technique: TechniqueId::DeletedRegistry.label().to_string(),
                    path: format!("deleted value {} (key unknown), transaction log entry {}", read.name, v.sequence),
                    value: data,
                    access_gained: "Unknown".to_string(),
                    source: SOURCE_DELETED.to_string(),
                    origin: origin.clone(),
                    confidence: CONFIDENCE_MEDIUM.to_string(),
                    recovered_from: place,
                });
            }
            None => {}
        }
    }
    for k in &history.keys {
        // a key by its name alone: only an entry of a location (a service, a debugger target)
        let Some((id, access, 1)) = locate_deleted_path(&k.path, info.kind) else { continue };
        out!("\t[deleted key] {}", k.path);
        out.push(Persistence {
            timestamp: filetime_to_string(k.key.timestamp_filetime),
            technique: id.label().to_string(),
            path: format!("deleted key {}, transaction log entry {}", k.path, k.sequence),
            value: k.key.name.clone(),
            access_gained: access.to_string(),
            source: SOURCE_DELETED.to_string(),
            origin: origin.clone(),
            confidence: CONFIDENCE_MEDIUM.to_string(),
            recovered_from: format!("{PLACE_TXLOG}:{}", k.sequence),
        });
    }
    out
}

/// The values in use of a hive whose name (in lower case) is one of `names`,
/// as name and text: read from the cells, with no key walked. A value whose
/// data is not text, or is in more than one cell, is not among them.
pub fn values_in_use(bytes: &[u8], names: &std::collections::HashSet<String>) -> std::collections::HashSet<(String, String)> {
    let mut out = std::collections::HashSet::new();
    if bytes.len() < BASE_BLOCK_SIZE + HBIN_HEADER || names.is_empty() {
        return out;
    }
    let r = &bytes[BASE_BLOCK_SIZE..];
    let u16_at = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as usize;
    let u32_at = |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let mut pos = 0usize;
    while pos + HBIN_HEADER <= r.len() {
        let size = if &r[pos..pos + 4] == b"hbin" { u32_at(r, pos + 8) as usize } else { 0 };
        if size == 0 || !size.is_multiple_of(4096) || pos + size > r.len() {
            pos += 4096;
            continue;
        }
        let end = pos + size;
        let mut c = pos + HBIN_HEADER;
        while c + 8 <= end {
            let raw = i32::from_le_bytes([r[c], r[c + 1], r[c + 2], r[c + 3]]);
            let csize = raw.unsigned_abs() as usize;
            if csize < 8 || !csize.is_multiple_of(8) || c + csize > end {
                break;
            }
            let p = &r[c + 4..c + csize];
            if raw < 0 && p.len() >= 20 && &p[..2] == b"vk" {
                let name_len = u16_at(p, 2);
                let name = if name_len == 0 {
                    Some("(Default)".to_string())
                } else if 20 + name_len > p.len() {
                    None
                } else if u16_at(p, 16) & 1 != 0 {
                    Some(p[20..20 + name_len].iter().map(|b| *b as char).collect())
                } else {
                    Some(String::from_utf16_lossy(&p[20..20 + name_len].chunks_exact(2).map(|u| u16::from_le_bytes([u[0], u[1]])).collect::<Vec<_>>()))
                };
                if let Some(name) = name.filter(|n| names.contains(&n.to_lowercase())) {
                    let dsize = u32_at(p, 4);
                    let len = (dsize & 0x7fff_ffff) as usize;
                    let data = if dsize & 0x8000_0000 != 0 {
                        p.get(8..8 + len.min(4)).map(|d| d.to_vec())
                    } else {
                        let at = u32_at(p, 8) as usize;
                        r.get(at..at + 4).map(|s| i32::from_le_bytes([s[0], s[1], s[2], s[3]]).unsigned_abs() as usize).filter(|cell| len + 4 <= *cell).and_then(|_| r.get(at + 4..at + 4 + len)).map(|d| d.to_vec())
                    };
                    let value = blockcarve::hive_cells::RawValue { offset: c as u32, allocated: true, name, data_type: u32_at(p, 12), data };
                    let read = value_from(value, false);
                    if let Some(text) = read.data.filter(|_| !read.from_binary) {
                        out.insert((read.name.to_lowercase(), text));
                    }
                }
            }
            c += csize;
        }
        pos = end;
    }
    out
}

/// Takes out of what the logs carry what the hive still has. The logs say
/// what a cell held: when Windows writes a key again somewhere else (it does
/// so with whole hives, to make them smaller), the cell holds something else
/// and the key and its values are where they were moved to. So each value of a
/// persistence location is looked for in the hive of today by its key and its
/// name: with the same data it is not a thing of the past; with other data it
/// is an earlier value, and not a deleted one. A key that is there today is
/// not a deleted key. A value the logs tie to no key cannot be looked for
/// that way: it is taken out when a value in use anywhere in the hive has its
/// name and its data, since one that moved is far more likely than one that
/// was deleted and has a twin (which is the one case this loses). Returns how
/// many were taken out.
pub fn drop_what_the_hive_still_has(set: &mut HiveSet, idx: usize, history: &mut blockcarve::hive_history::History) -> usize {
    use blockcarve::hive_history::Fate;
    use nt_hive2::SubPath;
    use std::collections::HashMap;
    // the values tied to no key that would be rows: is each in use somewhere today?
    let loose = |v: &blockcarve::hive_history::PastValue| v.fate == Fate::Gone && v.key_path.as_deref().is_none_or(|k| k.starts_with("?\\"));
    let names: std::collections::HashSet<String> = history.values.iter().filter(|v| loose(v)).map(|v| if v.value.name.is_empty() { "(default)".to_string() } else { v.value.name.to_lowercase() }).collect();
    let in_use = if names.is_empty() { Default::default() } else { set.hive_bytes(idx).map(|b| values_in_use(&b, &names)).unwrap_or_default() };
    let Some((info, hive)) = set.open(idx) else { return 0 };
    let kind = info.kind;
    // the values of a key of today, by name in lower case (`None`: no such key)
    type Values = Option<HashMap<String, Option<String>>>;
    let mut cache: HashMap<String, Values> = HashMap::new();
    let mut live = |path: &str| -> Values {
        if let Some(v) = cache.get(path) {
            return v.clone();
        }
        let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Values {
            let root = hive.root_key_node().ok()?;
            let key = root.subpath(path, hive).ok()??;
            let key = key.borrow();
            Some(key.values().iter().map(|v| (v.name().to_lowercase(), super::techniques::string_value(v))).collect())
        }))
        .unwrap_or(None);
        cache.insert(path.to_string(), read.clone());
        read
    };
    let before = history.values.len() + history.keys.len();
    history.values.retain_mut(|v| {
        if loose(v) {
            let then = value_from(v.value.clone(), false);
            return !then.data.is_some_and(|d| !then.from_binary && in_use.contains(&(then.name.to_lowercase(), d)));
        }
        let Some(key) = v.key_path.as_deref().filter(|k| !k.starts_with("?\\")) else { return true };
        if locate_deleted_path(key, kind).is_none() {
            return true;
        }
        let Some(values) = live(key) else { return true };
        let then = value_from(v.value.clone(), false);
        match values.get(&then.name.to_lowercase()) {
            None => true,
            Some(now) => {
                let same = match (&then.data, now) {
                    (Some(a), Some(b)) => a.trim_end_matches('\0') == b.as_str(),
                    // (what it held then is not in the logs, or it is not text: nothing to tell apart)
                    _ => v.fate == Fate::Gone,
                };
                if !same {
                    v.fate = Fate::Changed;
                }
                !same
            }
        }
    });
    history.keys.retain(|k| k.path.starts_with("?\\") || locate_deleted_path(&k.path, kind).is_none() || live(&k.path).is_none());
    before - (history.values.len() + history.keys.len())
}

/// The transaction logs of a hive: the ones its opening found, else the ones
/// beside it. Read whole, each up to [`MAX_LOG_BYTES`].
fn logs_of(info: &HiveInfo, recovery: Option<&super::hives::RecoveryReport>) -> Vec<Vec<u8>> {
    let mut paths: Vec<std::path::PathBuf> = recovery.map(|r| r.log1.iter().chain(r.log2.iter()).cloned().collect()).unwrap_or_default();
    if paths.is_empty() {
        paths = blockcarve::hive_logs::logs_beside(&info.path);
    }
    paths.iter().filter(|p| p.metadata().is_ok_and(|m| m.len() <= MAX_LOG_BYTES)).filter_map(|p| std::fs::read(p).ok()).collect()
}

/// Drops the findings read from a transaction log that say nothing new: the
/// same technique and the same value on the live system (the value moved to
/// another cell), or already recovered from a free cell. A value recovered
/// from a free cell with the date its key was last written does not say the
/// same as the log: that row is when the value was removed, the row of the log
/// is the value as it was written, with the date of then. Both are kept.
pub fn fold_past(findings: Vec<Persistence>) -> Vec<Persistence> {
    let from_log = |p: &Persistence| p.recovered_from.starts_with(PLACE_TXLOG);
    let id = |p: &Persistence| (p.technique.clone(), p.value.to_lowercase());
    let mut seen: std::collections::HashSet<(String, String)> = findings.iter().filter(|p| !from_log(p) && !p.path.contains(REMOVED_BY_NOTE)).map(id).collect();
    findings.into_iter().filter(|p| !from_log(p) || seen.insert(id(p))).collect()
}

/// Scan one hive file.
pub fn scan_hive(info: &HiveInfo) -> Result<DeletedScan, FaramirError> {
    let image = HiveImage::from_info(info)?;
    Ok(image.scan())
}

/// Scan every hive of the set, reusing the instances the techniques opened.
pub fn scan_set(set: &mut HiveSet) -> Vec<Persistence> {
    out!("+ Recovering deleted registry keys and values.");
    let mut out = Vec::new();
    for idx in 0..set.len() {
        let Some(info) = set.info(idx).cloned() else { continue };
        let Some(bytes) = set.hive_bytes(idx) else { continue };
        // (the slowest thing a host is read for: said hive by hive)
        crate::progress::step_of(
            crate::progress::Phase::DeletedRegistry,
            idx + 1,
            set.len(),
            format!("{} ({:.1} MB): its free cells and transaction logs, for keys and values that were deleted", info.path.file_name().unwrap_or_default().to_string_lossy(), bytes.len() as f64 / 1_048_576.0),
        );
        // what the transaction logs still carry of the hive as it was
        let logs = logs_of(&info, set.recovery(idx));
        if !logs.is_empty() {
            let slices: Vec<&[u8]> = logs.iter().map(|l| l.as_slice()).collect();
            if let Some(mut history) = blockcarve::hive_history::history(&bytes, &slices) {
                let moved = drop_what_the_hive_still_has(set, idx, &mut history);
                if moved > 0 {
                    out!("\t{}: {moved} key(s) and value(s) of the logs are in the hive today, in another cell", info.path.display());
                }
                if !history.values.is_empty() || !history.keys.is_empty() {
                    out!(
                        "\t{}: {} log entr(ies) (sequences {} to {}), {} earlier or deleted value(s), {} deleted key(s)",
                        info.path.display(),
                        history.read,
                        history.from_seq,
                        history.to_seq,
                        history.values.len(),
                        history.keys.len()
                    );
                }
                out.extend(past_findings(&info, &history));
            }
        }
        match std::panic::catch_unwind(move || HiveImage::new(bytes).map(|img| img.scan())) {
            Ok(Ok(scan)) => {
                if !scan.deleted_keys.is_empty() || !scan.orphan_values.is_empty() {
                    out!(
                        "\t{}: {} deleted key(s), {} orphan value(s) in {} cell(s)",
                        info.path.display(),
                        scan.deleted_keys.len(),
                        scan.orphan_values.len(),
                        scan.cells
                    );
                }
                out.extend(findings_for_hive(&info, &scan));
            }
            Ok(Err(e)) => {
                diag::record(e);
            }
            Err(p) => {
                diag::record(FaramirError::TechniquePanicked(format!(
                    "deleted-cell scan on {}: {}",
                    info.path.display(),
                    diag::panic_message(&*p)
                )));
            }
        }
    }
    out
}

/// Convenience for tests and tooling: scan a hive file on disk.
pub fn scan_path(path: &Path) -> Result<DeletedScan, FaramirError> {
    let info = super::hives::classify_hive(path, path.parent().unwrap_or(path))?;
    scan_hive(&info)
}

#[allow(dead_code)]
fn _roots_are_static(_: &KeyRoot) {}

#[cfg(test)]
mod location_tests {
    use super::*;

    /// A deleted key belongs to the longest location that holds it.
    #[test]
    fn the_longest_location_names_a_deleted_key() {
        let of = |p: &str| classify_deleted_path(p, HiveKind::System).map(|(id, _)| id);
        assert_eq!(of(r"ControlSet001\Control\Session Manager\Environment"), Some(TechniqueId::CorProfiler));
        assert_eq!(of(r"ControlSet001\Control\Session Manager\AppCertDlls"), Some(TechniqueId::AppCertDlls));
        assert_eq!(of(r"ControlSet001\Control\Session Manager"), Some(TechniqueId::BootExecute));
        assert_eq!(of(r"ControlSet002\Services\W32Time\TimeProviders\x"), Some(TechniqueId::TimeProviders));
        assert_eq!(of(r"ControlSet002\Services\Evil"), Some(TechniqueId::WindowsServices));
    }
    /// What three public evidences gave as deleted persistence and was none.
    #[test]
    fn a_loose_value_that_only_names_a_file_runs_nothing() {
        for runs in [r"C:\Users\Public\x.exe -k", r"rundll32 C:\ProgramData\a.dll,Start", r#""C:\Tools\up.bat""#, r"C:\Windows\System32\svchost.exe -k DevicesFlow"] {
            assert!(loose_value_runs(runs), "{runs}");
        }
        for names in [
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=%SystemRoot%\system32\mdeserver.exe|Name=@FirewallAPI.dll,-36008|",
            r"V2.0|Action=Block|Dir=out|App=%SystemRoot%\System32\omadmclient.exe|Name=Block outbound traffic from omadmclient.exe|",
            r"@%SystemRoot%\system32\cbdhsvc.dll,-101",
            r"'@%SystemRoot%\system32\APHostRes.dll,-10001",
            r#"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall | {2c673fb6} | "C:\ProgramData\Package Cache\{2c673fb6}\VC_redist.x64.exe"  /uninstall"#,
            r"C:\Windows\system32",
            // sentences that speak of a program, and names with a dot in them
            "Adds, modifies, and removes applications provided as a Windows Installer (*.msi, *.msp) package. If this service is disabled, nothing installs.",
            "To finish configuring this server for the Web Application Proxy role service using Windows PowerShell, see http://go.microsoft.com/fwlink/?LinkId=294322.",
            r#"<a href="http://go.microsoft.com/fwlink/?LinkId=244672">BranchCache</a> installs the services required"#,
            r"%usb\vid_0409.compositedevice.devicedesc%",
            "DNS Server Tools includes the DNS Manager snap-in, dnscmd.exe command-line tool and Windows PowerShell module for DNS Server.",
            r"C:\Program Files\WindowsApps\Microsoft.XboxApp_48.49.31001.0_x64__8wekyb3d8bbwe",
            r"C:\Program Files\WindowsApps\Microsoft.NET.Native.Runtime.2.2_2.2.28604.0_x64__8wekyb3d8bbwe\AppxManifest.xml",
            "",
        ] {
            assert!(!loose_value_runs(names), "{names}");
        }
    }

    /// What removing a product leaves in a hive: records of its files, not
    /// things that ran (a public image gave 45 of them after an uninstall).
    #[test]
    fn a_record_of_an_installed_product_is_not_persistence() {
        for name in ["A1119D3420AE2864FBC3FECD6BA2980B", "a1119d3420ae2864fbc3fecd6ba2980b", "LocalPackage", "UninstallString", "modifypath", "ReinstallCommand", "HideIconsCommand"] {
            assert!(loose_name_is_a_product_record(name), "{name}");
        }
        // a name an attacker gives a Run value, the default value, and hex that is not a product code
        for name in ["Updater", "(Default)", "", "WindowsDefender", "A1119D3420AE2864", "ZZ119D3420AE2864FBC3FECD6BA2980B"] {
            assert!(!loose_name_is_a_product_record(name), "{name}");
        }
    }

    #[test]
    fn session_manager_is_read_for_what_it_runs_at_boot() {
        for name in ["BootExecute", "bootexecute", "SetupExecute", "BootExecuteNoPnpSync"] {
            assert!(value_is_read(TechniqueId::BootExecute, 0, name), "{name}");
        }
        // the files it is to rename at the next boot are not programs it runs
        assert!(!value_is_read(TechniqueId::BootExecute, 0, "PendingFileRenameOperations"));
        assert!(!value_is_read(TechniqueId::BootExecute, 0, "ObjectDirectories"));
        // other locations are read whole, and so is what is under this one
        assert!(value_is_read(TechniqueId::WindowsServices, 1, "ImagePath"));
        assert!(value_is_read(TechniqueId::BootExecute, 1, "Anything"));
        assert!(value_is_read(TechniqueId::TerminalServerPrograms, 2, "InitialProgram") && value_is_read(TechniqueId::TerminalServerPrograms, 2, "startupprograms"));
        assert!(!value_is_read(TechniqueId::TerminalServerPrograms, 1, "LastLSMInstanceID"));
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;

    #[test]
    fn a_resource_inside_a_file_is_not_a_command() {
        for data in [r"C:\WINDOWS\Installer\{90160000-000F-0000-1000-0000000FF1CE}\wordicon.exe,1", r#""C:\Program Files (x86)\Microsoft Office\root\Office16\OUTLOOK.EXE",-9403"#, r"C:\WINDOWS\SysWOW64\FM20.DLL, 1", r"%SystemRoot%\system32\shell32.dll,-21770", "imageres.dll,3"] {
            assert!(loose_value_is_a_resource(data), "{data}");
        }
        for data in [r"rundll32 C:\ProgramData\x.dll,1", r"C:\Windows\System32\rundll32.exe C:\ProgramData\x.dll,1", r"C:\ProgramData\x.exe", r"C:\ProgramData\x.exe /run,1 now", r#""C:\Program Files\Vendor\app.exe" "%1""#, r"rundll32.exe shell32.dll,Control_RunDLL"] {
            assert!(!loose_value_is_a_resource(data), "{data}");
        }
    }

    #[test]
    fn the_name_of_a_value_says_when_it_holds_a_resource() {
        for name in ["EventMessageFile", "CategoryMessageFile", "ParameterMessageFile", "DisplayNameFile", "Icon", "HotIcon", "ApplicationIcon", "IconPath", "DefaultIcon", "win32", "win64"] {
            assert!(loose_name_is_a_resource(name), "{name}");
        }
        for name in ["(Default)", "ImagePath", "Debugger", "Shell", "Userinit", "ServiceDll", "AppInit_DLLs", "updater"] {
            assert!(!loose_name_is_a_resource(name), "{name}");
        }
    }
}
