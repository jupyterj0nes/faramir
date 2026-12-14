//! A hive with cells that are not what they say: what the reader cannot read
//! is left out, in memory, and every technique reads the rest.

mod common;

use common::*;
use faramir::errors::{FaramirError, Severity};
use faramir::windows::diag;
use faramir::windows::repair::{repair, Repaired};
use faramir::windows::techniques::*;
use std::path::PathBuf;

const RUN: &str = r"Microsoft\Windows\CurrentVersion\Run";
const BASE: usize = 4096;

/// Where `needle` is in `bytes`, when it is there once.
fn find(bytes: &[u8], needle: &[u8]) -> usize {
    let hits: Vec<usize> = bytes.windows(needle.len()).enumerate().filter(|(_, w)| *w == needle).map(|(i, _)| i).collect();
    assert_eq!(hits.len(), 1, "{:?} is in the hive {} times", String::from_utf8_lossy(needle), hits.len());
    hits[0]
}

/// Where the signature of the key called `name` is: the name of a key is 76 bytes into it.
fn nk_of(bytes: &[u8], name: &str) -> usize {
    let at = find(bytes, name.as_bytes()) - 76;
    assert_eq!(&bytes[at..at + 2], b"nk");
    at
}

/// Where the signature of the value called `name` is: the name of a value is 20 bytes into it.
fn vk_of(bytes: &[u8], name: &str) -> usize {
    let at = find(bytes, name.as_bytes()) - 20;
    assert_eq!(&bytes[at..at + 2], b"vk");
    at
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// A SOFTWARE with three programs in Run, three services-like keys under one
/// parent and something in another branch.
fn software() -> Vec<u8> {
    let mut sw = HiveBuilder::software();
    sw.sz(RUN, "FirstProgram", r"C:\one.exe")
        .sz(RUN, "SecondProgram", r"C:\two.exe")
        .sz(RUN, "ThirdProgram", r"C:\three.exe")
        .sz(r"Microsoft\Windows\CurrentVersion\RunOnce", "OnceProgram", r"C:\once.exe")
        .sz(r"Microsoft\TripleValued", "va", "1")
        .sz(r"Microsoft\TripleValued", "vb", "2")
        .sz(r"Microsoft\TripleValued", "vc", "3")
        .sz(r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options\alphaprog.exe", "Debugger", r"C:\dbg_a.exe")
        .sz(r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options\betaprog.exe", "Debugger", r"C:\dbg_b.exe")
        .sz(r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options\gammaprog.exe", "Debugger", r"C:\dbg_c.exe");
    sw.build()
}

fn set_of(dir: &TempDir, software: &[u8]) -> (HiveSet, PathBuf) {
    let p = dir.join("SOFTWARE");
    std::fs::write(&p, software).unwrap();
    (HiveSet::from_paths(std::slice::from_ref(&p), &dir.path), p)
}

fn values(p: &[Persistence]) -> Vec<String> {
    let mut v: Vec<String> = p.iter().map(|x| x.value.clone()).collect();
    v.sort();
    v
}

#[test]
fn a_hive_that_is_whole_is_left_as_it_is() {
    let b = software();
    let (after, done) = repair(b.clone()).expect("a root that reads");
    assert_eq!(after, b, "not a byte of a whole hive is changed");
    assert!(!done.anything());
    assert_eq!((done.keys, done.values, done.lists), (0, 0, 0));
    assert!(done.kept >= 10, "every key was read: {done:?}");
}

#[test]
fn a_key_that_cannot_be_read_takes_only_itself() {
    let d = TempDir::new("rep_key");
    let mut b = software();
    let at = nk_of(&b, "betaprog.exe");
    // nothing of the key is left: not its name, not the parent it names
    let size = (u32_at(&b, at - 4) as i32).unsigned_abs() as usize;
    b[at..at - 4 + size].fill(0xEE);
    let (mut set, _) = set_of(&d, &b);
    diag::clear();
    let p = run_technique(TechniqueId::ImageFileExecutionOptions, &mut set, None);
    assert_eq!(values(&p), vec![r"C:\dbg_a.exe", r"C:\dbg_c.exe"], "its two neighbours are still read");
    assert!(!diag::has("ERR_WIN_TECH_PANIC"), "{:?}", diag::snapshot());
    assert_eq!(diag::count("ERR_WIN_HIVE_CELLS_LEFT_OUT"), 1);
    let said = diag::snapshot().iter().find(|e| e.code() == "ERR_WIN_HIVE_CELLS_LEFT_OUT").map(|e| e.to_string()).unwrap();
    assert!(said.contains("1 keys, 0 values and 0 lists left out") && said.contains("SOFTWARE") && !said.contains("put back"), "{said}");
    // what is in another branch was never in question
    assert_eq!(values(&run_technique(TechniqueId::Run, &mut set, None)).len(), 3);
}

#[test]
fn a_value_that_cannot_be_read_leaves_the_others_of_its_key() {
    let d = TempDir::new("rep_val");
    let mut b = software();
    let at = vk_of(&b, "SecondProgram");
    b[at..at + 2].copy_from_slice(b"zz");
    let (mut set, _) = set_of(&d, &b);
    diag::clear();
    let p = run_technique(TechniqueId::Run, &mut set, None);
    // (the reader passes over a value that is not one by itself: nothing stops)
    assert_eq!(values(&p), vec![r"C:\one.exe", r"C:\three.exe"]);
    assert!(!diag::has("ERR_WIN_TECH_PANIC"), "{:?}", diag::snapshot());
    assert!(!diag::has("ERR_WIN_HIVE_CELLS_LEFT_OUT"));
}

#[test]
fn a_list_of_values_that_is_not_there_leaves_the_key_and_its_neighbours() {
    let d = TempDir::new("rep_vlist");
    let mut b = software();
    let at = nk_of(&b, "alphaprog.exe");
    // (the offset of the list of values is 40 bytes into the key): far past the end
    b[at + 40..at + 44].copy_from_slice(&0x7fff_0000u32.to_le_bytes());
    let (mut set, _) = set_of(&d, &b);
    diag::clear();
    let p = run_technique(TechniqueId::ImageFileExecutionOptions, &mut set, None);
    assert_eq!(values(&p), vec![r"C:\dbg_b.exe", r"C:\dbg_c.exe"], "the key is kept without its values, the others whole");
    assert!(!diag::has("ERR_WIN_TECH_PANIC"), "{:?}", diag::snapshot());
    let said = diag::snapshot().iter().find(|e| e.code() == "ERR_WIN_HIVE_CELLS_LEFT_OUT").map(|e| e.to_string()).unwrap();
    assert!(said.contains("0 keys, 0 values and 1 lists left out"), "{said}");
}

#[test]
fn one_value_of_a_key_that_stops_the_reader_leaves_the_others() {
    let mut b = software();
    let run = nk_of(&b, "TripleValued");
    let list = BASE + u32_at(&b, run + 40) as usize;
    // the second of the three points past the end of the file
    b[list + 8..list + 12].copy_from_slice(&0x7fff_0000u32.to_le_bytes());
    let (after, done) = repair(b).expect("a root that reads");
    if done.anything() {
        assert_eq!((done.keys, done.values, done.lists), (0, 1, 0), "{done:?}");
        assert_eq!(u32_at(&after, run + 36), 2, "the key says it has the two that read");
    }
}

#[test]
fn a_list_of_subkeys_that_is_not_one_leaves_the_key_without_them() {
    let d = TempDir::new("rep_list");
    let mut b = software();
    let parent = nk_of(&b, "Image File Execution Options");
    // (the offset of the list of subkeys is 28 bytes into the key)
    let list = BASE + u32_at(&b, parent + 28) as usize;
    b[list + 4..list + 6].copy_from_slice(b"zz");
    let (mut set, _) = set_of(&d, &b);
    diag::clear();
    // the three are below the list that is gone: each still names its parent, and is put back under it
    assert_eq!(values(&run_technique(TechniqueId::ImageFileExecutionOptions, &mut set, None)), vec![r"C:\dbg_a.exe", r"C:\dbg_b.exe", r"C:\dbg_c.exe"]);
    assert!(!diag::has("ERR_WIN_TECH_PANIC"), "{:?}", diag::snapshot());
    let said = diag::snapshot().iter().find(|e| e.code() == "ERR_WIN_HIVE_CELLS_LEFT_OUT").map(|e| e.to_string()).unwrap();
    assert!(said.contains("0 keys, 0 values and 1 lists left out") && said.contains("3 of them put back by the parent they name; 0 written in place"), "{said}");
    assert_eq!(values(&run_technique(TechniqueId::Run, &mut set, None)).len(), 3, "the rest of the hive is read");
}

#[test]
fn a_list_that_runs_past_the_end_of_the_file_is_not_one() {
    let mut b = software();
    let parent = nk_of(&b, "Image File Execution Options");
    let list = BASE + u32_at(&b, parent + 28) as usize;
    // a count no file holds
    b[list + 6..list + 8].copy_from_slice(&0xfff0u16.to_le_bytes());
    let (after, done) = repair(b).expect("a root that reads");
    assert_eq!((done.keys, done.values, done.lists), (0, 0, 1));
    let again = repair(after.clone()).expect("a root that reads");
    assert_eq!(again.0, after, "what was repaired has nothing left to repair");
    assert!(!again.1.anything());
}

#[test]
fn the_technique_that_did_not_meet_the_damage_is_not_touched() {
    let d = TempDir::new("rep_far");
    let mut b = software();
    let at = nk_of(&b, "gammaprog.exe");
    b[at..at + 2].copy_from_slice(b"zz");
    let (mut set, _) = set_of(&d, &b);
    diag::clear();
    assert_eq!(values(&run_technique(TechniqueId::Run, &mut set, None)).len(), 3);
    assert!(!diag::has("ERR_WIN_HIVE_CELLS_LEFT_OUT"), "nothing stopped: the hive is not gone through");
    // (the key whose signature is gone still shows its name: one is written in its place)
    assert_eq!(values(&run_technique(TechniqueId::ImageFileExecutionOptions, &mut set, None)), vec![r"C:\dbg_a.exe", r"C:\dbg_b.exe", r"C:\dbg_c.exe"]);
    assert_eq!(diag::count("ERR_WIN_HIVE_CELLS_LEFT_OUT"), 1);
    // and it is done once for a hive
    let _ = run_technique(TechniqueId::ImageFileExecutionOptions, &mut set, None);
    let _ = run_technique(TechniqueId::RunOnce, &mut set, None);
    assert_eq!(diag::count("ERR_WIN_HIVE_CELLS_LEFT_OUT"), 1);
    assert!(!diag::has("ERR_WIN_TECH_PANIC"));
}

#[test]
fn the_evidence_file_is_not_written() {
    let d = TempDir::new("rep_file");
    let mut b = software();
    let at = nk_of(&b, "alphaprog.exe");
    b[at..at + 2].copy_from_slice(b"zz");
    let (mut set, path) = set_of(&d, &b);
    let _ = run_all(&mut set, &d.path);
    assert!(diag::has("ERR_WIN_HIVE_CELLS_LEFT_OUT"));
    assert_eq!(std::fs::read(&path).unwrap(), b, "the damage is left out in memory, the file is as it was");
}

#[test]
fn a_root_that_cannot_be_read_is_said_once() {
    let d = TempDir::new("rep_root");
    let mut b = software();
    let root = BASE + u32_at(&b, 0x24) as usize;
    b[root + 4..root + 6].copy_from_slice(b"zz");
    assert!(repair(b.clone()).is_none(), "there is nothing to keep");
    let (mut set, _) = set_of(&d, &b);
    diag::clear();
    for id in [TechniqueId::Run, TechniqueId::RunOnce, TechniqueId::ImageFileExecutionOptions, TechniqueId::AppPaths] {
        assert!(run_technique(id, &mut set, None).is_empty());
    }
    // (said when the hive is opened: no technique gets to it)
    assert_eq!(diag::count("ERR_WIN_HIVE_PARSE_PANIC") + diag::count("ERR_WIN_ROOT_KEY_FAIL"), 1, "{:?}", diag::snapshot().iter().map(|e| e.code()).collect::<Vec<_>>());
    assert!(!diag::has("ERR_WIN_TECH_PANIC"), "{:?}", diag::snapshot());
}

#[test]
fn what_is_not_a_hive_is_not_repaired() {
    assert!(repair(Vec::new()).is_none());
    assert!(repair(vec![0u8; 8192]).is_none());
    assert!(repair(b"regf".to_vec()).is_none());
    let mut b = software();
    b.truncate(BASE + 16);
    assert!(repair(b).is_none());
}

#[test]
fn every_byte_of_a_key_can_be_wrong() {
    // each byte of one key, and of the list that points to it, set to 0x00 and
    // to 0xff in turn: the repair ends, and what it gives has nothing left to repair
    let b = software();
    let nk = nk_of(&b, "betaprog.exe");
    let parent = nk_of(&b, "Image File Execution Options");
    let list = BASE + u32_at(&b, parent + 28) as usize;
    let mut tried = 0;
    for at in (nk - 4..nk + 90).chain(list..list + 32) {
        for byte in [0x00u8, 0xff] {
            let mut x = b.clone();
            x[at] = byte;
            if let Some((after, _)) = repair(x) {
                let (again, left) = repair(after.clone()).expect("the root still reads");
                assert!(!left.anything(), "byte {at:#x} = {byte:#x}: {left:?}");
                assert_eq!(again, after);
            }
            tried += 1;
        }
    }
    assert_eq!(tried, 252);
}

// ─── what a key or a list that was left out took with it ─────────────────────

const IFEO: &str = "Image File Execution Options";
const DEBUGGERS: [&str; 3] = [r"C:\dbg_a.exe", r"C:\dbg_b.exe", r"C:\dbg_c.exe"];

/// What the repaired hive gives a technique, and what was said of the repair.
fn through(name: &str, b: &[u8], id: TechniqueId) -> (Vec<String>, String) {
    let d = TempDir::new(name);
    let (mut set, _) = set_of(&d, b);
    diag::clear();
    let v = values(&run_technique(id, &mut set, None));
    assert!(!diag::has("ERR_WIN_TECH_PANIC"), "{:?}", diag::snapshot());
    (v, diag::snapshot().iter().find(|e| e.code() == "ERR_WIN_HIVE_CELLS_LEFT_OUT").map(|e| e.to_string()).unwrap_or_default())
}

#[test]
fn a_key_whose_signature_is_gone_is_read_through_one_written_in_its_place() {
    let mut b = software();
    let at = nk_of(&b, "betaprog.exe");
    b[at..at + 2].copy_from_slice(b"zz");
    let (v, said) = through("rep_standin", &b, TechniqueId::ImageFileExecutionOptions);
    assert_eq!(v, DEBUGGERS, "its name and its value are still in the cell");
    assert!(said.contains("1 keys, 0 values and 0 lists left out") && said.contains("1 of them put back by the parent they name; 1 written in place of a key that could not be read"), "{said}");
}

#[test]
fn the_keys_below_a_key_that_cannot_be_read_are_read_again() {
    // the parent of the three: its signature gone, its name still there
    let mut b = software();
    let at = nk_of(&b, IFEO);
    b[at..at + 2].copy_from_slice(b"zz");
    let (v, said) = through("rep_below", &b, TechniqueId::ImageFileExecutionOptions);
    assert_eq!(v, DEBUGGERS);
    assert!(said.contains("1 keys, 0 values and 0 lists left out") && said.contains("4 of them put back") && said.contains("1 written in place"), "{said}");
    // its name gone too: the three are kept, under a key that says where it was
    let mut b = software();
    let at = nk_of(&b, IFEO);
    let off = (at - 4 - BASE) as u32;
    b[at..at + 16].fill(0xEE);
    b[at + 72..at + 76 + IFEO.len()].fill(0);
    let (after, done) = repair(b.clone()).expect("a root that reads");
    assert_eq!((done.keys, done.found, done.stand_ins), (1, 4, 1), "{done:?}");
    let name = format!("(key at 0x{off:x}, name not readable)");
    let stand_in = nk_of(&after, &name);
    assert!(stand_in > b.len(), "written after the hive");
    assert_eq!(u32_at(&after, stand_in + 20), 3, "the three are its subkeys");
    let (v, _) = through("rep_below2", &b, TechniqueId::ImageFileExecutionOptions);
    assert!(v.is_empty(), "nothing is at the path the technique reads: the name is not invented");
}

#[test]
fn a_whole_branch_below_a_list_that_is_gone_is_read_again() {
    let mut b = software();
    let top = nk_of(&b, "Microsoft");
    let list = BASE + u32_at(&b, top + 28) as usize;
    b[list..list + 8].fill(0xEE);
    let (after, done) = repair(b.clone()).expect("a root that reads");
    assert_eq!((done.keys, done.lists, done.stand_ins), (0, 1, 0), "{done:?}");
    assert!(done.found >= 10, "the keys under Microsoft, at every depth: {done:?}");
    assert_eq!(repair(after.clone()).map(|(x, left)| (x == after, left.anything())), Some((true, false)));
    assert_eq!(through("rep_branch", &b, TechniqueId::ImageFileExecutionOptions).0, DEBUGGERS);
    assert_eq!(through("rep_branch2", &b, TechniqueId::Run).0.len(), 3);
    assert_eq!(through("rep_branch3", &b, TechniqueId::RunOnce).0, vec![r"C:\once.exe"]);
}

#[test]
fn a_key_that_names_no_parent_that_can_be_found_is_not_put_anywhere() {
    let mut b = software();
    let parent = nk_of(&b, IFEO);
    let list = BASE + u32_at(&b, parent + 28) as usize;
    b[list + 4..list + 6].copy_from_slice(b"zz");
    // (the parent a key names is 16 bytes into it)
    let alpha = nk_of(&b, "alphaprog.exe");
    b[alpha + 16..alpha + 20].copy_from_slice(&0x7fff_0000u32.to_le_bytes());
    let gamma = nk_of(&b, "gammaprog.exe");
    b[gamma + 16..gamma + 20].copy_from_slice(&0x18u32.to_le_bytes());
    let (v, said) = through("rep_noparent", &b, TechniqueId::ImageFileExecutionOptions);
    assert_eq!(v, vec![r"C:\dbg_b.exe"], "only the one that names the parent it had");
    assert!(said.contains("1 of them put back"), "{said}");
}

#[test]
fn two_keys_that_name_each_other_end_the_search() {
    let mut b = software();
    let parent = nk_of(&b, IFEO);
    let list = BASE + u32_at(&b, parent + 28) as usize;
    b[list + 4..list + 6].copy_from_slice(b"zz");
    let (alpha, beta) = (nk_of(&b, "alphaprog.exe"), nk_of(&b, "betaprog.exe"));
    b[alpha + 16..alpha + 20].copy_from_slice(&((beta - 4 - BASE) as u32).to_le_bytes());
    b[beta + 16..beta + 20].copy_from_slice(&((alpha - 4 - BASE) as u32).to_le_bytes());
    let (v, _) = through("rep_loop", &b, TechniqueId::ImageFileExecutionOptions);
    assert_eq!(v, vec![r"C:\dbg_c.exe"]);
}

#[test]
fn what_is_written_after_the_hive_is_a_bin_of_it() {
    let mut b = software();
    let at = nk_of(&b, "betaprog.exe");
    b[at..at + 2].copy_from_slice(b"zz");
    let (after, done) = repair(b.clone()).expect("a root that reads");
    assert_eq!(done.stand_ins, 1);
    let size = (u32_at(&b, at - 4) as i32).unsigned_abs() as usize;
    assert_eq!(&after[at - 4..at - 4 + size], &b[at - 4..at - 4 + size], "the cell that could not be read is as it was");
    assert!(after.len() > b.len() && (after.len() - BASE).is_multiple_of(4096));
    assert_eq!(u32_at(&after, 0x28) as usize, after.len() - BASE, "the base block says how far the hive goes");
    let bin = BASE + (b.len() - BASE).next_multiple_of(4096);
    assert_eq!((&after[bin..bin + 4], u32_at(&after, bin + 4) as usize, u32_at(&after, bin + 8) as usize), (&b"hbin"[..], bin - BASE, after.len() - bin));
    let sum = after[..0x1FC].chunks_exact(4).fold(0u32, |x, c| x ^ u32::from_le_bytes(c.try_into().unwrap()));
    assert_eq!(u32_at(&after, 0x1FC), sum);
    // the cells of that bin follow one another to its end
    let mut p = bin + 32;
    while p < after.len() {
        let size = (u32_at(&after, p) as i32).unsigned_abs() as usize;
        assert!(size >= 8 && size.is_multiple_of(8), "a cell of {size} bytes at {p:#x}");
        p += size;
    }
    assert_eq!(p, after.len());
}

#[test]
fn the_code_and_what_it_says() {
    let e = FaramirError::HiveCellsLeftOut("SOFTWARE: 1 keys".into());
    assert_eq!((e.code(), e.error_number(), e.severity()), ("ERR_WIN_HIVE_CELLS_LEFT_OUT", 3052, Severity::Warning));
    assert!(e.to_string().contains("SOFTWARE: 1 keys"));
    let r = Repaired { keys: 2, values: 3, lists: 1, kept: 40, ..Default::default() };
    assert!(r.anything());
    assert_eq!(r.to_string(), "2 keys, 3 values and 1 lists left out; 40 keys read");
    let r = Repaired { keys: 2, lists: 1, kept: 40, found: 7, stand_ins: 1, ..Default::default() };
    assert_eq!(r.to_string(), "2 keys, 0 values and 1 lists left out; 40 keys read, 7 of them put back by the parent they name; 1 written in place of a key that could not be read");
    assert!(!Repaired::default().anything());
}

/// A hive that was cut short (carved out of a disk, truncated) has cells that
/// point just past its end. The reader refuses to go there, and a key with a
/// value there stopped every technique that met it even after the repair: the
/// repair asked a reader that could go there, into the room it keeps for what
/// it writes.
#[test]
fn a_value_just_past_the_end_of_the_file_leaves_the_others_of_its_key() {
    let d = TempDir::new("rep_val_past_end");
    let mut b = software();
    let key = nk_of(&b, "alphaprog.exe");
    let list = BASE + u32_at(&b, key + 40) as usize;
    // its one value is where the file ends plus a few bins: not in the file, and
    // inside what the repair holds in memory while it works
    let past = (b.len() - BASE + 8 * 4096 + 0x20) as u32;
    b[list + 4..list + 8].copy_from_slice(&past.to_le_bytes());
    let (mut set, _) = set_of(&d, &b);
    diag::clear();
    let p = run_technique(TechniqueId::ImageFileExecutionOptions, &mut set, None);
    assert_eq!(values(&p), vec![r"C:\dbg_b.exe", r"C:\dbg_c.exe"], "{p:?}");
    assert!(!diag::has("ERR_WIN_TECH_PANIC"), "{:?}", diag::snapshot());
    let said = diag::snapshot().iter().find(|e| e.code() == "ERR_WIN_HIVE_CELLS_LEFT_OUT").map(|e| e.to_string()).unwrap();
    assert!(said.contains("0 keys, 1 values and 0 lists left out"), "{said}");
    // and every other technique reads the hive that is given back
    let run = run_technique(TechniqueId::Run, &mut set, None);
    assert_eq!(values(&run).len(), 3, "{run:?}");
    assert!(!diag::has("ERR_WIN_TECH_PANIC"), "{:?}", diag::snapshot());
}

/// The reader does not always stop on what it cannot read: walking to a key
/// through a list of subkeys that is not in the file, it gives an error. That
/// is said as a key that is not found, and it is also a hive to repair: the
/// keys below that list are whole, and are read once they are put back.
#[test]
fn a_list_of_subkeys_just_past_the_end_of_the_file_is_repaired_too() {
    let d = TempDir::new("rep_list_past_end");
    let mut b = software();
    // the list of what is under Microsoft: every key a technique asks for is below it
    let parent = nk_of(&b, "Microsoft");
    // (the offset of the list of subkeys is 28 bytes into the key)
    let past = (b.len() - BASE + 8 * 4096 + 0x20) as u32;
    b[parent + 28..parent + 32].copy_from_slice(&past.to_le_bytes());
    let (mut set, _) = set_of(&d, &b);
    diag::clear();
    let p = run_technique(TechniqueId::ImageFileExecutionOptions, &mut set, None);
    assert_eq!(values(&p), DEBUGGERS.to_vec(), "the three keys below the list are read: {:?}", diag::snapshot());
    assert!(!diag::has("ERR_WIN_TECH_PANIC"), "{:?}", diag::snapshot());
    assert!(diag::has("ERR_WIN_HIVE_CELLS_LEFT_OUT"), "{:?}", diag::snapshot());
    assert!(!diag::has("ERR_WIN_KEY_NOT_FOUND"), "what is repaired is not said as a key that is not found: {:?}", diag::snapshot());
    assert_eq!(values(&run_technique(TechniqueId::Run, &mut set, None)).len(), 3, "and the rest of the hive is read");
}

/// The root key itself can point past the end of a hive that was cut short:
/// its list of values. The hive is not opened then, and nothing of it is read,
/// though every key below the root is whole.
#[test]
fn a_root_whose_list_of_values_is_past_the_end_is_read_without_its_values() {
    let d = TempDir::new("rep_root_values");
    let mut b = software();
    let root = BASE + u32_at(&b, 0x24) as usize + 4;
    assert_eq!(&b[root..root + 2], b"nk");
    let past = (b.len() - BASE + 8 * 4096 + 0x20) as u32;
    b[root + 36..root + 40].copy_from_slice(&2u32.to_le_bytes());
    b[root + 40..root + 44].copy_from_slice(&past.to_le_bytes());
    let (mut set, _) = set_of(&d, &b);
    diag::clear();
    let p = run_technique(TechniqueId::Run, &mut set, None);
    assert_eq!(values(&p).len(), 3, "{:?}", diag::snapshot());
    assert!(!diag::has("ERR_WIN_HIVE_PARSE_PANIC") && !diag::has("ERR_WIN_TECH_PANIC"), "{:?}", diag::snapshot());
    assert!(diag::has("ERR_WIN_HIVE_CELLS_LEFT_OUT"), "{:?}", diag::snapshot());
}
