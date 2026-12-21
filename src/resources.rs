//! What a run takes from the machine, and what it leaves it.
//!
//! A run over many images must never be the reason a machine stops
//! answering. Three things are looked after, each fast when there is plenty
//! and patient when there is not:
//!
//! * **The temporary disk.** What faramir copies out of the evidence (the
//!   hives and files that hold persistence, the hives it carves) goes to a
//!   temporary folder: the system's, or `--temp` / `FARAMIR_TEMP`; when the
//!   system's disk is short of room and the disk of the timeline has more,
//!   beside the timeline. Before a target starts, the disk must keep a reserve
//!   free ([`reserve_of`]); when it does not, the target waits, and after
//!   `FARAMIR_SPACE_WAIT_MIN` minutes (10) it is left out and said so. A full
//!   system drive is how Windows ends up with no room for its page file.
//! * **The memory.** A worker costs the hives of the host it is on. Before a
//!   worker starts another target while others are running, the machine must
//!   have a floor of memory free ([`memory_floor`]); when it has not, the
//!   worker waits for the others to finish. One worker always runs: a run
//!   never waits for itself.
//! * **What a killed run leaves.** A run that is stopped cannot clean up after
//!   itself: [`clean_run`] deletes its folders, and every run starts by
//!   deleting those of runs that are no longer there ([`clean_stale`]).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

static ROOT: OnceLock<PathBuf> = OnceLock::new();

/// Under this much free, the system's temporary disk is short of room and a
/// disk with more is preferred.
const SHORT_OF_ROOM: u64 = 20 << 30;

/// The folders a run names after itself: `<prefix><pid>_…`.
pub const RUN_PREFIXES: [&str; 3] = ["faramir_img_", "faramir_arc_", "faramir_carve_"];

/// The folder this run's temporary files go under.
pub fn temp_root() -> PathBuf {
    if let Some(r) = ROOT.get() {
        return r.clone();
    }
    if let Some(v) = std::env::var_os("FARAMIR_TEMP").filter(|v| !v.is_empty()) {
        return PathBuf::from(v);
    }
    std::env::temp_dir()
}

/// Chooses the run's temporary folder (once) and says why: the one asked
/// (`--temp`, `FARAMIR_TEMP`), else the system's, else, when the system's
/// disk has less than 20 GB free and the timeline's disk has twice as much, a
/// `faramir-temp` folder beside the timeline.
pub fn choose(asked: Option<&Path>, output: Option<&Path>) -> (PathBuf, String) {
    let asked = asked.map(Path::to_path_buf).or_else(|| std::env::var_os("FARAMIR_TEMP").filter(|v| !v.is_empty()).map(PathBuf::from));
    let (root, why) = match asked {
        Some(a) => (a, "asked for".to_string()),
        None => {
            let sys = std::env::temp_dir();
            let sys_free = free_and_total(&sys).map(|(f, _)| f);
            let beside = output.map(|o| o.parent().filter(|d| !d.as_os_str().is_empty()).map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."))).map(|d| d.join("faramir-temp"));
            let beside_free = beside.as_deref().and_then(free_and_total).map(|(f, _)| f);
            match (sys_free, beside, beside_free) {
                (Some(s), Some(b), Some(o)) if s < SHORT_OF_ROOM && o >= s.saturating_mul(2) => {
                    (b, format!("the system's temporary disk has {} free, the timeline's has {}", human(s), human(o)))
                }
                _ => (sys, "the system's".to_string()),
            }
        }
    };
    let _ = std::fs::create_dir_all(&root);
    let _ = ROOT.set(root.clone());
    (temp_root_or(root), why)
}

fn temp_root_or(chosen: PathBuf) -> PathBuf {
    ROOT.get().cloned().unwrap_or(chosen)
}

/// What a temporary disk of `total` bytes must keep free: 2 GB, or an eighth
/// of a small disk. `FARAMIR_TEMP_RESERVE_MB` sets it.
pub fn reserve_of(total: u64) -> u64 {
    if let Some(mb) = std::env::var("FARAMIR_TEMP_RESERVE_MB").ok().and_then(|v| v.trim().parse::<u64>().ok()) {
        return mb << 20;
    }
    (2u64 << 30).min(total / 8)
}

/// The memory that must be free before one more worker starts while others
/// run: 1 GB, or an eighth of a small machine. `FARAMIR_MEMORY_FLOOR_MB` sets it.
pub fn memory_floor() -> u64 {
    if let Some(mb) = std::env::var("FARAMIR_MEMORY_FLOOR_MB").ok().and_then(|v| v.trim().parse::<u64>().ok()) {
        return mb << 20;
    }
    match total_memory() {
        Some(total) => (1u64 << 30).min(total / 8),
        None => 1 << 30,
    }
}

/// How long a target waits for room or memory before it stops waiting.
fn patience(var: &str, minutes: u64) -> Duration {
    Duration::from_secs(60 * std::env::var(var).ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(minutes))
}

/// `1.5 GB`, `340 MB`.
pub fn human(b: u64) -> String {
    if b >= 1 << 30 {
        format!("{:.1} GB", b as f64 / (1u64 << 30) as f64)
    } else {
        format!("{} MB", b.div_ceil(1 << 20))
    }
}

// ───────────────────────── a run says when it waits ─────────────────────────

type Listener = Box<dyn Fn(&str, &str) + Send + Sync>;
static LISTENER: OnceLock<Listener> = OnceLock::new();

/// Who is told when a target waits (`disk` or `memory`, and why). Set once.
pub fn on_wait(listener: impl Fn(&str, &str) + Send + Sync + 'static) {
    let _ = LISTENER.set(Box::new(listener));
}

fn tell(what: &str, detail: &str) {
    if let Some(l) = LISTENER.get() {
        l(what, detail);
    }
}

// ───────────────────────── room on the temporary disk ─────────────────────────

/// Waits until the disk of `dir` keeps its reserve free. `Err` when it still
/// does not after the wait: the target is left out. What is free is asked of
/// `free` (the system, or a test).
pub fn wait_for_room_with(dir: &Path, free: impl Fn(&Path) -> Option<(u64, u64)>, poll: Duration, patience: Duration) -> Result<(), String> {
    let started = Instant::now();
    let mut said = false;
    loop {
        let Some((avail, total)) = free(dir) else { return Ok(()) };
        let reserve = reserve_of(total);
        if avail >= reserve {
            return Ok(());
        }
        let detail = format!("{}: {} free, {} must stay free", dir.display(), human(avail), human(reserve));
        if started.elapsed() >= patience {
            return Err(format!("no room on the temporary disk after {} min ({detail}); free some, or give another folder with --temp", patience.as_secs() / 60));
        }
        if !said {
            said = true;
            crate::windows::diag::record(crate::errors::FaramirError::ResourceWait(format!("waiting for room on the temporary disk ({detail})")));
        }
        tell("disk", &detail);
        std::thread::sleep(poll);
    }
}

/// [`wait_for_room_with`] on the real disk: looked at every 15 seconds, for
/// `FARAMIR_SPACE_WAIT_MIN` minutes (10).
pub fn wait_for_room(dir: &Path) -> Result<(), String> {
    wait_for_room_with(dir, free_and_total, Duration::from_secs(15), patience("FARAMIR_SPACE_WAIT_MIN", 10))
}

// ───────────────────────── memory, one worker more ─────────────────────────

static RUNNING: AtomicUsize = AtomicUsize::new(0);
static GATE: Mutex<()> = Mutex::new(());
static MEMORY_SAID: AtomicBool = AtomicBool::new(false);

/// A worker on a target; dropped when the target is done.
pub struct Admission(());

impl Drop for Admission {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Lets a worker start a target: at once when it is the only one or the
/// machine has its floor of memory free, else when the others have finished
/// or memory has come back. It never waits longer than `patience`: a machine
/// that stays short is slow, not stopped.
pub fn admit_with(free: impl Fn() -> Option<u64>, floor: u64, poll: Duration, patience: Duration) -> Admission {
    let started = Instant::now();
    loop {
        {
            let _one_at_a_time = GATE.lock().unwrap_or_else(|e| e.into_inner());
            let running = RUNNING.load(Ordering::SeqCst);
            let avail = free();
            let enough = avail.is_none_or(|a| a >= floor);
            if running == 0 || enough || started.elapsed() >= patience {
                RUNNING.fetch_add(1, Ordering::SeqCst);
                return Admission(());
            }
            let detail = format!("{} free, {} wanted before another target starts ({running} running)", human(avail.unwrap_or(0)), human(floor));
            if !MEMORY_SAID.swap(true, Ordering::SeqCst) {
                crate::windows::diag::record(crate::errors::FaramirError::ResourceWait(format!("memory is short: targets wait for the ones running to finish ({detail})")));
            }
            tell("memory", &detail);
        }
        std::thread::sleep(poll);
    }
}

/// [`admit_with`] on the real machine: looked at every 2 seconds, for
/// `FARAMIR_MEMORY_WAIT_MIN` minutes (10).
pub fn admit() -> Admission {
    admit_with(available_memory, memory_floor(), Duration::from_secs(2), patience("FARAMIR_MEMORY_WAIT_MIN", 10))
}

// ───────────────────────── what a killed run leaves ─────────────────────────

/// The run a temporary folder belongs to: `faramir_img_<pid>_…`,
/// `faramir_arc_<pid>_…`, `faramir_carve_<pid>_…`.
pub fn run_pid(name: &str) -> Option<u32> {
    for prefix in RUN_PREFIXES {
        if let Some(rest) = name.strip_prefix(prefix) {
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() && rest[digits.len()..].starts_with('_') {
                return digits.parse().ok();
            }
        }
    }
    None
}

fn roots() -> Vec<PathBuf> {
    let mut v = vec![temp_root(), std::env::temp_dir()];
    if let Some(t) = std::env::var_os("FARAMIR_TEMP").filter(|t| !t.is_empty()) {
        v.push(PathBuf::from(t));
    }
    v.sort();
    v.dedup();
    v
}

fn size_of(dir: &Path) -> u64 {
    walkdir::WalkDir::new(dir).into_iter().flatten().filter_map(|e| e.metadata().ok()).filter(|m| m.is_file()).map(|m| m.len()).sum()
}

fn clean_under(roots: &[PathBuf], keep: impl Fn(u32, &std::fs::DirEntry) -> bool) -> u64 {
    let mut freed = 0u64;
    for root in roots {
        let Ok(rd) = std::fs::read_dir(root) else { continue };
        for e in rd.flatten() {
            let Some(pid) = run_pid(&e.file_name().to_string_lossy()) else { continue };
            if keep(pid, &e) || !e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            freed += size_of(&e.path());
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
    freed
}

/// The temporary folders of run `pid`, deleted; the bytes freed. For a run
/// that was stopped: killed, it could not clean up after itself.
pub fn clean_run(pid: u32) -> u64 {
    clean_under(&roots(), |p, _| p != pid)
}

/// The temporary folders left by runs that are no longer running (a run
/// killed, a machine switched off mid-run), deleted; the bytes freed. Only
/// folders faramir names after its runs, an hour old at least, of a process
/// that does not exist.
pub fn clean_stale() -> u64 {
    clean_stale_under(&roots(), Duration::from_secs(3600))
}

pub fn clean_stale_under(roots: &[PathBuf], at_least: Duration) -> u64 {
    let me = std::process::id();
    clean_under(roots, |pid, e| {
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|a| a >= at_least);
        pid == me || sys::alive(pid) || !old
    })
}

// ───────────────────────── what the machine has ─────────────────────────

/// Free and total bytes of the disk holding `p` (or its nearest existing
/// parent), when the system says.
pub fn free_and_total(p: &Path) -> Option<(u64, u64)> {
    let mut q = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().ok()?.join(p) };
    while !q.exists() {
        q = q.parent()?.to_path_buf();
    }
    sys::free_and_total(&q)
}

/// Physical memory free right now, bytes, when the system tells.
pub fn available_memory() -> Option<u64> {
    sys::available_memory()
}

/// The memory the machine has.
pub fn total_memory() -> Option<u64> {
    sys::total_memory()
}

#[cfg(windows)]
mod sys {
    use std::path::Path;

    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(dir: *const u16, avail: *mut u64, total: *mut u64, free: *mut u64) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn GetExitCodeProcess(process: isize, code: *mut u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
    }

    /// Whether process `pid` runs (when the system cannot say, it does).
    pub fn alive(pid: u32) -> bool {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;
        // SAFETY: plain Win32 calls; the handle is closed.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h == 0 {
                // no such process (or no right to ask: then it is not ours to clean)
                return std::io::Error::last_os_error().raw_os_error() != Some(87);
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(h, &mut code);
            CloseHandle(h);
            ok == 0 || code == STILL_ACTIVE
        }
    }

    pub fn free_and_total(p: &Path) -> Option<(u64, u64)> {
        let w: Vec<u16> = p.as_os_str().to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
        let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
        // SAFETY: a NUL-terminated wide string and three out-parameters of the documented size.
        let ok = unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, &mut total, &mut free) };
        (ok != 0 && total > 0).then_some((avail, total))
    }

    fn memory() -> Option<MemoryStatusEx> {
        let mut m = MemoryStatusEx {
            length: std::mem::size_of::<MemoryStatusEx>() as u32,
            memory_load: 0,
            total_phys: 0,
            avail_phys: 0,
            total_page_file: 0,
            avail_page_file: 0,
            total_virtual: 0,
            avail_virtual: 0,
            avail_extended_virtual: 0,
        };
        // SAFETY: a documented Win32 call that fills the struct whose size it is told.
        let ok = unsafe { GlobalMemoryStatusEx(&mut m) };
        (ok != 0).then_some(m)
    }

    pub fn available_memory() -> Option<u64> {
        memory().map(|m| m.avail_phys).filter(|v| *v > 0)
    }

    pub fn total_memory() -> Option<u64> {
        memory().map(|m| m.total_phys).filter(|v| *v > 0)
    }
}

#[cfg(unix)]
mod sys {
    use std::path::Path;

    /// Whether process `pid` runs.
    pub fn alive(pid: u32) -> bool {
        // SAFETY: kill(2) with signal 0 only asks whether the process exists.
        let r = unsafe { libc::kill(pid as libc::pid_t, 0) };
        r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    pub fn free_and_total(p: &Path) -> Option<(u64, u64)> {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
        // SAFETY: an all-zero statvfs is a valid value to be filled in.
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: a NUL-terminated path and the platform's own statvfs.
        let rc = unsafe { libc::statvfs(c.as_ptr(), &mut s) };
        if rc != 0 {
            return None;
        }
        let unit = if s.f_frsize > 0 { s.f_frsize as u64 } else { s.f_bsize as u64 };
        let total = (s.f_blocks as u64).saturating_mul(unit);
        (total > 0).then_some(((s.f_bavail as u64).saturating_mul(unit), total))
    }

    fn meminfo(key: &str) -> Option<u64> {
        let text = std::fs::read_to_string("/proc/meminfo").ok()?;
        let line = text.lines().find(|l| l.starts_with(key))?;
        let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some(kb * 1024)
    }

    /// Linux says it in `/proc/meminfo`; on another Unix with no such file
    /// nothing is known and nothing waits.
    #[cfg(not(target_os = "macos"))]
    pub fn available_memory() -> Option<u64> {
        meminfo("MemAvailable:")
    }

    #[cfg(not(target_os = "macos"))]
    pub fn total_memory() -> Option<u64> {
        meminfo("MemTotal:")
    }

    /// macOS: the pages that are free and the ones that are inactive (their
    /// content is given up as soon as memory is asked for), as the kernel
    /// counts them. It is what Activity Monitor leaves out of "Memory Used".
    #[cfg(target_os = "macos")]
    pub fn available_memory() -> Option<u64> {
        // SAFETY: an all-zero vm_statistics64 is a valid value to be filled in.
        let mut stats: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
        let mut count = libc::HOST_VM_INFO64_COUNT;
        // SAFETY: the documented call for HOST_VM_INFO64, given a struct of that
        // flavor and its size in the unit the call asks for; it only reads the host.
        #[allow(deprecated)]
        let rc = unsafe { libc::host_statistics64(libc::mach_host_self(), libc::HOST_VM_INFO64, &mut stats as *mut libc::vm_statistics64 as libc::host_info64_t, &mut count) };
        // SAFETY: sysconf only reads a constant of the system.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if rc != libc::KERN_SUCCESS || page <= 0 {
            return None;
        }
        Some((stats.free_count as u64 + stats.inactive_count as u64).saturating_mul(page as u64)).filter(|v| *v > 0)
    }

    #[cfg(target_os = "macos")]
    pub fn total_memory() -> Option<u64> {
        let mut total: u64 = 0;
        let mut size = std::mem::size_of::<u64>();
        // SAFETY: a NUL-terminated name, and an out-parameter of the size it is told.
        let rc = unsafe { libc::sysctlbyname(c"hw.memsize".as_ptr(), &mut total as *mut u64 as *mut libc::c_void, &mut size, std::ptr::null_mut(), 0) };
        (rc == 0 && total > 0).then_some(total)
    }
}

#[cfg(not(any(windows, unix)))]
mod sys {
    pub fn alive(_pid: u32) -> bool {
        true
    }
    pub fn free_and_total(_p: &std::path::Path) -> Option<(u64, u64)> {
        None
    }
    pub fn available_memory() -> Option<u64> {
        None
    }
    pub fn total_memory() -> Option<u64> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::sync::Arc;

    #[test]
    fn the_machine_says_what_it_has() {
        let (free, total) = free_and_total(&std::env::temp_dir()).expect("the temp disk says its size");
        assert!(total > 0 && free <= total);
        // a folder that is not there yet is on the disk of its nearest parent
        assert_eq!(free_and_total(&std::env::temp_dir().join("faramir_none").join("deeper")).map(|x| x.1), Some(total));
        // Windows, Linux and macOS say their memory: without it no target would ever wait for it
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        assert!(available_memory().is_some() && total_memory().is_some(), "{:?} of {:?}", available_memory(), total_memory());
        if let (Some(a), Some(t)) = (available_memory(), total_memory()) {
            assert!(a <= t && t > 256 << 20, "{a} of {t}");
            assert!(memory_floor() <= 1 << 30 && memory_floor() <= t / 8 + 1);
        }
        assert_eq!(reserve_of(100 << 30), 2 << 30);
        assert_eq!(reserve_of(8 << 30), 1 << 30, "an eighth of a small disk");
        assert_eq!((human(3 << 29), human(5 << 20), human(1)), ("1.5 GB".to_string(), "5 MB".to_string(), "1 MB".to_string()));
    }

    #[test]
    fn a_target_waits_for_room_and_is_left_out_when_none_comes() {
        let dir = std::env::temp_dir();
        let ms = Duration::from_millis;
        // plenty: no wait
        let t = Instant::now();
        assert!(wait_for_room_with(&dir, |_| Some((50 << 30, 100 << 30)), ms(200), ms(2000)).is_ok());
        assert!(t.elapsed() < ms(150));
        // a disk that does not say: nothing to wait for
        assert!(wait_for_room_with(&dir, |_| None, ms(200), ms(2000)).is_ok());
        // short, and room comes back while it waits
        let calls = Arc::new(AtomicU64::new(0));
        let c = calls.clone();
        let r = wait_for_room_with(&dir, move |_| Some((if c.fetch_add(1, Ordering::SeqCst) < 3 { 1 << 20 } else { 50 << 30 }, 100 << 30)), ms(10), ms(5000));
        assert!(r.is_ok() && calls.load(Ordering::SeqCst) == 4);
        // short for good: left out, and told how to get on
        let e = wait_for_room_with(&dir, |_| Some((1 << 20, 100 << 30)), ms(10), ms(60)).unwrap_err();
        assert!(e.contains("no room on the temporary disk") && e.contains("--temp"), "{e}");
        crate::windows::diag::clear();
    }

    #[test]
    fn one_worker_always_runs_and_the_next_waits_for_memory() {
        let ms = Duration::from_millis;
        let short = || Some(10u64 << 20);
        let floor = 1u64 << 30;
        // the first is let in whatever the memory
        let first = admit_with(short, floor, ms(10), ms(10_000));
        // the second waits while the first runs, and goes when it ends
        let t = Instant::now();
        let waiter = std::thread::spawn(move || {
            let _second = admit_with(short, floor, ms(10), ms(10_000));
            Instant::now()
        });
        std::thread::sleep(ms(120));
        drop(first);
        let entered = waiter.join().unwrap();
        assert!(entered.duration_since(t) >= ms(110), "it waited for the first: {:?}", entered.duration_since(t));
        // with memory to spare several run together
        let a = admit_with(|| Some(8 << 30), floor, ms(10), ms(10_000));
        let t = Instant::now();
        let b = admit_with(|| Some(8 << 30), floor, ms(10), ms(10_000));
        assert!(t.elapsed() < ms(100));
        // a machine that stays short is slow, not stopped
        let t = Instant::now();
        let c = admit_with(short, floor, ms(10), ms(80));
        assert!(t.elapsed() >= ms(70) && t.elapsed() < ms(2000));
        drop((a, b, c));
        crate::windows::diag::clear();
    }

    #[test]
    fn only_the_folders_of_runs_that_are_gone_are_deleted() {
        assert_eq!(run_pid("faramir_arc_1234_03beaea8_0"), Some(1234));
        assert_eq!(run_pid("faramir_img_77_0a_12"), Some(77));
        assert_eq!(run_pid("faramir_carve_5_x"), Some(5));
        // not a run's: a test's folder, another program's, a name cut short
        for other in ["faramir_case_1234_x", "faramir_arc_", "faramir_arc_12", "faramir_arc_x_1", "masstin_run_12", "faramir-temp"] {
            assert_eq!(run_pid(other), None, "{other}");
        }

        let root = std::env::temp_dir().join(format!("faramir_resources_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // a process that is surely gone: a child that has ended
        let gone = {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap()).arg("--list").stdout(std::process::Stdio::null()).spawn().unwrap();
            let pid = child.id();
            child.wait().unwrap();
            pid
        };
        let me = std::process::id();
        let dead = root.join(format!("faramir_arc_{gone}_aa_0"));
        let mine = root.join(format!("faramir_img_{me}_aa_0"));
        let other = root.join("faramir_case_1_x");
        for d in [&dead, &mine, &other] {
            std::fs::create_dir_all(d.join("sub")).unwrap();
            std::fs::write(d.join("sub").join("f"), vec![0u8; 1000]).unwrap();
        }
        std::fs::write(root.join(format!("faramir_arc_{gone}_file")), b"a file, not a folder").unwrap();
        let roots = [root.clone()];
        // young folders are left: the process may be one that just started under a reused number
        assert_eq!(clean_stale_under(&roots, Duration::from_secs(3600)), 0);
        assert!(dead.exists());
        assert_eq!(clean_stale_under(&roots, Duration::ZERO), 1000);
        assert!(!dead.exists() && mine.exists() && other.exists());
        assert!(root.join(format!("faramir_arc_{gone}_file")).exists());
        // a run that was stopped: its folders, whatever their age
        assert_eq!(clean_under(&roots, |p, _| p != me), 1000);
        assert!(!mine.exists() && other.exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
