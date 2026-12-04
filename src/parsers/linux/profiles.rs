use crate::event::Event;
use crate::parsers::linux::error::LinuxPersistenceError;
use chrono::{DateTime, Utc};
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;

/// Checks if a shell line has persistence or backdoor indicators
pub fn evaluate_shell_line(line: &str) -> Option<&'static str> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    if trimmed.contains("/dev/tcp/") || trimmed.contains("/dev/udp/") {
        return Some("bash_socket_reverse_shell");
    }
    if trimmed.contains("bash -i") || trimmed.contains("sh -i") || trimmed.contains("zsh -i") {
        return Some("interactive_shell_spawn");
    }
    if trimmed.contains("nc ") || trimmed.contains("ncat ") || trimmed.contains("netcat ") {
        return Some("netcat_network_execution");
    }
    if trimmed.contains("curl ") && (trimmed.contains("| bash") || trimmed.contains("| sh") || trimmed.contains("-o /tmp") || trimmed.contains("-o /dev/shm")) {
        return Some("curl_piped_or_download_exec");
    }
    if trimmed.contains("wget ") && (trimmed.contains("| bash") || trimmed.contains("| sh") || trimmed.contains("-O /tmp") || trimmed.contains("-O /dev/shm")) {
        return Some("wget_piped_or_download_exec");
    }
    if trimmed.contains("base64 -d") || trimmed.contains("base64 --decode") {
        return Some("base64_encoded_payload");
    }
    if trimmed.contains("python -c") || trimmed.contains("python3 -c") || trimmed.contains("perl -e") || trimmed.contains("ruby -e") || trimmed.contains("php -r") {
        return Some("one_liner_interpreter_payload");
    }
    if trimmed.starts_with("export PATH=") && (trimmed.contains("/tmp") || trimmed.contains("/dev/shm") || trimmed.starts_with("export PATH=.:") || trimmed.contains(":. :")) {
        return Some("path_environment_hijack");
    }
    if trimmed.starts_with("alias sudo=") || trimmed.starts_with("alias su=") || trimmed.starts_with("alias ssh=") {
        return Some("credential_harvesting_alias");
    }
    if (trimmed.contains("/tmp/") || trimmed.contains("/dev/shm/") || trimmed.contains("/var/tmp/")) && (trimmed.contains(".sh") || trimmed.contains("./") || trimmed.ends_with('&')) {
        return Some("temp_directory_script_execution");
    }
    // a library loaded into every program the shell starts
    if trimmed.contains("LD_PRELOAD=") || trimmed.contains("LD_AUDIT=") {
        return Some("library_preload_hook");
    }
    // the history of the shell turned off or thrown away
    if ["HISTFILE=/dev/null", "unset HISTFILE", "HISTSIZE=0", "HISTFILESIZE=0", "set +o history", "history -c"].iter().any(|h| trimmed.contains(h)) {
        return Some("history_tampering");
    }
    // a function named as the command that asks for a password
    if ["sudo", "su", "ssh", "passwd"].iter().any(|n| trimmed.starts_with(&format!("{n}()")) || trimmed.starts_with(&format!("{n} ()")) || trimmed.starts_with(&format!("function {n} ")) || trimmed.starts_with(&format!("function {n}("))) {
        return Some("credential_harvesting_function");
    }
    // a tool one looks at the system with, answered by something else (`alias ls='ls --color'` is the tool itself)
    if let Some((name, body)) = trimmed.strip_prefix("alias ").and_then(|a| a.split_once('=')) {
        let name = name.trim();
        let first = body.trim().trim_matches(|c| c == '"' || c == '\'').split_whitespace().next().unwrap_or("");
        // (itself, unless what it prints goes through something else: `ps aux | grep -v miner`)
        let itself = (first == name || first.rsplit('/').next() == Some(name) || first == "command") && !body.contains('|') && !body.contains(';') && !body.contains("&&");
        if ["ls", "ps", "netstat", "ss", "top", "htop", "lsof", "find", "crontab", "systemctl", "cat", "who", "w", "last", "id", "history", "kill"].contains(&name) && !itself {
            return Some("tool_shadowing_alias");
        }
    }
    if let Some(target) = executed_path(trimmed) {
        if is_unusual_exec_location(target) {
            return Some("unusual_location_execution");
        }
        if is_backgrounded(trimmed) {
            return Some("background_execution");
        }
    }

    None
}

/// The absolute path a profile line runs, when its command position holds
/// one: `/opt/x/run.sh`, `exec /opt/x/run.sh`, `nohup /opt/x/run.sh &`,
/// `. /opt/x/env.sh`, `source /opt/x/env.sh`, `(/opt/x/run.sh &)`.
pub fn executed_path(line: &str) -> Option<&str> {
    let mut tokens = line.trim_start_matches('(').split_whitespace().peekable();
    while let Some(t) = tokens.peek() {
        if matches!(*t, "exec" | "nohup" | "setsid" | "source" | "." | "sudo" | "eval" | "command" | "bash" | "sh" | "zsh") {
            tokens.next();
        } else {
            break;
        }
    }
    let first = tokens.next()?;
    let first = first.trim_matches(|c| c == '"' || c == '\'' || c == ')');
    first.starts_with('/').then_some(first)
}

/// Executables that belong in a login script live in `/usr`, `/bin`, `/sbin`,
/// `/etc` and `/lib`; anything run from `/opt`, `/home`, `/root`, `/srv`,
/// `/var`, `/mnt`, `/media` or a hidden directory deserves a row.
pub fn is_unusual_exec_location(path: &str) -> bool {
    let roots = ["/opt/", "/home/", "/root/", "/srv/", "/var/", "/mnt/", "/media/", "/run/user/"];
    roots.iter().any(|r| path.starts_with(r)) || path.contains("/.")
}

/// `… &` (not `&&`), `nohup …`, `setsid …`.
pub fn is_backgrounded(line: &str) -> bool {
    let t = line.trim_end();
    (t.ends_with('&') && !t.ends_with("&&")) || t.starts_with("nohup ") || t.starts_with("setsid ") || t.starts_with("(") && t.ends_with("&)")
}

/// Parses shell profile or RC script (/etc/profile, ~/.bashrc, rc.local, etc.)
pub fn parse_shell_script(file_path: &Path, computer_name: &str) -> Result<Vec<Event>, LinuxPersistenceError> {
    if !file_path.exists() {
        return Err(LinuxPersistenceError::FileNotFound(file_path.display().to_string()));
    }

    let file = File::open(file_path)?;
    let metadata = fs::metadata(file_path)?;
    if metadata.len() == 0 {
        return Err(LinuxPersistenceError::EmptyFile(file_path.display().to_string()));
    }

    let fallback_timestamp = metadata
        .modified()
        .ok()
        .map(|st| {
            let dt: DateTime<Utc> = st.into();
            dt.format(crate::windows::techniques::FORMAT_DATE).to_string()
        })
        .unwrap_or_else(|| "1970-01-01 00:00:00.000".to_string());

    let filename = file_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let is_rc_local = filename == "rc.local";
    let reader = BufReader::new(file);
    let mut events = Vec::new();

    for (line_idx, line_res) in super::lossy_lines(reader).enumerate() {
        let line = line_res.map_err(|e| LinuxPersistenceError::IoError(e.to_string()))?;
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if is_rc_local {
            // In rc.local, every non-comment command executes on boot with root privilege!
            if trimmed != "exit 0" {
                let proc_name = trimmed.split_whitespace().next().unwrap_or("rc.local").to_string();
                events.push(Event {
                    timestamp: fallback_timestamp.clone(),
                    computer: computer_name.to_string(),
                    artifact: "linux:boot:rc_local".to_string(),
                    event_id: 0,
                    pid: 0,
                    subject_username: "root".to_string(),
                    target_username: "root".to_string(),
                    processname: proc_name,
                    commandline: Some(format!("rc.local [line {}]: {}", line_idx + 1, trimmed)),
                    source_file: super::evidence_path(file_path),
                    ..Default::default()
                });
            }
        } else if let Some(indicator) = evaluate_shell_line(trimmed) {
            let proc_name = trimmed.split_whitespace().next().unwrap_or(filename).to_string();
            events.push(Event {
                timestamp: fallback_timestamp.clone(),
                computer: computer_name.to_string(),
                artifact: format!("linux:shell:{}", indicator),
                event_id: 0,
                pid: 0,
                subject_username: "user".to_string(),
                target_username: "user".to_string(),
                processname: proc_name,
                commandline: Some(format!("{} [line {}]: {}", filename, line_idx + 1, trimmed)),
                source_file: super::evidence_path(file_path),
                ..Default::default()
            });
        }
    }

    Ok(events)
}
