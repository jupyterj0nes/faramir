use crate::event::Event;
use crate::parsers::linux::error::LinuxPersistenceError;
use chrono::{DateTime, Utc};
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;

/// Parses SSH authorized_keys file
pub fn parse_ssh_authorized_keys(file_path: &Path, computer_name: &str) -> Result<Vec<Event>, LinuxPersistenceError> {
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

    // Extract username from path (/home/<username>/.ssh/authorized_keys or /root/.ssh/authorized_keys)
    let user = file_path
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "user".to_string());

    let reader = BufReader::new(file);
    let mut events = Vec::new();

    let valid_types = [
        "ssh-rsa", "ssh-dss", "ssh-ed25519", "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com",
    ];

    for (line_idx, line_res) in super::lossy_lines(reader).enumerate() {
        let line = line_res.map_err(|e| LinuxPersistenceError::IoError(e.to_string()))?;
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        // Line might start with options, e.g. command="dump.sh",from="1.2.3.4" ssh-rsa AAA... comment
        // a key type OpenSSH knows, or any later one of the same shape followed by
        // its blob (security keys, certificates: `sk-ecdsa-…@openssh.com`, `…-cert-v01@openssh.com`)
        let looks_like_type = |t: &str| t.starts_with("ssh-") || t.starts_with("ecdsa-") || t.starts_with("sk-") || t.starts_with("rsa-sha2-");
        let key_type_idx = tokens.iter().position(|t| valid_types.contains(t)).or_else(|| tokens.windows(2).position(|w| looks_like_type(w[0]) && w[1].starts_with("AAAA")));

        if let Some(idx) = key_type_idx {
            let key_type = tokens[idx];
            let comment = tokens.get(idx + 2..).map(|s| s.join(" ")).unwrap_or_default();
            let options = if idx > 0 { tokens[..idx].join(" ") } else { String::new() };

            let mut details = format!("SSH Key ({}) Comment: {}", key_type, comment);
            if !options.is_empty() {
                details.push_str(&format!(" [Options: {}]", options));
            }

            events.push(Event {
                timestamp: fallback_timestamp.clone(),
                computer: computer_name.to_string(),
                artifact: "linux:ssh:authorized_key".to_string(),
                event_id: 0,
                pid: 0,
                subject_username: user.clone(),
                target_username: user.clone(),
                processname: "sshd".to_string(),
                commandline: Some(details),
                source_file: super::evidence_path(file_path),
                ..Default::default()
            });
        } else {
            // one line that is not a key must not hide the keys of the file
            crate::windows::diag::record(crate::errors::FaramirError::SshKeyInvalid(format!("{}:{}: unknown or malformed key type", super::evidence_path(file_path), line_idx + 1)));
        }
    }

    Ok(events)
}

/// Parses /etc/ssh/sshd_config for backdoor configurations
pub fn parse_sshd_config(file_path: &Path, computer_name: &str) -> Result<Vec<Event>, LinuxPersistenceError> {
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

    let reader = BufReader::new(file);
    let mut events = Vec::new();

    for (line_idx, line_res) in super::lossy_lines(reader).enumerate() {
        let line = line_res.map_err(|e| LinuxPersistenceError::IoError(e.to_string()))?;
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }

        let key = tokens[0];
        let val = tokens[1..].join(" ");

        if key.eq_ignore_ascii_case("AuthorizedKeysCommand") && !val.eq_ignore_ascii_case("none") {
            events.push(Event {
                timestamp: fallback_timestamp.clone(),
                computer: computer_name.to_string(),
                artifact: "linux:ssh:authorized_keys_command".to_string(),
                event_id: 0,
                pid: 0,
                subject_username: "root".to_string(),
                target_username: "root".to_string(),
                processname: tokens.get(1).unwrap_or(&"sshd").to_string(),
                commandline: Some(format!("sshd_config [line {}]: AuthorizedKeysCommand {}", line_idx + 1, val)),
                source_file: super::evidence_path(file_path),
                ..Default::default()
            });
        } else if key.eq_ignore_ascii_case("ForceCommand") && !val.eq_ignore_ascii_case("none") {
            events.push(Event {
                timestamp: fallback_timestamp.clone(),
                computer: computer_name.to_string(),
                artifact: "linux:ssh:force_command".to_string(),
                event_id: 0,
                pid: 0,
                subject_username: "root".to_string(),
                target_username: "root".to_string(),
                processname: tokens.get(1).unwrap_or(&"sshd").to_string(),
                commandline: Some(format!("sshd_config [line {}]: ForceCommand {}", line_idx + 1, val)),
                source_file: super::evidence_path(file_path),
                ..Default::default()
            });
        }
    }

    Ok(events)
}
