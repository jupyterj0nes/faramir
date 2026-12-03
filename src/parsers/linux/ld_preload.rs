use crate::event::Event;
use crate::parsers::linux::error::LinuxPersistenceError;
use chrono::{DateTime, Utc};
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;

/// Parses /etc/ld.so.preload
pub fn parse_ld_so_preload(file_path: &Path, computer_name: &str) -> Result<Vec<Event>, LinuxPersistenceError> {
    if !file_path.exists() {
        return Err(LinuxPersistenceError::FileNotFound(file_path.display().to_string()));
    }

    let file = File::open(file_path)?;
    let metadata = fs::metadata(file_path)?;
    if metadata.len() == 0 {
        return Err(LinuxPersistenceError::LdPreloadEmpty(file_path.display().to_string()));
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

        // a comment runs from `#` to the end of the line
        let trimmed = trimmed.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let _ = line_idx;

        // Libraries separated by spaces or colons. The loader takes a bare name too
        // (it looks for it in its usual folders): every entry is a finding.
        for lib in trimmed.split(|c: char| c.is_whitespace() || c == ':') {
            if lib.is_empty() {
                continue;
            }

            let proc_name = lib.rsplit('/').next().unwrap_or(lib).to_string();

            events.push(Event {
                timestamp: fallback_timestamp.clone(),
                computer: computer_name.to_string(),
                artifact: "linux:rootkit:ld_so_preload".to_string(),
                event_id: 0,
                pid: 0,
                subject_username: "root".to_string(),
                target_username: "root".to_string(),
                processname: proc_name,
                commandline: Some(format!("Preloaded Dynamic Library: {}", lib)),
                source_file: super::evidence_path(file_path),
                ..Default::default()
            });
        }
    }

    if events.is_empty() {
        return Err(LinuxPersistenceError::LdPreloadEmpty(file_path.display().to_string()));
    }

    Ok(events)
}
