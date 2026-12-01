//! Triage packages: which collector made an archive, and which host it is of.
//!
//! The recognition (KAPE, Velociraptor, CyLR, UAC, the Cortex XDR offline
//! collector and the zip of its online triage, a plain Windows or Linux tree)
//! and the host name a package's own name carries are the evidencefs crate's
//! (`evidencefs::triage`). This module gives them the names faramir calls them
//! by.

pub use evidencefs::triage::is_cortex_online_layout;
pub use evidencefs::TriageType;

/// Metadata discovered about a triage package
#[derive(Debug, Clone)]
pub struct TriageInfo {
    pub kind: TriageType,
    pub source_path: String,
    pub hostname: Option<String>,
}

/// `<collector>/<collector>_<32 hex>_<32 hex>.zip`: the raw files one
/// collector of the Cortex XDR online triage brought, with their manifest.
pub fn is_cortex_online_collector_zip(entry: &str) -> bool {
    evidencefs::triage::cortex_online_collector(entry).is_some()
}

/// Detects what kind of triage package an archive is, based on its entry names and path
pub fn detect_triage_type(archive_path: &str, entries: &[String]) -> Option<TriageType> {
    evidencefs::triage::detect(archive_path, entries)
}

/// The host a package's own name carries, by the way its collector names it.
pub fn extract_triage_hostname(archive_path: &str, kind: TriageType) -> Option<String> {
    evidencefs::triage::hostname_from_name(archive_path, kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_triage_detect_velociraptor() {
        let entries = vec![
            "client_info.json".to_string(),
            "collection_context.json".to_string(),
            "uploads/auto/C/Windows/System32/winevt/Logs/Security.evtx".to_string(),
        ];
        let kind = detect_triage_type("Collection-SRV-DC01-20260406T100000Z.zip", &entries);
        assert_eq!(kind, Some(TriageType::Velociraptor));

        let host = extract_triage_hostname("Collection-SRV-DC01-20260406T100000Z.zip", TriageType::Velociraptor);
        assert_eq!(host, Some("SRV-DC01".to_string()));
    }

    #[test]
    fn test_triage_detect_kape() {
        let entries = vec![
            "_kape.cli".to_string(),
            "C/Windows/System32/winevt/Logs/Security.evtx".to_string(),
            "C/Windows/System32/config/SYSTEM".to_string(),
        ];
        let kind = detect_triage_type("DESKTOP-ABC123_20260406_183000.zip", &entries);
        assert_eq!(kind, Some(TriageType::Kape));

        let host = extract_triage_hostname("DESKTOP-ABC123_20260406_183000.zip", TriageType::Kape);
        assert_eq!(host, Some("DESKTOP-ABC123".to_string()));
    }

    #[test]
    fn test_triage_detect_cortex_xdr() {
        let entries = vec![
            "output/manifest.json".to_string(),
            "output/cortex-xdr-payload.log".to_string(),
        ];
        let kind = detect_triage_type("offline_collector_output_WEBSERV01_2026-04-06_12-00-00.zip", &entries);
        assert_eq!(kind, Some(TriageType::CortexXdr));

        let host = extract_triage_hostname("offline_collector_output_WEBSERV01_2026-04-06_12-00-00.zip", TriageType::CortexXdr);
        assert_eq!(host, Some("WEBSERV01".to_string()));
    }

    #[test]
    fn test_triage_detect_cortex_xdr_online() {
        let id = "0123456789abcdef0123456789abcdef";
        let entries = vec![
            "process_listing/process_listing_linux.csv".to_string(),
            "netstat/netstat.csv".to_string(),
            format!("cron_files/cron_files_{id}_{id}.zip"),
            format!("systemd_units/systemd_units_{id}_{id}.zip"),
        ];
        assert_eq!(detect_triage_type("websrv01.zip", &entries), Some(TriageType::CortexXdrOnline));
        // the name of the download is not where the host comes from
        assert_eq!(extract_triage_hostname("websrv01_2026.zip", TriageType::CortexXdrOnline), None);
    }

    #[test]
    fn test_cortex_online_collector_zip_name() {
        let id = "0123456789abcdef0123456789abcdef";
        assert!(is_cortex_online_collector_zip(&format!("auth_logs/auth_logs_{id}_{id}.zip")));
        assert!(is_cortex_online_collector_zip(&format!("auth_logs\\auth_logs_{id}_{id}.zip")));
        // another folder's name, a short id, a deeper path, not a zip
        assert!(!is_cortex_online_collector_zip(&format!("auth_logs/cron_files_{id}_{id}.zip")));
        assert!(!is_cortex_online_collector_zip("auth_logs/auth_logs_0123_4567.zip"));
        assert!(!is_cortex_online_collector_zip(&format!("a/auth_logs/auth_logs_{id}_{id}.zip")));
        assert!(!is_cortex_online_collector_zip(&format!("auth_logs/auth_logs_{id}_{id}.csv")));
    }

    #[test]
    fn test_cortex_online_layout_needs_more_than_a_folder_of_csv() {
        let id = "0123456789abcdef0123456789abcdef";
        // tables alone, when there are enough of the known ones
        let tables: Vec<String> = ["process_listing/p.csv", "netstat/netstat.csv", "lsof/lsof.csv", "mount/mount.csv", "env/env.csv"].iter().map(|s| s.to_string()).collect();
        assert!(is_cortex_online_layout(&tables));
        // a zip of somebody's spreadsheets is not one
        let other: Vec<String> = ["sales/2026.csv", "sales/2025.csv", "hr/people.csv", "it/assets.csv", "it/users.csv"].iter().map(|s| s.to_string()).collect();
        assert!(!is_cortex_online_layout(&other));
        // one collector zip alone is too little; with two tables it is enough
        let one = vec![format!("cron_files/cron_files_{id}_{id}.zip")];
        assert!(!is_cortex_online_layout(&one));
        let mut more = one.clone();
        more.push("netstat/netstat.csv".to_string());
        more.push("lsof/lsof.csv".to_string());
        assert!(is_cortex_online_layout(&more));
        // the offline collector's package is a different thing
        let offline = vec!["output/manifest.json".to_string(), "output/cortex-xdr-payload.log".to_string()];
        assert_eq!(detect_triage_type("offline_collector_output_H_2026-04-06_12-00-00.zip", &offline), Some(TriageType::CortexXdr));
    }

    #[test]
    fn test_triage_detect_uac() {
        let entries = vec![
            "uac.log".to_string(),
            "[root]/var/log/syslog".to_string(),
        ];
        let kind = detect_triage_type("uac-ubuntuhost-linux-20260406120000.tar.gz", &entries);
        assert_eq!(kind, Some(TriageType::Uac));

        let host = extract_triage_hostname("uac-ubuntuhost-linux-20260406120000.tar.gz", TriageType::Uac);
        assert_eq!(host, Some("ubuntuhost".to_string()));
    }
}
