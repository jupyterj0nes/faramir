use serde::{Deserialize, Serialize};

/// Structure for an extracted event/persistence item matching Caarea & Masstin standard formats
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Event {
    pub timestamp: String,
    pub computer: String,
    pub artifact: String,
    pub event_id: u64,
    pub pid: u32,
    pub subject_username: String,
    pub target_username: String,
    pub processname: String,
    pub commandline: Option<String>,
    pub source_file: String,
    /// How sure an entry that is no longer on the live system is: `high`, `medium`
    /// or `low` (see [`crate::csv_out`]). Empty for what the system shows now.
    #[serde(default)]
    pub confidence: String,
    /// Where an entry that is no longer on the live system was found, as
    /// `<kind>:<place>` (`hive_cell:0x9bc0b8`, `usn:0x25ab3c0`, `mft_record:1234`).
    /// Empty for what the system shows now.
    #[serde(default)]
    pub recovered_from: String,
}
