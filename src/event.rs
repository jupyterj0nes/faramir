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

/// The machine a piece of evidence is: the name most of its rows carry, or
/// `fallback` when it gave none. What is recovered from the same evidence
/// afterwards (carved) is given this name, so one machine stays one machine.
pub fn machine_of<'a>(events: impl Iterator<Item = &'a Event>, fallback: &str) -> String {
    let mut seen: Vec<(&str, usize)> = Vec::new();
    for e in events.filter(|e| !e.computer.is_empty()) {
        match seen.iter_mut().find(|(name, _)| *name == e.computer) {
            Some((_, n)) => *n += 1,
            None => seen.push((&e.computer, 1)),
        }
    }
    // (the first seen wins a tie: `max_by_key` would give the last)
    let mut best: Option<(&str, usize)> = None;
    for (name, n) in seen {
        if best.is_none_or(|(_, m)| n > m) {
            best = Some((name, n));
        }
    }
    best.map(|(name, _)| name.to_string()).unwrap_or_else(|| fallback.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(computer: &str) -> Event {
        Event { computer: computer.to_string(), ..Default::default() }
    }

    #[test]
    fn the_machine_is_the_name_its_rows_carry() {
        let rows = [row("web01.example.org"), row("web01.example.org"), row("web01.example.org")];
        assert_eq!(machine_of(rows.iter(), "Webserver"), "web01.example.org");
    }

    #[test]
    fn with_no_rows_the_machine_is_the_fallback() {
        assert_eq!(machine_of([].iter(), "Webserver"), "Webserver");
        assert_eq!(machine_of([row("")].iter(), "Webserver"), "Webserver");
    }

    #[test]
    fn the_name_most_rows_carry_wins_and_a_tie_goes_to_the_first() {
        let rows = [row("a"), row("b"), row("b"), row("")];
        assert_eq!(machine_of(rows.iter(), "x"), "b");
        let tie = [row("a"), row("b")];
        assert_eq!(machine_of(tie.iter(), "x"), "a");
    }
}
