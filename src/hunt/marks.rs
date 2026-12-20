//! The analyst's marks of an earlier faramir CSV (`verdict`, `notes`),
//! carried onto the rows of a new run over the same evidence
//! (`--carry-marks old.csv`). A row is found again by a hash of its 14
//! event columns, the same hash masstin's `--carry-marks` uses: the hunt's
//! columns are not part of the identity, so marking a row or running the
//! hunt again does not lose the mark.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::errors::FaramirError;

/// The 14 event columns, in order, as the header names them.
pub use crate::csv_out::BASE_COLUMNS;

/// Identity of a row across runs: FNV-1a over its 14 event columns (the
/// same function, over the same columns, as masstin's `row_hash`).
pub fn row_hash<S: AsRef<str>>(base: &[S]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for f in base.iter().take(BASE_COLUMNS.len()) {
        for &b in f.as_ref().as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Marked rows of one or more earlier timelines, by row hash.
#[derive(Debug, Default)]
pub struct Marks {
    map: HashMap<u64, (String, String)>,
    /// Files read without error.
    pub files: usize,
}

/// A mark of a row no timeline has any more: the evidence the row came from
/// was taken out of the case, or reads differently now. Kept in the file of
/// the timeline (its `marks_left` key) and put back on the row when a later
/// run has it again.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Left {
    /// The 14 event columns of the row, as they were.
    pub row: Vec<String>,
    #[serde(default)]
    pub verdict: String,
    #[serde(default)]
    pub notes: String,
    /// When the row was found gone (UTC).
    #[serde(default)]
    pub left: String,
    /// What this faramir does not know of it: written back as it was.
    #[serde(flatten)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

/// The marked rows of a timeline: the 14 event columns of each, its verdict
/// and its notes. A file that cannot be opened is 7012; one that is not a
/// faramir timeline with a `verdict`/`notes` tail, 7014.
pub fn marked_rows(path: &Path) -> Result<Vec<(Vec<String>, String, String)>, FaramirError> {
    let shown = path.display().to_string();
    let mut rdr = csv::ReaderBuilder::new().has_headers(false).flexible(true).from_path(path).map_err(|e| FaramirError::HuntMarksOpenFailed(format!("{shown}: {e}")))?;
    let mut records = rdr.records();
    let header: Vec<String> = match records.next() {
        Some(Ok(h)) => h.iter().map(|c| c.trim().trim_start_matches('\u{feff}').trim_matches('"').to_ascii_lowercase()).collect(),
        _ => return Err(FaramirError::HuntMarksNotTimeline(format!("{shown}: cannot read the header"))),
    };
    // (a timeline written before two of the columns had a name is read too)
    if !crate::csv_out::is_base_header(&header) {
        return Err(FaramirError::HuntMarksNotTimeline(format!("{shown}: the header does not start with the 14 event columns (timestamp … source_file)")));
    }
    let (vi, ni) = match (header.iter().position(|c| c == "verdict"), header.iter().position(|c| c == "notes")) {
        (Some(v), Some(n)) => (v, n),
        _ => return Err(FaramirError::HuntMarksNotTimeline(format!("{shown}: no verdict/notes columns (written before the analysis tail existed)"))),
    };
    let mut out = Vec::new();
    for rec in records.flatten() {
        let v = crate::csv_out::undefuse(rec.get(vi).unwrap_or(""));
        let n = crate::csv_out::undefuse(rec.get(ni).unwrap_or(""));
        if v.is_empty() && n.is_empty() {
            continue;
        }
        // the hash is over the values as they were in the evidence, not as the CSV escapes them
        let base: Vec<String> = rec.iter().take(BASE_COLUMNS.len()).map(|f| crate::csv_out::undefuse(f).to_string()).collect();
        if base.len() < BASE_COLUMNS.len() {
            continue;
        }
        out.push((base, v.to_string(), n.to_string()));
    }
    Ok(out)
}

impl Marks {
    /// Read the marked rows of every path. A file that cannot be opened
    /// (7012) or is not a faramir timeline with a `verdict`/`notes` tail
    /// (7014) is reported and skipped; the rest are loaded (7013).
    pub fn load(paths: &[PathBuf]) -> (Marks, Vec<FaramirError>) {
        let mut marks = Marks::default();
        let mut errors = Vec::new();
        for path in paths {
            match marked_rows(path) {
                Ok(rows) => {
                    let loaded = rows.len();
                    for (base, v, n) in rows {
                        marks.map.insert(row_hash(&base), (v, n));
                    }
                    marks.files += 1;
                    errors.push(FaramirError::HuntMarksLoaded(format!("{loaded} marked row(s) from {}", path.display())));
                }
                Err(e) => errors.push(e),
            }
        }
        (marks, errors)
    }

    /// Adds the marks kept of rows an earlier run no longer had: a row that
    /// is back gets its mark back. A mark a timeline gives for the same row
    /// is the one that counts.
    pub fn add_left(&mut self, left: &[Left]) {
        for l in left {
            self.map.entry(row_hash(&l.row)).or_insert_with(|| (l.verdict.clone(), l.notes.clone()));
        }
    }

    /// The marks that are of no row of the new timeline (`rows`: the 14
    /// event columns of each of its rows), to be kept until a run has the
    /// row again: the ones kept before that still have no row, then the
    /// marked rows of every timeline in `carried` that are gone, each once.
    pub fn left_behind<B: AsRef<[String]>>(before: &[Left], carried: &[PathBuf], rows: impl IntoIterator<Item = B>, now: &str) -> Vec<Left> {
        let there: std::collections::HashSet<u64> = rows.into_iter().map(|b| row_hash(b.as_ref())).collect();
        let mut out: Vec<Left> = Vec::new();
        let mut at: HashMap<u64, usize> = HashMap::new();
        for l in before {
            let h = row_hash(&l.row);
            if !there.contains(&h) && !at.contains_key(&h) {
                at.insert(h, out.len());
                out.push(l.clone());
            }
        }
        for path in carried {
            for (row, verdict, notes) in marked_rows(path).unwrap_or_default() {
                let h = row_hash(&row);
                if there.contains(&h) {
                    continue;
                }
                match at.get(&h) {
                    // (the mark a timeline has for a row kept before is the later one)
                    Some(&i) => {
                        if out[i].verdict != verdict || out[i].notes != notes {
                            (out[i].verdict, out[i].notes, out[i].left) = (verdict, notes, now.to_string());
                        }
                    }
                    None => {
                        at.insert(h, out.len());
                        out.push(Left { row, verdict, notes, left: now.to_string(), other: Default::default() });
                    }
                }
            }
        }
        out
    }

    /// The marks of the row with these 14 event columns.
    pub fn get<S: AsRef<str>>(&self, base: &[S]) -> Option<&(String, String)> {
        self.map.get(&row_hash(base))
    }

    /// How many of the marked rows are none of `rows` (each the 14 event
    /// columns of a row of the new timeline): marks of rows the evidence no
    /// longer gives, which the new timeline cannot carry.
    pub fn unmatched<B: AsRef<[String]>>(&self, rows: impl IntoIterator<Item = B>) -> usize {
        let mut left: std::collections::HashSet<u64> = self.map.keys().copied().collect();
        for base in rows {
            if left.is_empty() {
                break;
            }
            left.remove(&row_hash(base.as_ref()));
        }
        left.len()
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("faramir_marks_{}_{}", std::process::id(), name))
    }

    #[test]
    fn marks_of_rows_that_are_gone_are_kept_and_go_back_when_the_row_is_back() {
        let dir = tmp("left");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base = |host: &str| -> Vec<String> { ["2026-10-28 12:00:00.000", host, "windows:persistence:registry_run_key", "0", "0", "bob", "", "x.exe", "c:\\x.exe", "SOFTWARE", "", "", "", ""].iter().map(|s| s.to_string()).collect() };
        let line = |host: &str, verdict: &str, notes: &str| format!("{},,,,{verdict},{notes}", base(host).join(","));
        let old = dir.join("old.csv");
        std::fs::write(&old, format!("{}\n{}\n{}\n{}\n", crate::csv_out::HEADER, line("WS01", "confirmed", "the lead"), line("WS02", "benign", ""), line("WS03", "", ""))).unwrap();
        let rows = marked_rows(&old).unwrap();
        assert_eq!(rows.len(), 2, "only the rows with a verdict or a note");
        assert_eq!((rows[0].0.clone(), rows[0].1.as_str(), rows[0].2.as_str()), (base("WS01"), "confirmed", "the lead"));
        // the new timeline has WS02 and WS03 only: the mark of WS01 is left behind
        let now = [base("WS02"), base("WS03")];
        let left = Marks::left_behind(&[], std::slice::from_ref(&old), now.iter(), "2026-12-20 10:00:00");
        assert_eq!(left, vec![Left { row: base("WS01"), verdict: "confirmed".into(), notes: "the lead".into(), left: "2026-12-20 10:00:00".into(), other: Default::default() }]);
        // kept, it is not kept twice, and a mark made since on the same row is the one that stays
        let again = Marks::left_behind(&left, std::slice::from_ref(&old), now.iter(), "2026-12-21 10:00:00");
        assert_eq!(again, left, "the same mark: when it was left does not move");
        std::fs::write(&old, format!("{}\n{}\n", crate::csv_out::HEADER, line("WS01", "suspicious", "looked again"))).unwrap();
        let later = Marks::left_behind(&left, std::slice::from_ref(&old), now.iter(), "2026-12-21 10:00:00");
        assert_eq!((later.len(), later[0].verdict.as_str(), later[0].left.as_str()), (1, "suspicious", "2026-12-21 10:00:00"));
        // the row is back: its mark goes onto it, and is not left any more
        let (mut marks, _) = Marks::load(&[]);
        marks.add_left(&left);
        assert_eq!(marks.get(&base("WS01")), Some(&("confirmed".to_string(), "the lead".to_string())));
        assert!(Marks::left_behind(&left, &[], [base("WS01")].iter(), "x").is_empty());
        // a mark a timeline gives for that row is the one that counts
        let (mut marks, _) = Marks::load(std::slice::from_ref(&old));
        marks.add_left(&left);
        assert_eq!(marks.get(&base("WS01")).map(|m| m.0.as_str()), Some("suspicious"));
        // what this faramir does not know of a kept mark is written back
        let odd: Left = serde_json::from_str(r#"{"row": ["a"], "verdict": "benign", "by": "alice"}"#).unwrap();
        assert_eq!(serde_json::to_value(&odd).unwrap()["by"], "alice");
        // a file that is not a timeline gives no rows, and its code
        std::fs::write(&old, "not,a,timeline\n").unwrap();
        assert_eq!(marked_rows(&old).unwrap_err().code(), "ERR_HUNT_MARKS_NOT_TIMELINE");
        assert_eq!(marked_rows(&dir.join("none.csv")).unwrap_err().code(), "ERR_HUNT_MARKS_OPEN");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hash_depends_on_the_fourteen_columns_only() {
        let a = ["t", "h", "a", "0", "", "u", "", "", "", "u", "", "", "c", "pp"];
        let mut b = a.to_vec();
        b.extend(["significant", "90", "why", "confirmed", "note"]);
        assert_eq!(row_hash(&a), row_hash(&b));
        let mut c = a;
        c[12] = "other";
        assert_ne!(row_hash(&a), row_hash(&c));
        assert_ne!(row_hash(&["a", "b"]), row_hash(&["ab", ""]), "field boundaries count");
        // masstin's value for the same fields (FNV-1a 64, 0xff between fields)
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for f in a {
            for &x in f.as_bytes() {
                h ^= x as u64;
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            h ^= 0xff;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        assert_eq!(row_hash(&a), h);
    }

    #[test]
    fn loads_marked_rows_and_skips_the_rest() {
        let p = tmp("ok.csv");
        std::fs::write(
            &p,
            "timestamp,computer,artifact,event_id,state,target_username,reserved_1,processname,reserved_2,subject_username,reserved_3,pid,commandline,source_file,hunt,hunt_score,hunt_why,verdict,notes\n\
             2026-10-28 12:00:00.000,H,linux:cron:system_job,0,\"\",root,\"\",\"\",\"\",root,\"\",\"\",/tmp/.x/run.sh,crond,significant,90,rule H3001 (high): x,confirmed,#ir-4711\n\
             2026-10-28 12:00:00.000,H,linux:cron:system_job,0,\"\",root,\"\",\"\",\"\",root,\"\",\"\",/usr/bin/x,crond,,,,,\n\
             2026-10-28 12:00:00.000,H,linux:cron:system_job,0,\"\",root,\"\",\"\",\"\",root,\"\",\"\",/usr/bin/y,crond,habitual,0,stock Linux entry,,seen before\n",
        )
        .unwrap();
        let (m, errs) = Marks::load(std::slice::from_ref(&p));
        let _ = std::fs::remove_file(&p);
        assert_eq!(m.len(), 2);
        assert_eq!(m.files, 1);
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].error_number(), 7013);
        let base = ["2026-10-28 12:00:00.000", "H", "linux:cron:system_job", "0", "", "root", "", "", "", "root", "", "", "/tmp/.x/run.sh", "crond"];
        assert_eq!(m.get(&base), Some(&("confirmed".to_string(), "#ir-4711".to_string())));
        let base = ["2026-10-28 12:00:00.000", "H", "linux:cron:system_job", "0", "", "root", "", "", "", "root", "", "", "/usr/bin/y", "crond"];
        assert_eq!(m.get(&base), Some(&(String::new(), "seen before".to_string())));
        let base = ["2026-10-28 12:00:00.000", "H", "linux:cron:system_job", "0", "", "root", "", "", "", "root", "", "", "/usr/bin/x", "crond"];
        assert_eq!(m.get(&base), None);
    }

    #[test]
    fn missing_file_and_foreign_csv_are_reported() {
        let (m, errs) = Marks::load(&[tmp("missing.csv")]);
        assert!(m.is_empty());
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].error_number(), 7012);

        let p = tmp("foreign.csv");
        std::fs::write(&p, "timestamp,computer,artifact,event_id,pid\n1,2,3,4,5\n").unwrap();
        let (m, errs) = Marks::load(std::slice::from_ref(&p));
        let _ = std::fs::remove_file(&p);
        assert!(m.is_empty());
        assert_eq!(errs[0].error_number(), 7014);

        let p = tmp("old.csv");
        std::fs::write(&p, "time_created,dst_computer,event_type,event_id,logon_type,target_user_name,target_domain_name,src_computer,src_ip,subject_user_name,subject_domain_name,logon_id,detail,log_filename\n").unwrap();
        let (m, errs) = Marks::load(std::slice::from_ref(&p));
        let _ = std::fs::remove_file(&p);
        assert!(m.is_empty());
        assert_eq!(errs[0].error_number(), 7014);
        assert!(errs[0].to_string().contains("verdict/notes"), "{}", errs[0]);
    }

    #[test]
    fn the_marks_of_rows_that_are_gone_are_counted() {
        let p = tmp("gone.csv");
        let row = |command: &str, verdict: &str| format!("2026-10-28 12:00:00.000,H,linux:cron:system_job,0,,root,,,,root,,,{command},crond,,,,{verdict},\n");
        std::fs::write(&p, format!("{}\n{}{}{}", crate::csv_out::HEADER, row("/usr/bin/a", "benign"), row("/usr/bin/b", "confirmed"), row("/usr/bin/c", ""))).unwrap();
        let (m, _) = Marks::load(std::slice::from_ref(&p));
        let _ = std::fs::remove_file(&p);
        assert_eq!(m.len(), 2);
        let base = |command: &str| -> Vec<String> { ["2026-10-28 12:00:00.000", "H", "linux:cron:system_job", "0", "", "root", "", "", "", "root", "", "", command, "crond"].iter().map(|s| s.to_string()).collect() };
        // every marked row is still there, twice over: none is left behind
        assert_eq!(m.unmatched([base("/usr/bin/a"), base("/usr/bin/b"), base("/usr/bin/a"), base("/usr/bin/c")]), 0);
        // the row of b is gone: its mark is of no row
        assert_eq!(m.unmatched([base("/usr/bin/a"), base("/usr/bin/c")]), 1);
        assert_eq!(m.unmatched(Vec::<Vec<String>>::new()), 2);
        assert_eq!(Marks::default().unmatched([base("/usr/bin/a")]), 0);
    }
}
