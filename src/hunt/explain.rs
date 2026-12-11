//! Why a row has the score it has: the sum, shown.
//!
//! The three hunt columns of a row say everything the hunt decided about it;
//! this reads them back and lays the number out: each rule that fired with
//! the points it is worth on that system, which of them count once because
//! they read the same fact, what the statistical test gave, and how the total
//! comes out of the two. Nothing is evaluated again: a timeline written last
//! month explains itself the same way, and so does a row in the window.

use super::measured;
use super::normalize::{split_artifact, Os};
use super::rules;

/// What a rule that fired added to the score.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Counted {
    /// Its points are in the sum.
    Yes,
    /// It reads the same fact as a heavier rule (the folder of what runs): counted once, there.
    SameFact(String),
    /// It fires on more than one clean row in ten of this system: it is said and adds nothing.
    Noise,
    /// The row is vouched for, or the rule does not speak for this kind of row: nothing is added.
    No,
}

/// One rule that fired on the row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub id: String,
    /// The level it had on this run: `high`, `medium`, `low`.
    pub level: String,
    /// The level the catalogue gives it, when the run was told another.
    pub level_by_default: Option<&'static str>,
    pub title: String,
    pub attack: String,
    /// What it is worth on this system, measured on the clean reference.
    pub points: u32,
    pub counted: Counted,
}

/// What the statistical test said of the row.
#[derive(Debug, Clone, PartialEq)]
pub struct Test {
    pub p: f64,
    pub points: u32,
    /// Its clause in `hunt_why`, as written.
    pub clause: String,
}

/// The score of a row, laid out.
#[derive(Debug, Clone, PartialEq)]
pub struct Breakdown {
    /// `significant`, `candidate`, `habitual`, `baseline`, `not_evaluated`, or empty when the hunt was off.
    pub state: String,
    pub score: u32,
    pub parts: Vec<Part>,
    /// The points of the rules that count, added.
    pub rules_total: u32,
    pub test: Option<Test>,
    /// The rest of `hunt_why`: `deleted`, `on 2 of 5 hosts`, `stock Windows entry`…
    pub words: Vec<String>,
    /// Whether the parts add up to the score written in the timeline.
    pub adds_up: bool,
}

/// How rare one clean row in `share` is, in points.
fn points_of_share(p: f64) -> u32 {
    if p > 0.0 && p < 1.0 {
        (-10.0 * p.log10()).round().clamp(0.0, 100.0) as u32
    } else {
        0
    }
}

/// `rule H1009 (high): Script run from a user-writable folder [T1059]` in its parts.
fn rule_clause(clause: &str) -> Option<(String, String, String, String)> {
    let rest = clause.trim().strip_prefix("rule ")?;
    let (id, rest) = rest.split_once(" (")?;
    let (level, rest) = rest.split_once("): ")?;
    let (title, attack) = match rest.rsplit_once(" [") {
        Some((t, a)) => (t, a.trim_end_matches(']')),
        None => (rest, ""),
    };
    Some((id.to_string(), level.to_string(), title.to_string(), attack.to_string()))
}

/// The `p=0.012` of the test's clause, or its `p=4.16e-4`.
fn p_of(clause: &str) -> Option<f64> {
    let at = clause.find("p=")?;
    let digits: String = clause[at + 2..].chars().take_while(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '-' | '+')).collect();
    digits.trim_end_matches(['.', 'e', 'E', '-', '+']).parse().ok()
}

/// What a p written as `0.000` is worth at least: it was under 0.0005 when the
/// three decimals cut it.
const POINTS_OF_A_P_CUT_TO_ZERO: u32 = 33;

/// The score of a row from its columns: `artifact`, `hunt`, `hunt_score`, `hunt_why`.
pub fn breakdown(artifact: &str, hunt: &str, score: &str, why: &str) -> Breakdown {
    let (os, _, _) = split_artifact(artifact);
    let state = hunt.trim().to_string();
    let score: u32 = score.trim().parse().unwrap_or(0);
    // a reference row is 0 whatever fired; so is a row the hunt did not look at
    let vouched = matches!(state.as_str(), "habitual" | "baseline" | "");
    let loose = why.contains("a value of no known key that names a file of an installed program");
    let mut parts: Vec<Part> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut test: Option<Test> = None;
    for clause in why.split("; ").map(str::trim).filter(|c| !c.is_empty()) {
        if let Some((id, level, title, attack)) = rule_clause(clause) {
            let points = measured::points(&id, os);
            let by_default = rules::by_id(&id).map(|r| r.level.label()).filter(|l| *l != level);
            let counted = if vouched || (loose && id == "H3014") {
                Counted::No
            } else if !measured::counts(&id, os) {
                Counted::Noise
            } else {
                Counted::Yes
            };
            parts.push(Part { id, level, level_by_default: by_default, title, attack, points, counted });
        } else if let Some(p) = p_of(clause) {
            test = Some(Test { p, points: if vouched { 0 } else { points_of_share(p) }, clause: clause.to_string() });
        } else {
            words.push(clause.to_string());
        }
    }
    // the rules that read the folder of what runs are one piece of evidence: the heaviest counts
    let heaviest = parts.iter().filter(|p| p.counted == Counted::Yes && rules::READS_THE_FOLDER.contains(&p.id.as_str())).rev().max_by_key(|p| p.points).map(|p| p.id.clone());
    if let Some(heaviest) = heaviest {
        let mut kept = false;
        for p in parts.iter_mut().filter(|p| p.counted == Counted::Yes && rules::READS_THE_FOLDER.contains(&p.id.as_str())) {
            if p.id == heaviest && !kept {
                kept = true;
            } else {
                p.counted = Counted::SameFact(heaviest.clone());
            }
        }
    }
    let rules_total: u32 = parts.iter().filter(|p| p.counted == Counted::Yes).map(|p| p.points).sum();
    // The score is the larger of the rules and the test. The p of the clause is
    // rounded when it is written (`0.001` is anything from 0.0005 to 0.0015, and
    // `0.000` anything under that), so where the score is above what the rules
    // add, the test is what gave it: its points are read from the score.
    let of_rules = rules_total.min(100);
    if !vouched {
        match test.as_mut() {
            Some(t) if score > of_rules => t.points = score,
            Some(t) if t.p == 0.0 => t.points = POINTS_OF_A_P_CUT_TO_ZERO.min(score),
            // (the rules gave the score, so the test gave no more: what is over it is the rounding of the p)
            Some(t) if t.points > score => t.points = score,
            Some(_) => {}
            // a timeline written before the test's clause was always said: no
            // rule counts, so the points can only be the test's
            None if of_rules == 0 && score > 0 && matches!(state.as_str(), "candidate" | "significant") => {
                test = Some(Test { p: 10f64.powf(-(score as f64) / 10.0), points: score, clause: "tested (this timeline does not carry the clause of the test: its points are read from the score)".to_string() });
            }
            None => {}
        }
    }
    let expected = of_rules.max(test.as_ref().map_or(0, |t| t.points)).min(100);
    let adds_up = expected == score;
    Breakdown { state, score, parts, rules_total, test, words, adds_up }
}

/// What the system of a row is called.
fn system(artifact: &str) -> &'static str {
    match split_artifact(artifact).0 {
        Os::Windows => "Windows",
        Os::Linux => "Linux",
        Os::Unknown => "this system",
    }
}

impl Breakdown {
    /// The sum in one line: `33 + 33 = 66`.
    pub fn sum(&self) -> String {
        let counted: Vec<String> = self.parts.iter().filter(|p| p.counted == Counted::Yes).map(|p| p.points.to_string()).collect();
        match counted.len() {
            0 => "0".to_string(),
            1 => counted[0].clone(),
            _ => format!("{} = {}", counted.join(" + "), self.rules_total),
        }
    }

    /// How the total comes out, in a sentence.
    pub fn conclusion(&self) -> String {
        if matches!(self.state.as_str(), "habitual" | "baseline") {
            return format!("0 points: the entry is {}, a reference and not something to judge, whatever fired.", self.state);
        }
        if self.state.is_empty() {
            return "The hunt did not run on this row.".to_string();
        }
        let capped = if self.rules_total > 100 { " (100 is the most a row gets)" } else { "" };
        match &self.test {
            Some(t) if t.points > self.rules_total => format!("{} points: the statistical test ({}) says more than the rules ({}), and the score is the larger of the two, never their sum.", self.score, t.points, self.rules_total),
            Some(t) => format!("{} points: the rules ({}) say more than the statistical test ({}), and the score is the larger of the two, never their sum{capped}.", self.score, self.rules_total, t.points),
            None if self.parts.is_empty() => format!("{} points: no rule fired and the statistical test did not judge this row.", self.score),
            None => format!("{} points, all from the rules{capped}: the statistical test did not judge this row.", self.score),
        }
    }

    /// Why a rule that fired adds nothing, said for a person.
    pub fn note(part: &Part) -> String {
        match &part.counted {
            Counted::Yes => String::new(),
            Counted::SameFact(other) => format!("reads the same fact as {other} (the folder of what runs): counted once"),
            Counted::Noise => "fires on more than one clean row in ten of this system: said, not counted".to_string(),
            Counted::No => "not counted on this row".to_string(),
        }
    }

    /// The whole of it as text, for the command line.
    pub fn text(&self, artifact: &str) -> String {
        let mut out = String::new();
        let state = if self.state.is_empty() { "not hunted" } else { self.state.as_str() };
        out.push_str(&format!("{state}, {} point(s)\n\n", self.score));
        if !self.parts.is_empty() {
            out.push_str(&format!("Rules that fired (points: how rare each is on clean {} machines)\n", system(artifact)));
            for p in &self.parts {
                let points = if p.counted == Counted::Yes { format!("+{}", p.points) } else { "+0".to_string() };
                let level = match p.level_by_default {
                    Some(d) => format!("{}, {d} by default", p.level),
                    None => p.level.clone(),
                };
                let note = Self::note(p);
                out.push_str(&format!("  {points:>4}  {} ({level})  {}{}{}\n", p.id, p.title, if p.attack.is_empty() { String::new() } else { format!("  [{}]", p.attack) }, if note.is_empty() { String::new() } else { format!("\n        {note}; alone it is worth {}", p.points) }));
            }
            out.push_str(&format!("  rules: {}\n\n", self.sum()));
        }
        match &self.test {
            Some(t) => out.push_str(&format!("Statistical test: {} point(s)\n  {}\n  p = {}: the share of reference rows at least as unusual\n\n", t.points, t.clause, t.p)),
            None => out.push_str("Statistical test: did not judge this row (it needs --baseline or several hosts, and a row put to it)\n\n"),
        }
        if !self.words.is_empty() {
            out.push_str(&format!("Also said: {}\n\n", self.words.join("; ")));
        }
        out.push_str(&self.conclusion());
        out.push('\n');
        if !self.adds_up {
            out.push_str("(The parts do not add up to the score written in the timeline: it was written by another version of faramir, or with other settings. Hunt the case again to bring them together.)\n");
        }
        out.push_str("\nTen points are ten times rarer: 10 is one clean row in ten, 20 one in a hundred, 30 one in a thousand. The number says how rare the entry is, not that it is malicious.\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TASK: &str = "windows:persistence:scheduled_task";

    #[test]
    fn two_rules_that_read_different_facts_add() {
        let b = breakdown(TASK, "candidate", "66", "rule H1027 (medium): Script run from a folder no program is installed in [T1059]; rule H1002 (medium): PowerShell with hidden window or policy bypass [T1059.001]");
        assert_eq!(b.parts.len(), 2);
        assert_eq!((b.parts[0].id.as_str(), b.parts[0].level.as_str(), b.parts[0].attack.as_str(), b.parts[0].points), ("H1027", "medium", "T1059", 33));
        assert!(b.parts.iter().all(|p| p.counted == Counted::Yes));
        assert_eq!((b.rules_total, b.score, b.adds_up), (66, 66, true));
        assert_eq!(b.sum(), "33 + 33 = 66");
        assert!(b.test.is_none());
        let text = b.text(TASK);
        assert!(text.starts_with("candidate, 66 point(s)") && text.contains("+33  H1027 (medium)") && text.contains("rules: 33 + 33 = 66") && text.contains("did not judge this row") && text.contains("66 points, all from the rules"), "{text}");
    }

    #[test]
    fn rules_that_read_the_folder_count_once() {
        // a script of SYSTEM in AppData: three rules, one fact
        let b = breakdown(TASK, "significant", "33", "rule H1009 (high): Script run from a user-writable folder [T1059]; rule H1015 (medium): Runs as SYSTEM from a user-writable folder [T1053.005]; rule H3002 (low): Executes from AppData, ProgramData, a home or a hidden folder [T1547]");
        let counted: Vec<&Counted> = b.parts.iter().map(|p| &p.counted).collect();
        assert_eq!(counted, vec![&Counted::Yes, &Counted::SameFact("H1009".into()), &Counted::SameFact("H1009".into())]);
        assert_eq!((b.rules_total, b.adds_up), (33, true));
        assert!(b.text(TASK).contains("reads the same fact as H1009 (the folder of what runs): counted once; alone it is worth 33"), "{}", b.text(TASK));
    }

    #[test]
    fn the_test_and_the_rules_are_not_added() {
        let b = breakdown("windows:persistence:windows_service", "significant", "30", "rule H3013 (low): Random-looking or tiny file name [T1036]; rare among 1200 windows_service row(s) (p=0.001, q=0.025): on 1 of 40 hosts, folder: ProgramData (1 of 1200)");
        let t = b.test.clone().unwrap();
        assert_eq!((t.p, t.points), (0.001, 30));
        assert_eq!((b.rules_total, b.score, b.adds_up), (20, 30, true));
        assert!(b.conclusion().contains("the statistical test (30) says more than the rules (20)"), "{}", b.conclusion());
        // and the other way round
        let b = breakdown(TASK, "significant", "33", "rule H1001 (high): LOLBin fetching remote content [T1218]; tested, not rare among 310 scheduled_task row(s) (p=0.412)");
        assert_eq!((b.test.as_ref().unwrap().points, b.rules_total, b.adds_up), (4, 33, true));
        assert!(b.conclusion().contains("the rules (33) say more than the statistical test (4)"));
    }

    #[test]
    fn a_reference_row_is_zero_whatever_fired() {
        let b = breakdown("windows:persistence:service_failure_command", "habitual", "0", "rule H1012 (medium): Slot that is empty on a stock system [T1546]; on the clean reference hosts");
        assert_eq!(b.parts[0].counted, Counted::No);
        assert_eq!((b.rules_total, b.score, b.adds_up), (0, 0, true));
        assert_eq!(b.words, vec!["on the clean reference hosts".to_string()]);
        assert!(b.conclusion().starts_with("0 points: the entry is habitual"));
        let none = breakdown(TASK, "", "", "");
        assert!(none.adds_up && none.conclusion().contains("did not run"));
    }

    #[test]
    fn a_level_set_for_the_run_is_said_with_the_one_of_the_catalogue() {
        let b = breakdown(TASK, "significant", "33", "rule H1027 (high): Script run from a folder no program is installed in [T1059]");
        assert_eq!(b.parts[0].level_by_default, Some("medium"));
        assert!(b.text(TASK).contains("H1027 (high, medium by default)"), "{}", b.text(TASK));
        let same = breakdown(TASK, "candidate", "33", "rule H1027 (medium): Script run from a folder no program is installed in [T1059]");
        assert_eq!(same.parts[0].level_by_default, None);
    }

    #[test]
    fn a_deleted_value_of_no_known_key_does_not_count_being_gone() {
        let b = breakdown("windows:persistence:deleted:deleted_registry_persistence", "not_evaluated", "0", "rule H3014 (low): No longer present on the live system [T1070]; deleted, a value of no known key that names a file of an installed program");
        assert_eq!(b.parts[0].counted, Counted::No);
        assert!(b.adds_up);
    }

    /// The p of the clause is rounded where it is written: where the test
    /// gave the score, its points are the score, in a timeline written with
    /// three decimals too.
    #[test]
    fn a_p_that_was_rounded_still_explains_the_score() {
        const SERVICE: &str = "windows:persistence:windows_service";
        // as it is written now: one row in 2,401
        let b = breakdown(SERVICE, "significant", "34", "rare among 2400 windows_service row(s) (p=4.16e-4, q=0.012): on 1 of 40 hosts");
        let t = b.test.clone().unwrap();
        assert!((t.p - 4.16e-4).abs() < 1e-9, "{}", t.p);
        assert_eq!((t.points, b.adds_up), (34, true));
        // as it was written before: `0.000` is not zero points
        let b = breakdown(SERVICE, "significant", "34", "rare among 2400 windows_service row(s) (p=0.000, q=0.000): on 1 of 40 hosts");
        assert_eq!((b.test.as_ref().unwrap().points, b.adds_up), (34, true));
        assert!(b.conclusion().contains("the statistical test (34) says more than the rules (0)"), "{}", b.conclusion());
        let b = breakdown(SERVICE, "significant", "34", "rule H3013 (low): Random-looking or tiny file name [T1036]; rare among 2400 windows_service row(s) (p=0.000, q=0.000): on 1 of 40 hosts");
        assert_eq!((b.rules_total, b.test.as_ref().unwrap().points, b.adds_up), (20, 34, true));
        // `0.001` is anything from 0.0005 to 0.0015: 28 to 33 points
        for score in ["28", "32", "33"] {
            let b = breakdown(SERVICE, "significant", score, "rare among 1500 windows_service row(s) (p=0.001, q=0.030): on 1 of 40 hosts");
            assert!(b.adds_up && !b.text(SERVICE).contains("do not add up"), "{score}: {b:?}");
        }
        // where the rules gave the score, a `0.000` is at least 33 points and no more than the score
        let b = breakdown(TASK, "candidate", "66", "rule H1027 (medium): Script run from a folder no program is installed in [T1059]; rule H1002 (medium): PowerShell with hidden window or policy bypass [T1059.001]; tested, not rare among 9000 scheduled_task row(s) (p=0.000)");
        assert_eq!((b.rules_total, b.test.as_ref().unwrap().points, b.adds_up), (66, 33, true));
    }

    /// A timeline written before the test's clause was always said: with no
    /// rule that counts, the points of a flagged row are the test's.
    #[test]
    fn a_candidate_written_without_the_clause_of_the_test_still_adds_up() {
        let b = breakdown("windows:persistence:registry_run_key", "candidate", "5", "written after the baseline");
        assert_eq!((b.test.as_ref().map(|t| t.points), b.adds_up), (Some(5), true));
        let text = b.text("windows:persistence:registry_run_key");
        assert!(text.contains("Statistical test: 5 point(s)") && !text.contains("do not add up") && !text.contains("did not judge this row"), "{text}");
        // a candidate of no points has nothing to lay out
        let none = breakdown("windows:persistence:registry_run_key", "candidate", "0", "deleted");
        assert!(none.test.is_none() && none.adds_up);
    }

    /// `H3014` gave nothing on a loose value, whatever else fired on it.
    #[test]
    fn being_gone_is_not_counted_beside_another_rule_on_a_loose_value() {
        let other = measured::points("H3008", Os::Windows);
        let why = "rule H3008 (medium): Remote access tool [T1219]; rule H3014 (low): No longer present on the live system [T1070]; deleted, a value of no known key that names a file of an installed program";
        let b = breakdown("windows:persistence:deleted:deleted_registry_persistence", "candidate", &other.to_string(), why);
        assert_eq!(b.parts.iter().map(|p| p.counted.clone()).collect::<Vec<_>>(), vec![Counted::Yes, Counted::No]);
        assert_eq!((b.rules_total, b.adds_up), (other, true));
    }

    #[test]
    fn a_score_the_parts_do_not_explain_is_said() {
        let b = breakdown(TASK, "significant", "99", "rule H1001 (high): LOLBin fetching remote content [T1218]");
        assert!(!b.adds_up);
        assert!(b.text(TASK).contains("do not add up"));
        // on Linux the same rule is worth what the Linux reference says
        let linux = breakdown("linux:cron:user_spool", "significant", "29", "rule H3005 (high): Reverse shell [T1059]");
        assert_eq!((linux.parts[0].points, linux.adds_up), (29, true));
        assert!(linux.text("linux:cron:user_spool").contains("clean Linux machines"));
    }
}
