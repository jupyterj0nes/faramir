//! The one thread of the window that writes what it keeps (views, notes, how
//! it was left). The thread that draws never waits for the disk: it hands
//! the change over and goes on with what it holds in memory. Changes that
//! come close together are written together: the thread waits a third of a
//! second after the first one, then makes one writing of each file with all
//! that was asked meanwhile; closing the window writes at once. A file that
//! another program holds at that moment (`ERR_CASE_STATE_BUSY`) keeps its
//! changes for the next writing; any other failure is said in the window.

use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use crate::case::{Change, Kept};

/// How long changes are gathered before they are written.
pub(crate) const PAUSE: Duration = Duration::from_millis(300);

/// Whose file a change goes to: a case, or a timeline opened without one.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Whose {
    Case(PathBuf),
    Timeline(PathBuf),
}

impl Whose {
    fn kept(&self) -> Kept<'_> {
        match self {
            Whose::Case(path) => Kept::Case(path),
            Whose::Timeline(path) => Kept::Timeline(path),
        }
    }
}

enum Job {
    Keep(Whose, Vec<Change<'static>>),
    /// Write what waits now, and answer when it is done.
    Flush(mpsc::Sender<()>),
}

pub(crate) struct Writer {
    tx: Option<mpsc::Sender<Job>>,
    /// What could not be written, to be said in the window.
    said: mpsc::Receiver<String>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// Changes of the same file one after the other become one writing.
fn gathered(jobs: Vec<(Whose, Vec<Change<'static>>)>) -> Vec<(Whose, Vec<Change<'static>>)> {
    let mut out: Vec<(Whose, Vec<Change<'static>>)> = Vec::new();
    for (whose, mut changes) in jobs {
        match out.iter_mut().find(|(w, _)| *w == whose) {
            Some((_, all)) => all.append(&mut changes),
            None => out.push((whose, changes)),
        }
    }
    out
}

impl Writer {
    /// Starts the thread. `wake` is called when there is something to say.
    pub(crate) fn start(wake: impl Fn() + Send + 'static) -> Writer {
        let (tx, rx) = mpsc::channel::<Job>();
        let (say, said) = mpsc::channel::<String>();
        let thread = std::thread::Builder::new().name("faramir-keeps".into()).spawn(move || {
            let mut waiting: Vec<(Whose, Vec<Change<'static>>)> = Vec::new();
            loop {
                let (mut answers, mut ended) = (Vec::new(), false);
                // the first change, however long it takes to come (what a busy file left waits a pause)
                let first = if waiting.is_empty() { rx.recv().map_err(|_| RecvTimeoutError::Disconnected) } else { rx.recv_timeout(PAUSE) };
                let since = Instant::now();
                let mut next = Some(first);
                while let Some(got) = next.take() {
                    match got {
                        Ok(Job::Keep(whose, changes)) => waiting.push((whose, changes)),
                        Ok(Job::Flush(answer)) => {
                            answers.push(answer);
                            break;
                        }
                        Err(RecvTimeoutError::Timeout) => break,
                        Err(RecvTimeoutError::Disconnected) => {
                            ended = true;
                            break;
                        }
                    }
                    next = Some(rx.recv_timeout(PAUSE.saturating_sub(since.elapsed())));
                }
                // the last chance to write is now: nothing is held back for a later one
                let last = ended || !answers.is_empty();
                for (whose, changes) in gathered(std::mem::take(&mut waiting)) {
                    match crate::case::keep(whose.kept(), &changes) {
                        Ok(_) => {}
                        Err(e) if !last && e.code() == "ERR_CASE_STATE_BUSY" => waiting.push((whose, changes)),
                        Err(e) => {
                            let _ = say.send(e.to_string());
                            wake();
                        }
                    }
                }
                for answer in answers {
                    let _ = answer.send(());
                }
                if ended {
                    break;
                }
            }
        });
        Writer { tx: Some(tx), said, thread: thread.ok() }
    }

    /// Hands a change over. It is written within a third of a second, with
    /// whatever else is asked meanwhile.
    pub(crate) fn keep(&self, whose: Whose, changes: Vec<Change<'static>>) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(Job::Keep(whose, changes));
        }
    }

    /// Everything handed over so far is written before this comes back
    /// (the window closes, another case is opened).
    pub(crate) fn flush(&self) {
        let (answer, done) = mpsc::channel();
        if let Some(tx) = &self.tx {
            if tx.send(Job::Flush(answer)).is_ok() {
                let _ = done.recv();
            }
        }
    }

    /// What could not be written since the last time this was asked.
    pub(crate) fn said(&self) -> Option<String> {
        let all: Vec<String> = self.said.try_iter().collect();
        (!all.is_empty()).then(|| all.join("\n"))
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // (the channel closed: the thread writes what waits and ends)
        self.tx = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("faramir_writer_{}_{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn json_of(path: &std::path::Path) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// Changes that come close together are one writing of the file: the
    /// count of writings of the file of the case (`rev`) goes up by one.
    #[test]
    fn changes_close_together_are_written_once_and_closing_writes_at_once() {
        let case = folder("coalesce");
        std::fs::write(case.join("case.json"), "{}").unwrap();
        let (one, two) = (case.join("a.csv"), case.join("b.csv"));
        let file = case.join("case.agentc00pr");
        let writer = Writer::start(|| {});
        let asked = Instant::now();
        for i in 0..20 {
            writer.keep(Whose::Timeline(one.clone()), vec![Change::Set("notes", serde_json::json!(format!("note {i}")))]);
            writer.keep(Whose::Timeline(two.clone()), vec![Change::Fields("window", vec![("n", serde_json::json!(i))])]);
        }
        // handing over does not wait for the disk
        assert!(asked.elapsed() < Duration::from_millis(100), "{:?}", asked.elapsed());
        assert!(!file.exists(), "written before the pause was over");
        writer.flush();
        let whole = json_of(&file);
        // forty changes of two timelines: two writings (one for each), the last value of each kept
        assert_eq!(whole["rev"], 2, "{whole}");
        assert_eq!(whole["timelines"]["a.csv"]["faramir"]["notes"], "note 19");
        assert_eq!(whole["timelines"]["b.csv"]["faramir"]["window"]["n"], 19);
        // left alone, a change is written by itself after the pause
        writer.keep(Whose::Timeline(one.clone()), vec![Change::Set("notes", serde_json::json!("later"))]);
        std::thread::sleep(PAUSE + Duration::from_millis(250));
        assert_eq!(json_of(&file)["timelines"]["a.csv"]["faramir"]["notes"], "later");
        // the same value again writes nothing
        writer.keep(Whose::Timeline(one.clone()), vec![Change::Set("notes", serde_json::json!("later"))]);
        writer.flush();
        assert_eq!(json_of(&file)["rev"], 3);
        // what cannot be written is said, with its code, and does not stop the rest
        std::fs::write(&file, "not json").unwrap();
        writer.keep(Whose::Timeline(one.clone()), vec![Change::Set("notes", serde_json::json!("x"))]);
        writer.flush();
        let said = writer.said().unwrap();
        assert!(said.contains("ERR_CASE_STATE_UNREADABLE") && said.contains("8018"), "{said}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "not json");
        assert_eq!(writer.said(), None);
        // a window that closes with changes waiting writes them before it ends
        std::fs::remove_file(&file).unwrap();
        writer.keep(Whose::Timeline(two.clone()), vec![Change::Set("notes", serde_json::json!("at the end"))]);
        drop(writer);
        assert_eq!(json_of(&file)["timelines"]["b.csv"]["faramir"]["notes"], "at the end");
        let _ = std::fs::remove_dir_all(&case);
    }

    /// A file another program holds when the pause is over keeps its change
    /// for the next writing: nothing is lost, and nothing is said.
    #[test]
    fn a_file_that_is_busy_keeps_its_change_for_the_next_writing() {
        let dir = folder("busy");
        let csv = dir.join("t.csv");
        crate::case::keep(Kept::Timeline(&csv), &[Change::Set("notes", serde_json::json!("first"))]).unwrap();
        let file = dir.join("t.faramir");
        let other = std::fs::File::open(&file).unwrap();
        other.lock().unwrap();
        let writer = Writer::start(|| {});
        writer.keep(Whose::Timeline(csv.clone()), vec![Change::Set("notes", serde_json::json!("second"))]);
        // (the writing waits for the lock up to five seconds: it is given back before that)
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(json_of(&file)["notes"], "first");
        drop(other);
        writer.flush();
        assert_eq!(json_of(&file)["notes"], "second");
        assert_eq!(writer.said(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
