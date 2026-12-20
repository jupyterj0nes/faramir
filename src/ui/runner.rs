//! A run of the case, in a process of its own: faramir itself, started with
//! `--case … --progress-json`. Evidence that exhausts the memory or breaks the
//! reader ends that process, not the window, and stopping a run is ending it.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// What a run tells the window.
#[derive(Debug)]
pub enum Msg {
    /// One line of `--progress-json`.
    Event(serde_json::Value),
    /// A line the run wrote to its error output.
    Said(String),
    /// The run ended, with its exit code when it has one.
    Ended(Option<i32>),
}

pub struct Run {
    rx: Receiver<Msg>,
    child: Arc<Mutex<Option<Child>>>,
    pub started: Instant,
    pub stopped: bool,
    /// The process of the run: its temporary folders are named after it.
    pub pid: u32,
}

/// The arguments of a run of `case` with `extra` after them.
pub fn arguments(case: &Path, extra: &[String]) -> Vec<String> {
    let mut args = vec!["--case".to_string(), case.to_string_lossy().to_string(), "--progress-json".to_string()];
    args.extend(extra.iter().cloned());
    args
}

impl Run {
    /// Starts faramir on the case. `wake` is called whenever there is something to read.
    pub fn start(case: &Path, extra: &[String], wake: impl Fn() + Send + Sync + 'static) -> std::io::Result<Run> {
        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(exe);
        cmd.args(arguments(case, extra)).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // no console window of its own
            cmd.creation_flags(0x0800_0000);
        }
        let mut child = cmd.spawn()?;
        let pid = child.id();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let child = Arc::new(Mutex::new(Some(child)));
        let (tx, rx) = channel();
        let wake = Arc::new(wake);

        let mut said = None;
        if let Some(err) = stderr {
            let (tx, wake) = (tx.clone(), wake.clone());
            said = Some(std::thread::spawn(move || {
                for line in BufReader::new(err).lines().map_while(Result::ok) {
                    if !line.trim().is_empty() && tx.send(Msg::Said(line)).is_err() {
                        break;
                    }
                    wake();
                }
            }));
        }
        let waited = child.clone();
        std::thread::spawn(move || {
            if let Some(out) = stdout {
                for line in BufReader::new(out).lines().map_while(Result::ok) {
                    let msg = match serde_json::from_str::<serde_json::Value>(&line) {
                        Ok(v) if v.get("event").is_some() => Msg::Event(v),
                        _ => Msg::Said(line),
                    };
                    if tx.send(msg).is_err() {
                        break;
                    }
                    wake();
                }
            }
            // the output is closed: the process is over, or about to be
            let code = waited.lock().ok().and_then(|mut c| c.take()).and_then(|mut c| c.wait().ok()).and_then(|s| s.code());
            // what it said last is why it ended: it is read to its end before the end is told
            if let Some(said) = said {
                let _ = said.join();
            }
            let _ = tx.send(Msg::Ended(code));
            wake();
        });
        Ok(Run { rx, child, started: Instant::now(), stopped: false, pid })
    }

    /// A run of a test: no process, and what it says is said by the test.
    #[cfg(test)]
    pub(crate) fn scripted() -> (Run, std::sync::mpsc::Sender<Msg>) {
        let (tx, rx) = channel();
        (Run { rx, child: Arc::new(Mutex::new(None)), started: Instant::now(), stopped: false, pid: 0 }, tx)
    }

    /// What the run has said since the last time.
    pub fn poll(&mut self) -> Vec<Msg> {
        self.rx.try_iter().collect()
    }

    /// Ends the run and waits until its process is gone, for as long as
    /// `patience`: whether it is. After it nothing writes the case any more.
    pub fn end(&mut self, patience: std::time::Duration) -> bool {
        self.stop();
        let until = Instant::now() + patience;
        loop {
            match self.rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(Msg::Ended(_)) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return true,
                Ok(_) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => return false,
            }
        }
    }

    /// Ends the run. What it had read of the evidence of this run is lost; the
    /// case on disk is the one of the run before.
    pub fn stop(&mut self) {
        self.stopped = true;
        if let Ok(mut guard) = self.child.lock() {
            if let Some(child) = guard.as_mut() {
                let _ = child.kill();
            }
        }
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        // a window that closes does not leave a run reading an image behind it
        if let Ok(mut guard) = self.child.lock() {
            if let Some(child) = guard.as_mut() {
                let _ = child.kill();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_arguments_of_a_run() {
        let a = arguments(Path::new("lab.faramir"), &["-f".into(), "a.E01".into(), "--baseline".into(), "none".into()]);
        assert_eq!(a, vec!["--case", "lab.faramir", "--progress-json", "-f", "a.E01", "--baseline", "none"]);
    }
}
