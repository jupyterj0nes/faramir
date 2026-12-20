//! Both ways between this window and agentc00pr, the case workbench of the
//! family.
//!
//! On to agentc00pr: the timeline open here goes into a case of agentc00pr, a
//! new one or one it already has, with the options agentc00pr's own command
//! line gives (`--new-case`, `--add`, `--scan`), and its window opens on that
//! case, on the rows picked here when some were. A case of faramir remembers
//! the case of agentc00pr it was taken to, under its `agentc00pr` key.
//!
//! Back from agentc00pr: it opens this window on the timelines of its case
//! (`--ui-timeline`) and names the rows it is looking at (`--ui-event`), in
//! the words it is named rows in itself.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;

use egui::{Color32, RichText, Stroke};

pub use crate::agentlink::*;
use super::theme::{self, tint};
use super::{Action, App};

/// The dialog "On to agentc00pr".
pub(crate) struct Dialog {
    /// the rows agentc00pr's window opens on once the case is settled; empty: the whole timeline
    pub events: Vec<String>,
    pub link: Option<Link>,
    pub exe: Option<PathBuf>,
    /// the cases agentc00pr knows: (name, folder)
    pub cases: Vec<(String, String)>,
    pub new_case: bool,
    pub name: String,
    /// the folder the new case's folder is made in
    pub parent: String,
    pub pick: usize,
    pub msg: String,
    rx: Option<Receiver<Outcome>>,
}

impl App {
    /// The timelines open here: the one of the case, or the ones opened without a case.
    pub(crate) fn timelines(&self) -> Vec<String> {
        if !self.loose.is_empty() {
            return self.loose.iter().map(|p| crate::case::absolute(&p.to_string_lossy())).collect();
        }
        self.timeline_path().filter(|p| p.is_file()).map(|p| vec![crate::case::absolute(&p.to_string_lossy())]).unwrap_or_default()
    }

    fn agent_link(&self) -> Option<Link> {
        let said = match &self.case {
            Some(c) => c.other.get(LINK_KEY),
            None => self.loose_link.as_ref(),
        };
        link_of(said, std::env::var(ENV_CASE).ok())
    }

    /// The dialog: agentc00pr found or not, its cases, a name for a new one.
    pub(crate) fn open_agent(&mut self, events: Vec<String>) {
        let exe = find_agentc00pr();
        let mut cases = exe.as_deref().map(known_cases).unwrap_or_default();
        let files = self.timelines();
        let name = match &self.case_path {
            Some(p) => p.file_stem().map(|s| s.to_string_lossy().to_string()),
            None => files.first().and_then(|f| Path::new(f).file_stem().map(|s| s.to_string_lossy().to_string())),
        }
        .unwrap_or_else(|| "case".to_string());
        // already tied to a case: that case is the one offered
        let link = self.agent_link();
        let (mut new_case, mut pick) = (true, 0);
        if let Some(Link::OpenedFrom(folder)) | Some(Link::TakenTo(folder)) = &link {
            pick = match cases.iter().position(|(_, f)| same_folder(f, folder)) {
                Some(i) => i,
                None => {
                    cases.insert(0, (file_name(folder), folder.clone()));
                    0
                }
            };
            new_case = false;
        }
        self.agent = Some(Dialog { events, link, exe, cases, new_case, name, parent: default_parent(), pick, msg: String::new(), rx: None });
    }

    /// These rows in agentc00pr's viewer: its window on the case the timeline
    /// is in, showing only them. A timeline tied to a case that has it goes
    /// straight there; otherwise the dialog settles the case first (a new
    /// one, another one) and the window opens on the rows after it.
    pub(crate) fn rows_to_agent(&mut self, rows: &[u32]) {
        let mut events: Vec<String> = Vec::new();
        let mut unnamed = 0usize;
        for &r in rows {
            match self.timeline.rows.get(r as usize).and_then(event_of_row) {
                Some(e) => {
                    if !events.contains(&e) {
                        events.push(e);
                    }
                }
                None => unnamed += 1,
            }
        }
        if events.is_empty() {
            self.say("no row with a host to show in agentc00pr", theme::AMBER);
            return;
        }
        let files = self.timelines();
        let folder = match self.agent_link() {
            Some(Link::OpenedFrom(f)) | Some(Link::TakenTo(f)) if !files.is_empty() && files.iter().all(|t| in_case(&f, t) != Some(false)) => Some(f),
            _ => None,
        };
        match (find_agentc00pr(), folder) {
            (Some(exe), Some(folder)) => match window_arguments(&folder, &events).and_then(|args| start_window(&exe, &args)) {
                Ok(()) => {
                    let left = if unnamed > 0 { format!(" ({unnamed} without a host left out)") } else { String::new() };
                    self.say(format!("agentc00pr opened on {folder}, on {}{left}", super::views::plural(events.len() as u64, "row")), theme::ACCENT)
                }
                Err(e) => self.say(e, theme::EMBER),
            },
            // not tied to a case that has the timeline (or no agentc00pr): the dialog first, the rows after it
            _ => self.open_agent(events),
        }
    }

    /// Put the open timelines into the case and open agentc00pr on it.
    pub(crate) fn agent_go(&mut self) {
        let files = self.timelines();
        let busy = self.busy();
        let Some(d) = self.agent.as_mut() else { return };
        let Some(exe) = d.exe.clone() else { return };
        if files.is_empty() {
            d.msg = "No timeline is open: there is nothing to take to agentc00pr".into();
            return;
        }
        if busy {
            d.msg = "A run is writing the timeline: take it to agentc00pr when it ends".into();
            return;
        }
        let (folder, new_name) = if d.new_case {
            let name = d.name.trim().to_string();
            if name.is_empty() || d.parent.trim().is_empty() {
                d.msg = "A new case needs a name and a folder to be made in".into();
                return;
            }
            (PathBuf::from(d.parent.trim()).join(&name).to_string_lossy().to_string(), Some(name))
        } else {
            match d.cases.get(d.pick) {
                Some((_, folder)) => (folder.clone(), None),
                None => {
                    d.msg = "agentc00pr has no case yet: make a new one".into();
                    return;
                }
            }
        };
        let events = d.events.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        d.rx = Some(rx);
        d.msg = format!("Putting {} into {folder}…", super::views::plural(files.len() as u64, "timeline"));
        std::thread::spawn(move || {
            let _ = tx.send(take(&exe, &folder, new_name.as_deref(), &files, &events));
        });
    }

    /// The dialog, and the answer of the work under way.
    pub(crate) fn agent_window(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let answer = self.agent.as_ref().and_then(|d| d.rx.as_ref()).and_then(|rx| match rx.try_recv() {
            Ok(a) => Some(a),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(Err("the work ended without an answer".to_string())),
        });
        match answer {
            Some(Ok((folder, said))) => {
                self.agent = None;
                // the case of faramir says from now on which case its timeline is in
                // (timelines opened without a case say it too, in the one file next to the first)
                // (a timeline that is inside that case already has nothing to say: where it is says it)
                let inside = self.loose.first().and_then(|t| crate::statefile::case_folder_of(t)).is_some_and(|f| crate::case::absolute(&f.to_string_lossy()).eq_ignore_ascii_case(&crate::case::absolute(&folder)));
                if self.keeps() && !inside {
                    self.keep(vec![crate::case::Change::Fields(LINK_KEY, vec![("case", serde_json::json!(folder))])]);
                }
                if self.case.is_none() {
                    self.loose_link = Some(serde_json::json!({ "case": folder }));
                }
                self.say(said, theme::ACCENT);
                return;
            }
            Some(Err(e)) => {
                if let Some(d) = self.agent.as_mut() {
                    d.msg = e;
                    d.rx = None;
                }
            }
            None => {}
        }
        let files = self.timelines();
        let (time, effects) = (self.time, self.effects);
        let Some(d) = self.agent.as_mut() else { return };
        let busy = d.rx.is_some();
        if busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(150));
        }
        let (mut go, mut close) = (false, false);
        let frame = egui::Frame::new().fill(theme::CARD).corner_radius(16).inner_margin(egui::Margin::symmetric(26, 22)).stroke(Stroke::new(1.0, tint(theme::ACCENT, 0.45)));
        egui::Modal::new(egui::Id::unique("on_to_agentc00pr")).backdrop_color(Color32::from_black_alpha(150)).frame(frame).show(ctx, |ui| {
            ui.set_width(640.0);
            let head = |ui: &mut egui::Ui, s: &str| {
                ui.add_space(10.0);
                ui.label(RichText::new(s).font(theme::font(10.5)).color(theme::FAINT));
            };
            ui.label(RichText::new("On to agentc00pr").font(theme::font(20.0)).color(theme::TEXT).strong()).on_hover_text("Sends the timeline open here to a case of agentc00pr and opens agentc00pr on it.");
            ui.label(RichText::new("agentc00pr is the case workbench of the family: the same evidence through caarea, faramir, allymacb and masstin, one timeline of them all, the hunts side by side.").font(theme::font(12.0)).color(theme::DIM));
            if d.exe.is_none() {
                ui.add_space(10.0);
                ui.label(RichText::new("agentc00pr was not found next to faramir nor on the PATH.").font(theme::font(13.5)).color(theme::AMBER));
                ui.label(RichText::new("With it in place, this takes the timeline open here into a case of it and opens its window there, on the rows picked here when some are.").font(theme::font(12.0)).color(theme::DIM));
                ui.add_space(12.0);
                if super::views::ghost(ui, "Close").on_hover_text("Close. Put agentc00pr next to faramir or on the PATH, then open this again.").clicked() {
                    close = true;
                }
                return;
            }
            head(ui, "WHAT GOES");
            for f in files.iter().take(4) {
                ui.label(RichText::new(file_name(f)).font(theme::mono(12.0)).color(theme::TEXT)).on_hover_text(format!("{f}\nThis timeline file is added to the case."));
            }
            if files.len() > 4 {
                ui.label(RichText::new(format!("and {} more", files.len() - 4)).font(theme::font(12.0)).color(theme::DIM)).on_hover_text(files.iter().skip(4).map(|f| file_name(f)).collect::<Vec<_>>().join("\n"));
            }
            if files.is_empty() {
                ui.label(RichText::new("No timeline is open.").font(theme::font(12.0)).color(theme::DIM));
            }
            if !d.events.is_empty() {
                ui.label(RichText::new(format!("Once the timeline is in a case, agentc00pr opens on the {} picked here, and only {}.", super::views::plural(d.events.len() as u64, "row"), if d.events.len() == 1 { "it" } else { "them" })).font(theme::font(12.0)).color(theme::ACCENT)).on_hover_text("The rows picked here are named to agentc00pr, which opens showing only them.");
            }
            match &d.link {
                Some(Link::OpenedFrom(folder)) => {
                    ui.label(RichText::new(format!("agentc00pr opened this window from its case {folder}: that is the one offered.")).font(theme::font(12.0)).color(theme::ACCENT)).on_hover_text(format!("{folder}\nThe case of agentc00pr this timeline is tied to."));
                }
                Some(Link::TakenTo(folder)) => {
                    ui.label(RichText::new(format!("This timeline is already in the case {folder}: that is the one offered.")).font(theme::font(12.0)).color(theme::ACCENT)).on_hover_text(format!("{folder}\nThe case of agentc00pr this timeline is tied to."));
                }
                Some(Link::Gone(folder)) => {
                    ui.label(RichText::new(format!("This timeline was taken to the case {folder}, which is not there any more (moved, renamed or deleted). Pick the case where it is now, or make a new one.")).font(theme::font(12.0)).color(theme::AMBER)).on_hover_text(format!("{folder}\nThe case of agentc00pr this timeline was tied to."));
                }
                None => {}
            }
            head(ui, "INTO WHICH CASE");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut d.new_case, true, "A new case").on_hover_text("Make a new case of agentc00pr, in a new folder, and put the timeline in it.");
                ui.add_enabled_ui(!d.cases.is_empty(), |ui| ui.selectable_value(&mut d.new_case, false, format!("One it has ({})", d.cases.len()))).inner.on_hover_text(format!("Add the timeline to a case agentc00pr already has. {} is how many it lists.", d.cases.len())).on_disabled_hover_text("agentc00pr has no case yet");
            });
            ui.add_space(4.0);
            if d.new_case {
                egui::Grid::new("agent_new").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                    ui.label(RichText::new("name").color(theme::DIM)).on_hover_text("Name of the new case. Its folder gets the same name.");
                    ui.add(egui::TextEdit::singleline(&mut d.name).desired_width(300.0)).on_hover_text("Name of the new case. Its folder gets the same name.");
                    ui.end_row();
                    ui.label(RichText::new("made in").color(theme::DIM)).on_hover_text("The folder in which the folder of the new case is created.");
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut d.parent).desired_width(400.0).hint_text("the folder that holds your cases")).on_hover_text("The folder in which the folder of the new case is created.");
                        if super::views::ghost(ui, "Browse…").on_hover_text("Pick the folder in which the folder of the new case is created.").clicked() {
                            if let Some(p) = rfd::FileDialog::new().set_title("The folder the case is made in").pick_folder() {
                                d.parent = p.to_string_lossy().to_string();
                            }
                        }
                    });
                    ui.end_row();
                });
                if !d.name.trim().is_empty() && !d.parent.trim().is_empty() {
                    ui.label(RichText::new(format!("the case's folder: {}", PathBuf::from(d.parent.trim()).join(d.name.trim()).display())).font(theme::font(11.5)).color(theme::FAINT)).on_hover_text("The folder that will be created for the case.");
                }
            } else {
                // the whole folder of the case picked, which the box may cut, is said under the pointer
                let picked = d.cases.get(d.pick).map(|(n, f)| format!("\n{n}\n{f}")).unwrap_or_default();
                egui::ComboBox::from_id_salt("agent_case").width(560.0).selected_text(d.cases.get(d.pick).map(|(n, f)| format!("{n}   {f}")).unwrap_or_default()).show_ui(ui, |ui| {
                    for (i, (n, f)) in d.cases.iter().enumerate() {
                        ui.selectable_value(&mut d.pick, i, format!("{n}   {f}")).on_hover_text(f);
                    }
                }).response.on_hover_text(format!("The case of agentc00pr the timeline is added to: its name, then its folder.{picked}"));
                ui.label(RichText::new("A timeline that is already in that case stays as it is there.").font(theme::font(11.5)).color(theme::FAINT)).on_hover_text("Adding the same timeline twice changes nothing in the case.");
            }
            head(ui, "THE SAME FROM THE COMMAND LINE");
            ui.label(RichText::new("agentc00pr --case <folder> [--new-case <name>] --add <timeline> --scan\nagentc00pr --case <folder> --panel investigate --load-all [--events-file <rows>]").font(theme::mono(11.0)).color(theme::DIM)).on_hover_text("The two commands this dialog runs: the first adds the timeline to the case, the second opens agentc00pr on it.");
            ui.add_space(10.0);
            if !d.msg.is_empty() {
                ui.label(RichText::new(&d.msg).font(theme::font(12.0)).color(if busy { theme::DIM } else { theme::AMBER }));
                ui.add_space(4.0);
            }
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!busy && !files.is_empty(), |ui| {
                    if super::views::primary(ui, "Open in agentc00pr", time, effects && !busy) {
                        go = true;
                    }
                })
                .response
                .on_hover_text(if busy {
                    "Working: the timeline is being added to the case."
                } else if files.is_empty() {
                    "No timeline is open."
                } else {
                    "Add the timeline to the case chosen above and open agentc00pr on it."
                });
                if ui.add_enabled_ui(!busy, |ui| super::views::ghost(ui, "Cancel").on_hover_text("Close without sending anything (Esc).").on_disabled_hover_text("Wait for the work under way to end.").clicked()).inner {
                    close = true;
                }
            });
        });
        if go {
            actions.push(Action::AgentGo);
        }
        if close || (!busy && self.esc) {
            self.agent = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::{col, Row};

    fn row(time: &str, host: &str, artifact: &str, user: &str, command: &str) -> Row {
        let mut r = Row::from_fields(time, host, artifact, command, "candidate", "40");
        r.cols[col::TARGET_USER] = user.to_string();
        r
    }

    #[test]
    fn a_line_of_the_case_list_gives_its_name_and_folder() {
        assert_eq!(parse_case_line("ing                          D:\\demo\\ag-test\\case-ing  ·  2 evidence, 1 done, 0 failed, 0 notables, 0 IOCs  ·  updated 2026-11-16T23:49:57Z"), Some(("ing".to_string(), "D:\\demo\\ag-test\\case-ing".to_string())));
        assert_eq!(parse_case_line("a case with a very long name that goes past the column D:/cases/long  ·  0 evidence"), Some(("a case with a very long name that goes past the column".to_string(), "D:/cases/long".to_string())));
        assert_eq!(parse_case_line("lab                          /home/me/cases/lab  ·  1 evidence"), Some(("lab".to_string(), "/home/me/cases/lab".to_string())));
        assert_eq!(parse_case_line("share                        \\\\nas\\cases\\x  ·  1 evidence"), Some(("share".to_string(), "\\\\nas\\cases\\x".to_string())));
        assert_eq!(parse_case_line("?                            D:\\gone  ·  unreadable: no case.json"), None);
        assert_eq!(parse_case_line(""), None);
    }

    /// A row is named to agentc00pr by what the file says of it.
    #[test]
    fn a_row_is_named_to_agentc00pr_as_the_file_has_it() {
        let r = row("2026-11-03 11:12:56.000", "SRV01.corp.test", "windows:persistence:registry_run_key", "alice", "C:\\Users\\Public\\a.exe -x 1,2");
        assert_eq!(event_of_row(&r).as_deref(), Some("2026-11-03 11:12:56.000,alice,,SRV01.corp.test,windows:persistence:registry_run_key,C:\\Users\\Public\\a.exe -x 1,2"));
        // no date: the time is not asked about
        let undated = row("", "SRV01", "linux:cron:system_job", "root", "* * * * * /tmp/x");
        assert_eq!(event_of_row(&undated).as_deref(), Some(",root,,SRV01,linux:cron:system_job,* * * * * /tmp/x"));
        let epoch = row("1970-01-01 00:00:00.000", "SRV01", "linux:cron:system_job", "root", "x");
        assert_eq!(event_of_row(&epoch).as_deref(), Some(",root,,SRV01,linux:cron:system_job,x"));
        // a command of several lines cannot be a line of the file: left out
        let lines = row("", "SRV01", "linux:shell:profile", "-", "a\nb");
        assert_eq!(event_of_row(&lines).as_deref(), Some(",,,SRV01,linux:shell:profile,"));
        assert_eq!(event_of_row(&row("2026-11-03 11:12:56", "", "a:b", "u", "c")), None);
    }

    /// A row named from outside is found, and only it.
    #[test]
    fn a_named_row_is_found() {
        let r = row("2026-11-03 11:12:56.000", "SRV01.corp.test", "windows:persistence:registry_run_key", "alice", "C:\\Users\\Public\\a.exe -x 1,2");
        // what this window writes for agentc00pr names the row back
        assert!(Named::parse(&event_of_row(&r).unwrap()).unwrap().answers(&r));
        // as agentc00pr writes a time, to the microsecond; the host short or whole, any case
        let n = Named::parse("2026-11-03 11:12:56.000000,Alice,,srv01,windows:persistence:registry_run_key,C:\\Users\\Public\\a.exe -x 1,2").unwrap();
        assert_eq!(n.command, "C:\\Users\\Public\\a.exe -x 1,2");
        assert!(n.answers(&r));
        assert!(Named::parse("2026-11-03T11:12:56Z,,,SRV01").unwrap().answers(&r), "four fields are enough");
        assert!(!Named::parse("2026-11-03 11:12:57,,,SRV01").unwrap().answers(&r), "another second");
        assert!(!Named::parse(",bob,,SRV01").unwrap().answers(&r));
        assert!(!Named::parse(",,,SRV02").unwrap().answers(&r));
        assert!(!Named::parse(",,,SRV01,windows:persistence:windows_service").unwrap().answers(&r));
        assert!(!Named::parse(",,,SRV01,,C:\\Users\\Public\\a.exe").unwrap().answers(&r), "the command whole, not a part of it");
        // a row without a date answers when no time is asked, or the epoch is
        let undated = row("", "SRV01", "linux:cron:system_job", "root", "x");
        assert!(Named::parse(",root,,SRV01,linux:cron:system_job,x").unwrap().answers(&undated));
        assert!(Named::parse("1970-01-01 00:00:00.000000,root,,SRV01").unwrap().answers(&undated));
        assert!(!Named::parse("2026-11-03 11:12:56,root,,SRV01").unwrap().answers(&undated));
        for bad in ["", ",,,", "a,b", "soon,a,b,c", ",,,,,"] {
            assert!(Named::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rows_are_named_on_the_command_line_and_in_a_file() {
        let f = std::env::temp_dir().join(format!("faramir_named_{}.txt", std::process::id()));
        std::fs::write(&f, "# picked in agentc00pr\r\n,,,SRV01\r\n\r\n,,,SRV02,a:b,x, y\n").unwrap();
        let n = named_rows(&[",alice,,".to_string()], Some(&f)).unwrap();
        assert_eq!(n.len(), 3);
        assert_eq!((n[0].user.as_str(), n[1].host.as_str(), n[2].command.as_str()), ("alice", "SRV01", "x, y"));
        assert!(named_rows(&["nope".to_string()], None).is_err());
        assert!(named_rows(&[], Some(Path::new("no/such/file.txt"))).is_err());
        let _ = std::fs::remove_file(&f);
    }

    /// A timeline knows the case of agentc00pr it is in: the one agentc00pr
    /// opened the window from, else the one the case of faramir names.
    #[test]
    fn a_timeline_is_tied_to_its_case() {
        let dir = std::env::temp_dir().join(format!("faramir_agent_link_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for c in ["case-a", "case-b"] {
            std::fs::create_dir_all(dir.join(c)).unwrap();
            std::fs::write(dir.join(c).join("case.json"), r#"{"evidence":[]}"#).unwrap();
        }
        let s = |p: &Path| p.to_string_lossy().to_string();
        let (a, b) = (s(&dir.join("case-a")), s(&dir.join("case-b")));
        let said = serde_json::json!({ "case": a });
        assert_eq!(link_of(None, None), None);
        assert_eq!(link_of(Some(&said), None), Some(Link::TakenTo(a.clone())));
        assert_eq!(link_of(Some(&said), Some(b.clone())), Some(Link::OpenedFrom(b.clone())));
        assert_eq!(link_of(Some(&said), Some(s(&dir.join("nowhere")))), Some(Link::TakenTo(a.clone())));
        std::fs::remove_dir_all(dir.join("case-a")).unwrap();
        assert_eq!(link_of(Some(&said), None), Some(Link::Gone(a.clone())));
        assert!(same_folder("D:\\Cases\\X\\", "d:/cases/x") && !same_folder("D:/cases/x", "D:/cases/y"));

        // what agentc00pr's own runs wrote lies under the case: it has it
        let tl = s(&dir.join("t.csv"));
        assert_eq!(in_case(&b, &s(&dir.join("case-b").join("processed").join("H1").join("faramir").join("x.faramir.csv"))), Some(true));
        assert_eq!(in_case(&b, &s(&dir.join("case-bb").join("x.csv"))), Some(false), "a folder whose name starts the same is another folder");
        // or the case names it among its evidence, however the path is written
        std::fs::write(dir.join("case-b").join("case.json"), serde_json::json!({"evidence": [{"original_path": tl.replace(BACKSLASH, "/").to_uppercase(), "hunted_copy": ""}, {"original_path": "D:/other/x.zip"}]}).to_string()).unwrap();
        assert_eq!(in_case(&b, &tl), Some(true));
        assert_eq!(in_case(&b, &s(&dir.join("other.csv"))), Some(false));
        // a case that cannot be read that way concludes nothing
        assert_eq!(in_case(&s(&dir.join("nowhere")), &tl), None);
        std::fs::write(dir.join("case-b").join("case.json"), serde_json::json!({"evidence": [{"where": "x"}]}).to_string()).unwrap();
        assert_eq!(in_case(&b, &tl), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An agentc00pr that ends at once is not a window that opened: what it
    /// said is said. One that stays is, and nothing of it is waited for.
    #[cfg(unix)]
    #[test]
    fn an_agentc00pr_that_ends_at_once_is_said() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("faramir_agent_start_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let refuses = script("refuses", "echo >&2\necho 'error: unexpected argument --events-file' >&2\necho 'more of it' >&2\nexit 2");
        let e = start_window(&refuses, &["--case".to_string(), "x".to_string()]).unwrap_err();
        assert!(e.starts_with("agentc00pr's window did not open (") && e.ends_with("): error: unexpected argument --events-file"), "{e}");
        let silent = script("silent", "exit 1");
        assert!(start_window(&silent, &[]).unwrap_err().ends_with("it ended without saying why"));
        // one that ends well at once (it handed the case to a window already open) is no failure
        assert_eq!(start_window(&script("hands_over", "exit 0"), &[]), Ok(()));
        // a window that stays open
        assert_eq!(start_window(&script("stays", "sleep 2"), &[]), Ok(()));
        // what is not there at all
        assert!(start_window(&dir.join("none"), &[]).unwrap_err().starts_with("agentc00pr's window did not start: "));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The files written for agentc00pr's window are deleted once they are old, and only they.
    #[test]
    fn the_files_written_for_agentc00pr_do_not_pile_up() {
        let dir = std::env::temp_dir().join(format!("faramir_agent_files_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("faramir-events-1-1.txt.d")).unwrap();
        for name in ["faramir-events-10-1.txt", "faramir-agentc00pr-10-2.txt", "agentc00pr-faramir-events-3-0.txt", "faramir-events-10-1.csv", "notes.txt"] {
            std::fs::write(dir.join(name), "x").unwrap();
        }
        // none is a day old
        assert_eq!(forget_old_event_files(&dir, std::time::Duration::from_secs(24 * 3600)), 0);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 6);
        // old enough: faramir's two go, and nothing else
        assert_eq!(forget_old_event_files(&dir, std::time::Duration::ZERO), 2);
        let mut left: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
        left.sort();
        assert_eq!(left, ["agentc00pr-faramir-events-3-0.txt", "faramir-events-1-1.txt.d", "faramir-events-10-1.csv", "notes.txt"]);
        assert_eq!(forget_old_event_files(&dir.join("none"), std::time::Duration::ZERO), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agentc00pr_is_run_with_its_own_options() {
        let t = ["D:\\c\\a.csv".to_string(), "D:\\c\\b.csv".to_string()];
        assert_eq!(add_arguments("D:\\cases\\x", Some("x"), &t), vec!["--case", "D:\\cases\\x", "--new-case", "x", "--add", "D:\\c\\a.csv", "--add", "D:\\c\\b.csv", "--scan"]);
        assert_eq!(add_arguments("D:\\cases\\y", None, &t[..1]), vec!["--case", "D:\\cases\\y", "--add", "D:\\c\\a.csv", "--scan"]);
        // the window: the case, and a file of the rows when some are named
        assert_eq!(window_arguments("D:/c/x", &[]).unwrap(), vec!["--case", "D:/c/x", "--panel", "investigate", "--load-all"]);
        let a = window_arguments("D:/c/x", &[",,,H1,a:b,x".to_string(), ",,,H2,a:b,y".to_string()]).unwrap();
        assert_eq!((a.len(), a[5].as_str()), (7, "--events-file"));
        assert_eq!(std::fs::read_to_string(&a[6]).unwrap(), ",,,H1,a:b,x\n,,,H2,a:b,y");
        let _ = std::fs::remove_file(&a[6]);
    }
}
