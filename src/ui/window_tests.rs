//! The window without a screen: the same frames, drawn into nothing, with the
//! clock, the pointer and the keys in the hands of the test. What an analyst
//! does to a row (click it, read it, mark it, move on) is done here as they do it.

use std::path::{Path, PathBuf};

use egui::{pos2, vec2, Rect};

use super::data::{col, Row, Timeline};
use super::*;

const RUN_KEY: &str = "windows:persistence:registry_run_key";
const SERVICE: &str = "windows:persistence:windows_service";

struct Win {
    ctx: egui::Context,
    app: App,
    time: f64,
    events: Vec<egui::Event>,
    modifiers: egui::Modifiers,
    size: egui::Vec2,
    /// What the frames asked to be put on the clipboard.
    copied: Vec<String>,
    /// Whether the last frame asked for another one.
    asked_again: bool,
    /// In how long the last frame asked to be drawn again (`Duration::MAX`: it did not).
    repaint_in: std::time::Duration,
    /// Whether the window is the one in front.
    focused: bool,
    /// Every text the last frame drew, with where it is and what it is clipped to.
    texts: Vec<(String, Rect, Rect)>,
    dir: PathBuf,
}

impl Drop for Win {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A folder of its own for a test.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("faramir-window-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `n` rows, one a minute, on two hosts; every fifth is flagged.
fn rows(n: usize) -> Vec<Row> {
    (0..n)
        .map(|i| {
            let (hunt, score) = if i % 5 == 0 { ("significant", "40") } else { ("habitual", "0") };
            Row::from_fields(&format!("2026-10-28 {:02}:{:02}:00.000", 8 + i / 60, i % 60), if i % 2 == 0 { "WS01" } else { "SRV01" }, if i % 3 == 0 { SERVICE } else { RUN_KEY }, &format!(r"C:\Tools\app{i}.exe /run"), hunt, score)
        })
        .collect()
}

impl Win {
    /// The window on a timeline opened without a case, in its table.
    fn on_rows(name: &str, rows: Vec<Row>) -> Win {
        let dir = scratch(name);
        let csv = dir.join("t.csv");
        Timeline::from_rows(rows).save(&csv).unwrap();
        Win::open(dir, StartOptions { timelines: vec![csv], view: Some("timeline".into()), ..Default::default() })
    }

    /// The window on a case with this timeline, in its table.
    fn on_case(name: &str, rows: Vec<Row>) -> Win {
        let dir = scratch(name);
        let case = dir.join("c.faramir");
        crate::case::Case::new(&case).save(&case).unwrap();
        Timeline::from_rows(rows).save(&dir.join("c.csv")).unwrap();
        Win::open(dir, StartOptions { case: Some(case), view: Some("timeline".into()), ..Default::default() })
    }

    fn open(dir: PathBuf, start: StartOptions) -> Win {
        let ctx = egui::Context::default();
        let app = App::new(&ctx, "nothing".to_string(), StartOptions { still: true, ..start });
        let mut w = Win { ctx, app, time: 1.0, events: Vec::new(), modifiers: egui::Modifiers::default(), size: vec2(1500.0, 940.0), copied: Vec::new(), asked_again: false, repaint_in: std::time::Duration::MAX, focused: true, texts: Vec::new(), dir };
        // (the first frames lay everything out)
        w.frames(3);
        w
    }

    fn csv(&self) -> PathBuf {
        self.app.loose.first().cloned().or_else(|| self.app.timeline_path()).unwrap()
    }

    /// One frame, a twentieth of a second after the last.
    fn frame(&mut self) {
        let area = Rect::from_min_size(pos2(0.0, 0.0), self.size);
        let mut input = egui::RawInput { screen_rect: Some(area), time: Some(self.time), events: std::mem::take(&mut self.events), focused: self.focused, ..Default::default() };
        input.viewports.entry(egui::ViewportId::ROOT).or_default().focused = Some(self.focused);
        self.time += 0.05;
        let app = &mut self.app;
        let mut out = self.ctx.run_ui(input, |ui| app.frame(ui));
        out.textures_delta.clear();
        self.repaint_in = out.viewport_output.values().map(|v| v.repaint_delay).min().unwrap_or(std::time::Duration::MAX);
        self.asked_again = self.repaint_in < std::time::Duration::from_millis(100);
        fn texts_of(shape: &egui::Shape, clip: Rect, into: &mut Vec<(String, Rect, Rect)>) {
            match shape {
                egui::Shape::Text(t) => into.push((t.galley.text().to_string(), t.visual_bounding_rect(), clip)),
                egui::Shape::Vec(all) => all.iter().for_each(|s| texts_of(s, clip, into)),
                _ => {}
            }
        }
        self.texts.clear();
        for clipped in &out.shapes {
            texts_of(&clipped.shape, clipped.clip_rect, &mut self.texts);
        }
        for c in out.platform_output.commands {
            if let egui::OutputCommand::CopyText(text) = c {
                self.copied.push(text);
            }
        }
    }

    /// Where a text that is exactly `text` was drawn by the last frame (the first of them).
    fn text_at(&self, text: &str) -> Option<Rect> {
        self.texts.iter().find(|t| t.0 == text).map(|t| t.1)
    }

    /// Whether the last frame drew a text that holds `part`.
    fn says(&self, part: &str) -> bool {
        self.texts.iter().any(|t| t.0.contains(part))
    }

    /// Clicks in the middle of the text that is exactly `text`.
    fn click_text(&mut self, text: &str) {
        let at = self.text_at(text).unwrap_or_else(|| panic!("no text {text:?} on screen: {:?}", self.texts.iter().map(|t| t.0.as_str()).collect::<Vec<_>>()));
        self.click(at.center());
    }

    fn frames(&mut self, n: usize) {
        for _ in 0..n {
            self.frame();
        }
    }

    fn press(&mut self, at: egui::Pos2, button: egui::PointerButton, pressed: bool) {
        self.events.push(egui::Event::PointerButton { pos: at, button, pressed, modifiers: self.modifiers });
        self.frame();
    }

    fn click(&mut self, at: egui::Pos2) {
        self.events.push(egui::Event::PointerMoved(at));
        self.frame();
        self.press(at, egui::PointerButton::Primary, true);
        self.press(at, egui::PointerButton::Primary, false);
        self.frame();
    }

    /// Two clicks one after the other, as a hand used to opening things does.
    fn double_click(&mut self, at: egui::Pos2) {
        self.events.push(egui::Event::PointerMoved(at));
        self.frame();
        for _ in 0..2 {
            self.press(at, egui::PointerButton::Primary, true);
            self.press(at, egui::PointerButton::Primary, false);
        }
        self.frame();
    }

    fn right_click(&mut self, at: egui::Pos2) {
        self.events.push(egui::Event::PointerMoved(at));
        self.frame();
        self.press(at, egui::PointerButton::Secondary, true);
        self.press(at, egui::PointerButton::Secondary, false);
        self.frame();
    }

    fn key(&mut self, key: egui::Key) {
        for pressed in [true, false] {
            self.events.push(egui::Event::Key { key, physical_key: None, pressed, repeat: false, modifiers: self.modifiers });
            self.frame();
        }
        self.frame();
    }

    fn key_with(&mut self, modifiers: egui::Modifiers, key: egui::Key) {
        self.modifiers = modifiers;
        self.events.push(egui::Event::ModifiersChanged(modifiers));
        self.key(key);
        self.modifiers = egui::Modifiers::default();
        self.events.push(egui::Event::ModifiersChanged(self.modifiers));
        self.frame();
    }

    fn type_text(&mut self, text: &str) {
        self.events.push(egui::Event::Text(text.to_string()));
        self.frames(2);
    }

    /// Where the row at place `n` among the rows shown is drawn: the middle of its command.
    fn row_spot(&self, n: usize) -> egui::Pos2 {
        let t = self.app.table;
        let y = t.top + n as f32 * t.pitch - t.offset + t.pitch / 2.0;
        assert!(y > t.top && y < t.top + t.height, "row {n} is not in sight: {t:?}");
        pos2(t.left + (self.size.x - t.left) * 0.75, y)
    }

    /// Whether the row at place `n` among the rows shown is whole inside the table.
    fn in_sight(&self, n: usize) -> bool {
        let t = self.app.table;
        let top = n as f32 * t.pitch - t.offset;
        top >= -0.5 && top + t.pitch <= t.height + 2.5
    }

    fn selected_command(&self) -> Option<String> {
        self.app.selected.map(|r| self.app.timeline.rows[r as usize].cols[col::COMMAND].clone())
    }
}

fn on_disk(csv: &Path) -> Timeline {
    Timeline::load(csv).unwrap()
}

/// What was reported: a row had to be "kept" to be read. A second click on the row
/// that is open (the second half of a double click) closed its detail.
#[test]
fn a_row_that_is_clicked_stays_open_whatever_is_clicked_again() {
    let mut w = Win::on_rows("stays", rows(40));
    let spot = w.row_spot(2);
    w.click(spot);
    assert_eq!(w.selected_command().as_deref(), Some(r"C:\Tools\app2.exe /run"));
    // the same row again: it is still the row being read
    let spot = w.row_spot(2);
    w.click(spot);
    assert_eq!(w.selected_command().as_deref(), Some(r"C:\Tools\app2.exe /run"), "a click on the open row closed it");
    // a double click on another row opens that one, and leaves it open
    let spot = w.row_spot(4);
    w.double_click(spot);
    assert_eq!(w.selected_command().as_deref(), Some(r"C:\Tools\app4.exe /run"), "a double click opened the row and closed it again");
    // Esc is what closes it
    w.key(egui::Key::Escape);
    assert_eq!(w.app.selected, None);
}

/// The detail takes the bottom of the table when it opens: the row that was
/// clicked there is still in sight, and the arrows walk the rows without the
/// table jumping under them.
#[test]
fn the_row_being_read_is_in_sight_and_the_table_does_not_jump() {
    let mut w = Win::on_rows("sight", rows(200));
    let t = w.app.table;
    // the last row whole in sight before any detail is open
    let low = (t.height / t.pitch) as usize - 1;
    let spot = w.row_spot(low);
    w.click(spot);
    w.frames(2);
    assert_eq!(w.app.selected_at, Some(low));
    assert!(w.app.table.height < t.height - 150.0, "the detail did not open: {:?}", w.app.table);
    assert!(w.in_sight(low), "the row clicked is under its own detail: {:?}", w.app.table);
    // a row in the middle of what is seen: nothing moves
    let at = w.app.table.offset;
    let middle = (at / t.pitch) as usize + 3;
    let spot = w.row_spot(middle);
    w.click(spot);
    w.frames(2);
    assert_eq!((w.app.selected_at, w.app.table.offset), (Some(middle), at), "a click on a row in sight moved the table");
    // the arrows: each row is in sight, and the table moves a row at a time at most
    for step in 1..=12 {
        let before = w.app.table.offset;
        w.key(egui::Key::ArrowDown);
        assert_eq!(w.app.selected_at, Some(middle + step));
        assert!(w.in_sight(middle + step), "row {} is not in sight: {:?}", middle + step, w.app.table);
        assert!((w.app.table.offset - before).abs() <= t.pitch + 0.5, "the table jumped from {before} to {}", w.app.table.offset);
    }
    for _ in 0..30 {
        w.key(egui::Key::K);
        assert!(w.in_sight(w.app.selected_at.unwrap()), "{:?}", w.app.table);
    }
    assert_eq!(w.app.selected_at, Some(0), "up stops at the first row");
}

#[test]
fn where_the_table_goes_to_show_a_row() {
    use super::views::offset_to_see;
    // rows of 29, a table of 300 scrolled to 290: rows 10 to 19 are whole in sight
    assert_eq!(offset_to_see(10, 29.0, 290.0, 300.0), None);
    assert_eq!(offset_to_see(19, 29.0, 290.0, 300.0), None);
    // one above: it comes to the second line
    assert_eq!(offset_to_see(9, 29.0, 290.0, 300.0), Some(8.0 * 29.0));
    assert_eq!(offset_to_see(0, 29.0, 290.0, 300.0), Some(0.0));
    // one below: it comes to the line before the last
    assert_eq!(offset_to_see(20, 29.0, 290.0, 300.0), Some(22.0 * 29.0 - 300.0));
    // a table not drawn yet
    assert_eq!(offset_to_see(50, 29.0, 0.0, 0.0), Some(49.0 * 29.0));
}

/// A filter that hides the row being read does not close it, nor lose the
/// note being typed for it; the arrows go on from where it would be.
#[test]
fn a_filter_that_hides_the_row_being_read_leaves_it_open() {
    let mut w = Win::on_rows("hidden", rows(40));
    let spot = w.row_spot(7);
    w.click(spot);
    w.app.notes = "half a thought".into();
    // the search box asks for another row
    w.app.filter.text = "app20.exe".into();
    w.app.refilter();
    w.frames(3);
    assert_eq!(w.app.shown.len(), 1);
    assert_eq!((w.selected_command().as_deref(), w.app.selected_at), (Some(r"C:\Tools\app7.exe /run"), None));
    assert_eq!(w.app.notes, "half a thought");
    // the arrow goes to the row shown that follows it, and the note typed went to its row
    w.key(egui::Key::ArrowDown);
    assert_eq!(w.selected_command().as_deref(), Some(r"C:\Tools\app20.exe /run"));
    let disk = on_disk(&w.csv());
    assert_eq!(disk.rows[7].cols[col::NOTES], "half a thought");
    // Esc closes the row, and only then clears the filter
    w.key(egui::Key::Escape);
    assert_eq!((w.app.selected, w.app.filter.text.as_str()), (None, "app20.exe"));
    w.key(egui::Key::Escape);
    assert!(w.app.filter.is_empty());
}

/// What only one host has is what is read first: marking such a row took it
/// out of the filter by number of hosts, and its detail closed under the hand.
#[test]
fn a_row_marked_under_the_filter_by_hosts_stays_shown_and_open() {
    let mut all = rows(10);
    // one entry only SRV01 has; the others are on both hosts
    for (i, r) in all.iter_mut().enumerate() {
        r.cols[col::COMMAND] = if i == 5 { r"C:\Users\Public\odd.exe".into() } else { r"C:\Tools\agent.exe".into() };
    }
    let all: Vec<Row> = all.into_iter().map(|r| Row::from_fields(&r.cols[col::TIME], &r.cols[col::HOST], RUN_KEY, &r.cols[col::COMMAND], "candidate", "20")).collect();
    let mut w = Win::on_rows("hosts", all);
    w.app.do_action(Action::Pick(charts::Pick::Hosts(1, 1)), &w.ctx.clone());
    w.frames(2);
    assert_eq!(w.app.shown, vec![5]);
    let spot = w.row_spot(0);
    w.click(spot);
    assert_eq!(w.app.selected, Some(5));
    w.app.do_action(Action::Mark(5, "confirmed".into(), "planted".into()), &w.ctx.clone());
    w.frames(2);
    assert_eq!((w.app.shown.clone(), w.app.selected, w.app.selected_at), (vec![5], Some(5), Some(0)), "marking the row took it out of the rows shown");
    assert_eq!(w.app.timeline.rows[5].on_hosts, 1);
    assert_eq!(on_disk(&w.csv()).rows[5].cols[col::VERDICT], "confirmed");
}

/// A note typed in the detail is the row's whatever is done next: the arrows,
/// another row, Esc. The keys of the window are not keys while it is typed.
#[test]
fn a_note_typed_is_kept_when_the_selection_moves() {
    let mut w = Win::on_rows("note", rows(12));
    let spot = w.row_spot(3);
    w.click(spot);
    let notes = w.app.notes_box.expect("the detail is open, with its box of notes").center();
    w.click(notes);
    assert!(w.ctx.text_edit_focused(), "the box of notes did not take the keyboard");
    w.type_text("njk 1234");
    assert_eq!(w.app.notes, "njk 1234", "letters that are keys of the window were not typed");
    assert_eq!(w.app.selected, Some(3));
    // Esc leaves the box, the row stays open; the arrow then moves on, and the note is in the file
    w.key(egui::Key::Escape);
    assert!(!w.ctx.text_edit_focused());
    assert_eq!(w.app.selected, Some(3), "Esc in the box of notes closed the row");
    w.key(egui::Key::ArrowDown);
    assert_eq!(w.app.selected, Some(4));
    assert_eq!(on_disk(&w.csv()).rows[3].cols[col::NOTES], "njk 1234");
    assert_eq!(w.app.notes, "");
    // typed for this one, then the row is closed
    w.app.notes = "second".into();
    w.key(egui::Key::Escape);
    assert_eq!(w.app.selected, None);
    assert_eq!(on_disk(&w.csv()).rows[4].cols[col::NOTES], "second");
}

/// A menu that is open has the keys: Esc closes it and nothing else, and the
/// arrows do not move the selection under it.
#[test]
fn esc_closes_the_menu_of_a_row_before_anything_else() {
    let mut w = Win::on_rows("menu", rows(40));
    w.app.do_action(Action::Pick(charts::Pick::State(4)), &w.ctx.clone());
    w.frames(2);
    assert_eq!(w.app.shown.len(), 8);
    let spot = w.row_spot(2);
    w.click(spot);
    let open = w.app.selected;
    let spot = w.row_spot(4);
    w.right_click(spot);
    assert!(egui::Popup::is_any_open(&w.ctx), "the right click opened no menu");
    w.key(egui::Key::ArrowDown);
    assert_eq!(w.app.selected, open, "an arrow moved the selection under the menu");
    w.key(egui::Key::Escape);
    assert!(!egui::Popup::is_any_open(&w.ctx));
    assert_eq!(w.app.selected, open, "Esc closed the row with the menu");
    assert!(w.app.filter.states[4], "Esc cleared the filter with the menu");
    // with no menu: the row, then the filter
    w.key(egui::Key::Escape);
    assert_eq!(w.app.selected, None);
    assert!(w.app.filter.states[4]);
    w.key(egui::Key::Escape);
    assert!(w.app.filter.is_empty());
}

#[test]
fn the_keys_of_the_table() {
    let mut w = Win::on_rows("keys", rows(200));
    let at = |w: &Win| w.app.selected_at;
    // with no row open, down is the first; J and K as the arrows
    w.key(egui::Key::ArrowDown);
    assert_eq!(at(&w), Some(0));
    w.key(egui::Key::J);
    w.key(egui::Key::J);
    w.key(egui::Key::K);
    assert_eq!(at(&w), Some(1));
    // N: the next row the hunt flagged (every fifth); Shift+N: the one before, round the ends
    w.key(egui::Key::N);
    assert_eq!(at(&w), Some(5));
    w.key(egui::Key::N);
    assert_eq!(at(&w), Some(10));
    w.key_with(egui::Modifiers::SHIFT, egui::Key::N);
    assert_eq!(at(&w), Some(5));
    w.key_with(egui::Modifiers::SHIFT, egui::Key::N);
    w.key_with(egui::Modifiers::SHIFT, egui::Key::N);
    assert_eq!(at(&w), Some(195), "before the first flagged row comes the last");
    w.key(egui::Key::N);
    assert_eq!(at(&w), Some(0));
    // the ends, and a page
    w.key(egui::Key::End);
    assert_eq!(at(&w), Some(199));
    assert!(w.in_sight(199));
    w.key(egui::Key::Home);
    assert_eq!(at(&w), Some(0));
    let page = (w.app.table.height / w.app.table.pitch) as usize - 1;
    w.key(egui::Key::PageDown);
    assert_eq!(at(&w), Some(page));
    assert!(w.in_sight(page));
    w.key(egui::Key::PageUp);
    assert_eq!(at(&w), Some(0));
    // a letter with Ctrl or Alt is somebody else's shortcut
    for modifiers in [egui::Modifiers::CTRL, egui::Modifiers::ALT, egui::Modifiers::COMMAND] {
        w.key_with(modifiers, egui::Key::J);
        w.key_with(modifiers, egui::Key::N);
        assert_eq!(at(&w), Some(0), "{modifiers:?}");
    }
    assert_eq!(w.app.view, View::Timeline);
}

/// While a run writes the timeline a mark is shown and kept, and put on its
/// row when the run ends; the row being read is found again in the timeline
/// the run wrote, with the note being typed for it.
#[test]
fn marks_made_during_a_run_are_written_when_it_ends_and_the_row_stays_open() {
    let mut w = Win::on_case("run", rows(40));
    let csv = w.csv();
    let spot = w.row_spot(6);
    w.click(spot);
    assert_eq!(w.selected_command().as_deref(), Some(r"C:\Tools\app6.exe /run"));
    let (run, said) = runner::Run::scripted();
    w.app.run = Some(run);
    let ctx = w.ctx.clone();
    w.app.do_action(Action::Mark(6, "confirmed".into(), "seen in the alert".into()), &ctx);
    w.app.do_action(Action::Mark(9, "benign".into(), String::new()), &ctx);
    w.app.do_action(Action::Mark(9, "suspicious".into(), "on second thought".into()), &ctx);
    w.frames(2);
    assert_eq!(w.app.owed.len(), 2, "one mark a row: the last said");
    assert_eq!(w.app.timeline.rows[6].cols[col::VERDICT], "confirmed", "the mark is shown at once");
    assert!(on_disk(&csv).rows.iter().all(|r| !r.is_marked()), "nothing is written under a run");
    assert!(w.app.toast.as_ref().is_some_and(|t| t.0.contains("written when the run ends")), "{:?}", w.app.toast);
    // the run writes the timeline anew: a row before the others, and row 9 is not in it any more
    let mut fresh = rows(40);
    fresh.remove(9);
    fresh.insert(0, Row::from_fields("2026-10-27 01:00:00.000", "WS01", RUN_KEY, r"C:\new.exe", "candidate", "20"));
    Timeline::from_rows(fresh).save(&csv).unwrap();
    w.app.notes = "typing this as the run ends".into();
    w.app.filter.states[4] = true;
    said.send(runner::Msg::Ended(Some(0))).unwrap();
    w.frames(3);
    assert!(!w.app.busy());
    assert_eq!(w.app.timeline.rows.len(), 40);
    assert_eq!((w.app.selected, w.selected_command().as_deref()), (Some(7), Some(r"C:\Tools\app6.exe /run")), "the row being read was lost when the run ended");
    assert_eq!(w.app.notes, "typing this as the run ends");
    assert!(w.app.filter.states[4], "the filter of the window was lost");
    let disk = on_disk(&csv);
    assert_eq!((disk.rows[7].cols[col::VERDICT].as_str(), disk.rows[7].cols[col::NOTES].as_str()), ("confirmed", "seen in the alert"));
    assert_eq!(disk.rows.iter().filter(|r| r.is_marked()).count(), 1);
    assert!(w.app.owed.is_empty());
    let toast = w.app.toast.clone().unwrap().0;
    assert!(toast.contains("1 mark made meanwhile written"), "{toast}");
    assert!(toast.contains("ERR_CASE_UI_MARK_ROW_GONE - 8014") && toast.contains(r"C:\Tools\app9.exe"), "{toast}");
    // the note being typed is the row's when the row is left
    w.key(egui::Key::Escape);
    assert_eq!(on_disk(&csv).rows[7].cols[col::NOTES], "typing this as the run ends");
}

#[test]
fn what_became_of_the_marks_of_a_run_is_said_with_its_code() {
    assert_eq!(owed_said(0, &[]), None);
    assert_eq!(owed_said(2, &[]).as_deref(), Some("2 marks made meanwhile written"));
    let lost = owed_said(1, &["WS01 · a.exe".to_string()]).unwrap();
    assert!(lost.starts_with("1 mark made meanwhile written · [ERR_CASE_UI_MARK_ROW_GONE - 8014]"), "{lost}");
    assert!(lost.contains("1 mark made meanwhile not written, the run no longer has its row: WS01 · a.exe"), "{lost}");
}

/// A timeline that cannot be read, and a mark that cannot be written, are
/// said with their codes; the window stays up.
#[test]
fn what_cannot_be_read_or_written_is_said_with_its_code() {
    let dir = scratch("codes");
    let bad = dir.join("bad.csv");
    std::fs::write(&bad, "a,b,c\n1,2,3\n").unwrap();
    let mut w = Win::open(dir.clone(), StartOptions { timelines: vec![bad], view: Some("timeline".into()), ..Default::default() });
    let toast = w.app.toast.clone().unwrap().0;
    assert!(toast.contains("[ERR_CASE_UI_TIMELINE - 8012]") && toast.contains("not a faramir timeline"), "{toast}");
    assert!(w.app.timeline.rows.is_empty() && w.app.loose.is_empty());
    w.frames(3);
    drop(w);
    // a mark whose file cannot be written (its folder is gone)
    let mut w = Win::on_rows("codes-write", rows(5));
    let csv = w.csv();
    std::fs::remove_dir_all(csv.parent().unwrap()).unwrap();
    w.app.do_action(Action::Mark(2, "benign".into(), String::new()), &w.ctx.clone());
    w.frames(2);
    let toast = w.app.toast.clone().unwrap().0;
    assert!(toast.contains("[ERR_CASE_UI_MARK_WRITE - 8013]"), "{toast}");
}

/// `--ui-renderer picture`: the window drawn into a PNG with no screen at all.
#[test]
fn the_window_is_drawn_into_a_picture_with_no_screen() {
    let dir = scratch("picture");
    let csv = dir.join("t.csv");
    Timeline::from_rows(rows(40)).save(&csv).unwrap();
    let png = dir.join("shot.png");
    picture(StartOptions { timelines: vec![csv], view: Some("timeline".into()), select: Some(3), shot: Some(png.clone()), shot_after: Some(0.3), still: true, ..Default::default() }).unwrap();
    assert_eq!(image::image_dimensions(&png).unwrap(), (1500, 940));
    // not one flat colour: the bar, the rows and the detail are in it
    let img = image::open(&png).unwrap().to_rgba8();
    let first = *img.get_pixel(0, 0);
    assert!(img.pixels().filter(|p| **p != first).count() > 20_000, "the picture is empty");
    // with no picture asked for there is nothing to do, and it says so
    assert!(picture(StartOptions::default()).unwrap_err().contains("--ui-shot"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_error_stays_on_screen_longer_than_a_plain_message() {
    use super::views::toast_seconds;
    assert_eq!(toast_seconds("marked benign", theme::ACCENT), 6.0);
    assert_eq!(toast_seconds("no", theme::EMBER), 14.0);
    let long = "x".repeat(400);
    assert!(toast_seconds(&long, theme::ACCENT) > 15.0 && toast_seconds(&long, theme::ACCENT) <= 20.0);
    assert!(toast_seconds(&long, theme::EMBER) > 20.0 && toast_seconds(&long, theme::EMBER) <= 30.0);
}

/// Rows named from outside (agentc00pr names them) that are not in the
/// timeline are said with their code, and the ones that are, are shown.
#[test]
fn rows_named_that_are_not_in_the_timeline_are_said() {
    use super::agent::Named;
    let dir = scratch("named");
    let csv = dir.join("t.csv");
    Timeline::from_rows(rows(12)).save(&csv).unwrap();
    let t = on_disk(&csv);
    let there = super::agent::event_of_row(&t.rows[4]).unwrap();
    let gone = "2031-05-05 05:05:05.000000,alice,,WS77,windows:persistence:registry_run_key,C:\\gone.exe";
    let named = |lines: &[&str]| lines.iter().map(|l| Named::parse(l).unwrap()).collect::<Vec<_>>();
    // every one found: nothing is said
    assert_eq!(super::named_not_found(&named(&[&there]), &t), None);
    // one of two is not there
    let said = super::named_not_found(&named(&[&there, gone]), &t).unwrap();
    assert!(said.starts_with("1 of the 2 rows named was not found (2031-05-05 05:05 · WS77 · windows:persistence:registry_run_key · C:\\gone.exe): the others are shown"), "{said}");
    // none is: what to do is said
    let said = super::named_not_found(&named(&[gone, gone, gone]), &t).unwrap();
    assert!(said.starts_with("3 of the 3 rows named were not found (") && said.contains(" and 1 more") && said.contains("none of them is shown") && said.contains("Esc"), "{said}");
    // in the window: the row that is there is the one shown, open, and the other is said with its code
    let mut w = Win::open(dir.clone(), StartOptions { timelines: vec![csv.clone()], events: named(&[&there, gone]), ..Default::default() });
    w.frames(2);
    assert_eq!(w.app.shown.len(), 1);
    assert_eq!(w.selected_command(), Some(t.rows[4].cols[col::COMMAND].clone()));
    let toast = w.app.toast.clone().unwrap().0;
    assert!(toast.starts_with("[ERR_CASE_UI_EVENT_NOT_FOUND - 8016] ") && toast.contains("WS77"), "{toast}");
    // none there: the table is empty, it is said, and Esc brings the rows back
    let mut w = Win::open(dir, StartOptions { timelines: vec![csv], events: named(&[gone]), ..Default::default() });
    w.frames(2);
    assert!(w.app.shown.is_empty() && w.app.toast.clone().unwrap().0.contains("ERR_CASE_UI_EVENT_NOT_FOUND"));
    w.key(egui::Key::Escape);
    assert_eq!(w.app.shown.len(), 12);
}

/// A timeline with lines that are not whole opens, with every row, and says so.
#[test]
fn a_timeline_with_lines_that_are_not_whole_opens_and_says_so() {
    let dir = scratch("odd");
    let csv = dir.join("t.csv");
    Timeline::from_rows(rows(6)).save(&csv).unwrap();
    let mut text = std::fs::read_to_string(&csv).unwrap();
    text.push_str("2026-02-02 00:00:00.000,WS09,windows:persistence:windows_service\n");
    std::fs::write(&csv, format!("\u{feff}{text}")).unwrap();
    let mut w = Win::open(dir, StartOptions { timelines: vec![csv.clone()], view: Some("timeline".into()), ..Default::default() });
    w.frames(2);
    assert_eq!(w.app.timeline.rows.len(), 7);
    let toast = w.app.toast.clone().unwrap().0;
    assert!(toast.starts_with("[ERR_CASE_TIMELINE_ROWS - 8017] ") && toast.contains("1 line of the timeline does not have its 19 columns"), "{toast}");
    assert_eq!(super::data::odd_rows_said(0), None);
    assert!(super::data::odd_rows_said(3).unwrap().starts_with("3 lines of the timeline do not have"));
    // a mark writes the file whole: read again, nothing is odd
    w.click(w.row_spot(0));
    w.key(egui::Key::B);
    assert!(on_disk(&csv).rows.iter().any(|r| r.is_marked()), "{:?} {:?}", w.app.selected, w.app.toast);
    assert_eq!(on_disk(&csv).odd_rows, 0);
    assert_eq!(on_disk(&csv).rows.len(), 7);
}

/// The verdict and the notes of the row being read without leaving the
/// keyboard: S, C, B, Enter into the notes, Ctrl+Enter writes them.
#[test]
fn a_row_is_marked_and_noted_from_the_keyboard() {
    let mut w = Win::on_rows("mark_keys", rows(40));
    let csv = w.csv();
    let verdict = |n: usize| on_disk(&csv).rows[n].cols[col::VERDICT].clone();
    // no row open: a letter marks nothing
    w.key(egui::Key::S);
    assert!(on_disk(&csv).rows.iter().all(|r| !r.is_marked()));
    // Enter opens the first row in sight
    w.key(egui::Key::Enter);
    assert_eq!(w.app.selected, Some(0));
    w.key(egui::Key::J);
    w.key(egui::Key::S);
    assert_eq!(verdict(1), "suspicious");
    w.key(egui::Key::C);
    assert_eq!(verdict(1), "confirmed");
    w.key(egui::Key::B);
    assert_eq!(verdict(1), "benign");
    // the same letter again takes the verdict off; the row stays open all along
    w.key(egui::Key::B);
    assert_eq!(verdict(1), "");
    assert_eq!(w.app.selected, Some(1));
    // with Ctrl the letters are somebody else's (Ctrl+C copies, Ctrl+S saves elsewhere)
    for key in [egui::Key::S, egui::Key::C, egui::Key::B] {
        w.key_with(egui::Modifiers::COMMAND, key);
        w.key_with(egui::Modifiers::CTRL, key);
    }
    assert_eq!(verdict(1), "");
    // Enter: the caret is in the notes, and what is typed there marks nothing
    w.key(egui::Key::S);
    w.key(egui::Key::Enter);
    assert!(w.ctx.text_edit_focused());
    w.type_text("seen by bcs");
    w.key(egui::Key::B);
    assert_eq!(verdict(1), "suspicious");
    assert_eq!(on_disk(&csv).rows[1].cols[col::NOTES], "");
    // Ctrl+Enter writes the notes with the verdict as it was, with no line added, and gives the keys back
    w.key_with(egui::Modifiers::COMMAND, egui::Key::Enter);
    let t = on_disk(&csv);
    assert_eq!((t.rows[1].cols[col::VERDICT].as_str(), t.rows[1].cols[col::NOTES].as_str()), ("suspicious", "seen by bcs"));
    assert!(!w.ctx.text_edit_focused());
    w.key(egui::Key::J);
    assert_eq!(w.app.selected, Some(2));
    assert_eq!(w.app.notes, "");
}

/// The panel of the details is as tall as it is set, and what is under the
/// box of notes (Save notes, Clear mark) is inside it.
#[test]
fn the_details_keep_their_height_and_the_buttons_of_the_notes_are_inside() {
    let mut encoded = rows(30);
    encoded[0] = Row::from_fields("2026-10-28 08:00:00.000", "WS01", RUN_KEY, "powershell.exe -NoP -enc UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwAgAGMAYQBsAGMALgBlAHgAZQA=", "significant", "66");
    let mut w = Win::on_rows("detail_height", encoded);
    for n in [0, 1, 7] {
        w.click(w.row_spot(n));
        w.frames(2);
        let (panel, notes) = (w.app.detail_box.unwrap(), w.app.notes_box.unwrap());
        assert!(panel.height() >= 230.0, "row {n}: the panel is {} high", panel.height());
        assert!(notes.bottom() + 30.0 <= panel.bottom(), "row {n}: no room under the notes ({} of {})", notes.bottom(), panel.bottom());
        assert!(notes.height() >= 60.0, "row {n}: the box of notes is {} high", notes.height());
    }
    // the first row carries a script encoded: it is what the details say of it
    assert_eq!(super::data::decoded(&w.app.timeline.rows[0].cols[col::COMMAND]).as_deref(), Some("Start-Process calc.exe"));
}

/// At the smallest size the window takes, a row that is open leaves rows of
/// the table in sight, its details are whole inside the window, and the row
/// is among the rows in sight.
#[test]
fn the_smallest_window_still_shows_the_table_and_the_details() {
    let mut w = Win::on_rows("small", rows(120));
    w.size = vec2(1040.0, 660.0);
    w.frames(3);
    w.click(w.row_spot(2));
    w.frames(3);
    assert_eq!(w.app.selected_at, Some(2), "{:?} {:?}", w.row_spot(2), w.app.table);
    for _ in 0..40 {
        w.key(egui::Key::J);
    }
    let (panel, notes, table) = (w.app.detail_box.unwrap(), w.app.notes_box.unwrap(), w.app.table);
    assert!(panel.bottom() <= 660.0 && panel.right() <= 1040.0 && panel.left() >= 0.0, "{panel:?}");
    assert!(notes.right() <= panel.right() && notes.left() > panel.left() + 300.0, "the notes are over the fields: {notes:?} in {panel:?}");
    assert!(notes.bottom() + 30.0 <= panel.bottom(), "no room under the notes: {notes:?} in {panel:?}");
    assert!(table.height >= 3.0 * table.pitch, "the table shows {} rows", table.height / table.pitch);
    assert_eq!(w.app.selected_at, Some(42));
    assert!(w.in_sight(42));
}

/// A window closed while a run goes on: the run ends with it, and the marks
/// made meanwhile, and the note being typed, are in the timeline.
#[test]
fn marks_made_during_a_run_are_written_when_the_window_closes() {
    let mut w = Win::on_case("run_close", rows(20));
    let csv = w.csv();
    w.click(w.row_spot(3));
    let (run, said) = runner::Run::scripted();
    w.app.run = Some(run);
    let ctx = w.ctx.clone();
    w.app.do_action(Action::Mark(5, "confirmed".into(), "from the alert".into()), &ctx);
    w.app.notes = "typed and never saved".into();
    assert!(on_disk(&csv).rows.iter().all(|r| !r.is_marked()));
    // (the run of the test ends when it is told to: its process is gone)
    said.send(runner::Msg::Said("still reading".into())).unwrap();
    drop(said);
    w.app.closing();
    assert!(!w.app.busy() && w.app.owed.is_empty());
    let disk = on_disk(&csv);
    assert_eq!((disk.rows[5].cols[col::VERDICT].as_str(), disk.rows[5].cols[col::NOTES].as_str()), ("confirmed", "from the alert"));
    assert_eq!(disk.rows[3].cols[col::NOTES], "typed and never saved");
    assert_eq!(disk.rows.iter().filter(|r| r.is_marked()).count(), 2);
    // a run that does not end in time: the marks are not written over a timeline it may be writing
    let (mut run, _said) = runner::Run::scripted();
    assert!(!run.end(std::time::Duration::from_millis(30)));
}

/// The rows by the number of hosts their entry is on, counted in one pass.
#[test]
fn the_rows_are_counted_by_the_hosts_their_entry_is_on() {
    use super::views::rows_by_hosts;
    assert!(rows_by_hosts(&[]).is_empty());
    // two hosts with the same entry, and one entry that only one host has
    let same = |host: &str| Row::from_fields("2026-10-28 08:00:00.000", host, RUN_KEY, r"C:\Tools\shared.exe", "habitual", "0");
    let t = Timeline::from_rows(vec![same("WS01"), same("SRV01"), Row::from_fields("2026-10-28 09:00:00.000", "WS01", RUN_KEY, r"C:\only.exe", "significant", "50")]);
    let counts = rows_by_hosts(&t.rows);
    assert_eq!(counts, [0, 1, 2]);
    for (lo, hi) in [(1u16, 1u16), (2, u16::MAX), (2, 2)] {
        let slow = t.rows.iter().filter(|r| r.on_hosts >= lo && r.on_hosts <= hi).count();
        let fast: usize = counts.iter().enumerate().filter(|(on, _)| *on >= lo as usize && *on <= hi as usize).map(|(_, n)| n).sum();
        assert_eq!(slow, fast, "{lo}-{hi}");
    }
}

/// Rows as evidence leaves them: no date, a command of a hundred thousand
/// characters, control characters, text from right to left, nothing at all.
fn odd_rows() -> Vec<Row> {
    let long = format!("cmd.exe /c {}", "A".repeat(100_000));
    let mut odd = vec![
        Row::from_fields("", "WS01", RUN_KEY, "no date at all", "significant", "70"),
        Row::from_fields("1970-01-01 00:00:00.000", "WS01", SERVICE, "the epoch", "candidate", "20"),
        Row::from_fields("not a date", "", "", "", "", ""),
        Row::from_fields("2026-10-28 08:00:00.000", "SRV01", RUN_KEY, &long, "significant", "66"),
        Row::from_fields("2026-10-28 08:00:01.000", "SRV01", "linux:cron:user_spool", "a\tb\r\nc\u{0}d\u{1b}[31m \u{202e}txt.exe \u{5e9}\u{5dc}\u{5d5}\u{5dd} \u{1f600}", "candidate", "30"),
        Row::from_fields("9999-12-31 23:59:59.999", "h\u{f6}st", "one:part", "=cmd|' /c calc'!A1", "weird", "abc"),
        Row::from_fields("2026-10-28 08:00:02.000", "WS01", RUN_KEY, "powershell -enc AAAAAAAAAAAAAAAAAAAAAAAA", "significant", "999"),
    ];
    odd.extend(rows(40));
    odd
}

/// Every view, at every size, over nothing, over one row and over rows as
/// evidence leaves them: drawn, walked with the keys, and every dialog opened
/// is closed by Esc. Nothing here may panic or leave a dialog open.
#[test]
fn every_view_is_drawn_over_any_rows_at_any_size_and_esc_closes_every_dialog() {
    let sets: Vec<(&str, Vec<Row>)> = vec![("smoke_none", Vec::new()), ("smoke_one", rows(1)), ("smoke_odd", odd_rows())];
    for (name, set) in sets {
        let n = set.len();
        for case in [false, true] {
            let mut w = if case { Win::on_case(&format!("{name}_case"), set.clone()) } else { Win::on_rows(name, set.clone()) };
            assert_eq!(w.app.timeline.rows.len(), n, "{name}");
            let ctx = w.ctx.clone();
            // (a case and loose timelines differ in what is around the views, not in the views: one size for the second)
            let sizes = if case { vec![vec2(1040.0, 660.0)] } else { vec![vec2(1500.0, 940.0), vec2(520.0, 320.0), vec2(2600.0, 1500.0)] };
            for size in sizes {
                w.size = size;
                for view in [View::Overview, View::Chronicle, View::Explorer, View::Timeline] {
                    w.app.do_action(Action::Show(view), &ctx);
                    w.frames(3);
                    for key in [egui::Key::ArrowDown, egui::Key::J, egui::Key::N, egui::Key::End, egui::Key::PageUp, egui::Key::Home, egui::Key::K, egui::Key::ArrowRight, egui::Key::ArrowLeft, egui::Key::Enter, egui::Key::S, egui::Key::S] {
                        w.key(key);
                    }
                    w.key_with(egui::Modifiers::SHIFT, egui::Key::N);
                    // the explorer on a host, when there is one
                    if view == View::Explorer {
                        if let Some(host) = w.app.timeline.hosts.first().map(|h| h.0.clone()) {
                            w.app.do_action(Action::OpenHost(Some(host)), &ctx);
                            w.frames(3);
                            w.key(egui::Key::ArrowRight);
                        }
                    }
                    // every dialog that asks nothing of the machine: opened, drawn, and closed by Esc
                    let mut dialogs = vec![Action::OpenAbout, Action::OpenNotes, Action::OpenOptions, Action::OpenRules, Action::Present];
                    if n > 0 {
                        dialogs.extend([Action::Score(0), Action::Explain(0), Action::Score(n as u32 - 1), Action::Score(n as u32 + 5)]);
                    }
                    for dialog in dialogs {
                        w.app.do_action(dialog.clone(), &ctx);
                        w.frames(3);
                        // (Esc leaves a box being typed in first, then closes what is open)
                        for _ in 0..3 {
                            if w.app.modal_open() || w.app.present.is_some() {
                                w.key(egui::Key::Escape);
                            }
                        }
                        assert!(!w.app.modal_open() && w.app.present.is_none(), "{name} {size:?} {view:?}: {dialog:?} is still open after Esc");
                    }
                    w.key(egui::Key::Escape);
                    w.key(egui::Key::Escape);
                }
            }
            // the rows are all there, and none was written over by the walk but the one marked and unmarked
            assert_eq!(w.app.timeline.rows.len(), n, "{name}");
            if n > 0 {
                assert_eq!(on_disk(&w.csv()).rows.len(), n);
            }
        }
    }
}

/// A text is cut where a character ends, and a short one is left as it is.
#[test]
fn the_start_of_a_text_is_cut_at_a_character() {
    use super::views::{start_of, FIELD_MOST};
    assert_eq!(start_of("", 5), "");
    assert_eq!(start_of("abc", 5), "abc");
    assert_eq!(start_of("abcdef", 3), "abc");
    assert_eq!(start_of("añob\u{1f600}c", 3), "año");
    assert_eq!(start_of("\u{1f600}\u{1f600}\u{1f600}", 2), "\u{1f600}\u{1f600}");
    assert_eq!(start_of("abc", 0), "");
    let long = "é".repeat(FIELD_MOST + 10);
    assert_eq!(start_of(&long, FIELD_MOST).chars().count(), FIELD_MOST);
}

/// What a command carries encoded is worked out once for the row being read,
/// not at every frame, and again when another row is read.
#[test]
fn the_decoded_command_is_worked_out_once_for_a_row() {
    let mut set = rows(10);
    set[2] = Row::from_fields("2026-10-28 08:02:00.000", "WS01", RUN_KEY, "powershell.exe -NoP -enc UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwAgAGMAYQBsAGMALgBlAHgAZQA=", "significant", "66");
    let mut w = Win::on_rows("decoded_once", set);
    assert_eq!(w.app.decoded_of, None);
    w.click(w.row_spot(2));
    w.frames(2);
    assert_eq!(w.app.decoded_of.clone().map(|d| (d.0, d.2)), Some((2, "Start-Process calc.exe".to_string())));
    // (what is kept is what is shown: a frame does not work it out again)
    w.app.decoded_of.as_mut().unwrap().2 = "kept".into();
    w.frames(3);
    assert_eq!(w.app.decoded_of.as_ref().unwrap().2, "kept");
    w.key(egui::Key::J);
    assert_eq!(w.app.decoded_of.clone().map(|d| (d.0, d.2)), Some((3, String::new())));
    w.key(egui::Key::K);
    assert_eq!(w.app.decoded_of.as_ref().unwrap().2, "Start-Process calc.exe");
}

/// Esc in the notes of the case closes the box and keeps what was typed: it
/// is there when the box opens again, until it is saved or taken back.
#[test]
fn the_notes_of_the_case_typed_and_not_saved_are_kept_by_esc() {
    let mut w = Win::on_case("case_notes", rows(5));
    let ctx = w.ctx.clone();
    w.app.do_action(Action::OpenNotes, &ctx);
    w.frames(2);
    assert!(w.app.notes_open && !w.app.case_notes_unsaved());
    w.app.case_notes_edit = "the alert was at 10:43; WS01 is the first".into();
    w.key(egui::Key::Escape);
    assert!(!w.app.notes_open);
    assert!(w.app.toast.as_ref().is_some_and(|t| t.0.contains("not saved")), "{:?}", w.app.toast);
    assert_eq!(w.app.case_notes, "");
    // opened again: what was typed is there
    w.app.do_action(Action::OpenNotes, &ctx);
    w.frames(2);
    assert_eq!(w.app.case_notes_edit, "the alert was at 10:43; WS01 is the first");
    assert!(w.app.case_notes_unsaved());
    // saved: written to the case, and the box opens on it from then on
    w.app.do_action(Action::SaveNotes, &ctx);
    w.frames(2);
    assert!(!w.app.notes_open && !w.app.case_notes_unsaved());
    let case = w.app.case_path.clone().unwrap();
    assert!(std::fs::read_to_string(&case).unwrap().contains("the alert was at 10:43; WS01 is the first"));
    // typed over and closed, then a text emptied on purpose is no draft: the saved one comes back
    w.app.do_action(Action::OpenNotes, &ctx);
    w.app.case_notes_edit = "   \n".into();
    w.key(egui::Key::Escape);
    w.app.do_action(Action::OpenNotes, &ctx);
    assert_eq!(w.app.case_notes_edit, "the alert was at 10:43; WS01 is the first");
    w.key(egui::Key::Escape);
    assert!(!w.app.notes_open);
}

/// Esc with a list open inside a dialog closes the list; the dialog stays
/// until the next Esc.
#[test]
fn esc_closes_a_list_inside_a_dialog_before_the_dialog() {
    let mut w = Win::on_case("esc_list", rows(5));
    let ctx = w.ctx.clone();
    w.app.do_action(Action::OpenOptions, &ctx);
    w.frames(2);
    assert!(w.app.options_open);
    // a list of the window open over the dialog (as the one of a combo box is)
    let list = egui::Id::new("a_list_of_the_test");
    egui::Popup::open_id(&ctx, list);
    assert!(egui::Popup::is_any_open(&ctx));
    w.events.push(egui::Event::Key { key: egui::Key::Escape, physical_key: None, pressed: true, repeat: false, modifiers: egui::Modifiers::default() });
    w.frame();
    assert!(w.app.options_open, "the dialog closed with its list");
    egui::Popup::close_id(&ctx, list);
    w.frames(2);
    w.key(egui::Key::Escape);
    assert!(!w.app.options_open);
}

/// The names of what is in the folder of the test, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
    names.sort();
    names
}

fn json_of(path: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A whole session on a timeline opened without a case: opened, narrowed,
/// a row marked, a view and the notes kept, closed. Next to the timeline
/// there is then one file and no other, and the next window finds it all.
#[test]
fn a_session_on_a_timeline_leaves_the_timeline_and_one_file() {
    let mut w = Win::on_rows("session", rows(60));
    let (dir, csv) = (w.dir.clone(), w.csv());
    assert_eq!(names(&dir), ["t.csv"]);
    // opened and closed with nothing done: nothing is made
    w.app.closing();
    assert_eq!(names(&dir), ["t.csv"], "a window that only looked made a file");

    // narrowed, a row marked, a view kept, notes typed and NOT saved, closed
    let ctx = w.ctx.clone();
    w.app.filter = Filter::flagged();
    w.app.refilter();
    w.frames(2);
    w.app.do_action(Action::Mark(5, "confirmed".into(), "the lead".into()), &ctx);
    assert_eq!(names(&dir), ["t.csv"], "a mark is written in the timeline itself, and its temporary file is gone");
    w.app.do_action(Action::SaveView("the flagged ones".into()), &ctx);
    assert_eq!(names(&dir), ["t.csv", "t.faramir"]);
    assert!(w.app.toast.as_ref().is_some_and(|t| t.0.contains("kept in t.faramir")), "{:?}", w.app.toast);
    w.app.do_action(Action::OpenNotes, &ctx);
    w.app.case_notes_edit = "typed and never saved".into();
    w.key(egui::Key::Escape);
    w.app.by_score = true;
    w.app.closing();
    assert_eq!(names(&dir), ["t.csv", "t.faramir"], "the timeline and one file");
    let kept = json_of(&dir.join("t.faramir"));
    assert_eq!((kept["faramir_case"].as_u64(), kept["timeline"].as_str()), (Some(1), Some("t.csv")));
    assert_eq!(kept["views"]["saved"][0]["name"], "the flagged ones");
    assert_eq!(kept["notes"], "typed and never saved", "notes typed and not saved were lost when the window closed");
    assert_eq!((kept["window"]["by_score"].as_bool(), kept["window"]["view"].as_str()), (Some(true), Some("timeline")));
    assert_eq!(on_disk(&csv).rows[5].cols[col::VERDICT], "confirmed");
    // closing again writes nothing: the file is the same, to its date
    let before = std::fs::metadata(dir.join("t.faramir")).unwrap().modified().unwrap();
    w.app.closing();
    assert_eq!(std::fs::metadata(dir.join("t.faramir")).unwrap().modified().unwrap(), before, "written again with nothing changed");
    drop(w);

    // the next window on the same timeline: as it was left
    let dir = scratch("session");
    let csv = dir.join("t.csv");
    Timeline::from_rows(rows(60)).save(&csv).unwrap();
    std::fs::write(dir.join("t.faramir"), serde_json::to_string(&kept).unwrap()).unwrap();
    let mut w = Win::open(dir.clone(), StartOptions { timelines: vec![csv], ..Default::default() });
    assert!(w.app.case.is_none(), "what is kept of a timeline is not a case to run");
    assert_eq!((w.app.by_score, w.app.view, w.app.filter.clone()), (true, View::Timeline, Filter::flagged()));
    assert_eq!(w.app.views.iter().map(|v| v.name.as_str()).collect::<Vec<_>>(), ["the flagged ones"]);
    assert_eq!(w.app.case_notes, "typed and never saved");
    w.app.closing();
    assert_eq!(names(&dir), ["t.csv", "t.faramir"]);
}

/// A whole session on a timeline inside an agentc00pr case (a folder above
/// it holds a `case.json`): next to the timeline there is exactly the CSV,
/// and what the window keeps is in the one file of the case, where what
/// agentc00pr and the other tools keep is not touched.
#[test]
fn a_session_on_a_timeline_of_an_agentc00pr_case_leaves_only_the_csv_next_to_it() {
    let case = scratch("session_agent");
    std::fs::write(case.join("case.json"), r#"{"name": "lab"}"#).unwrap();
    let dir = case.join("processed").join("WS01").join("faramir");
    std::fs::create_dir_all(&dir).unwrap();
    let csv = dir.join("WS01.faramir.csv");
    Timeline::from_rows(rows(30)).save(&csv).unwrap();
    let file = case.join("case.agentc00pr");
    let key = "processed/WS01/faramir/WS01.faramir.csv";
    std::fs::write(&file, format!(r#"{{"agentc00pr_file": 2, "later": {{"x": true}}, "timelines": {{"{key}": {{"masstin": {{"views": [1, 2]}}}}, "other.csv": {{"caarea": {{"n": 1}}}}}}}}"#)).unwrap();
    let mut w = Win::open(case.clone(), StartOptions { timelines: vec![csv.clone()], view: Some("timeline".into()), ..Default::default() });
    // (the window knows which agentc00pr case the timeline is of by where it is)
    assert_eq!(w.app.loose_link.as_ref().and_then(|l| l["case"].as_str()).map(PathBuf::from), Some(case.clone()));
    // opened and closed with nothing done: nothing is written
    let before = std::fs::read(&file).unwrap();
    w.app.closing();
    assert_eq!(std::fs::read(&file).unwrap(), before);
    // narrowed, a row marked, a view kept, notes saved, the order changed, closed
    let ctx = w.ctx.clone();
    w.app.filter = Filter::flagged();
    w.app.refilter();
    w.frames(2);
    w.app.do_action(Action::Mark(5, "confirmed".into(), "the lead".into()), &ctx);
    w.app.do_action(Action::SaveView("mine".into()), &ctx);
    assert!(w.app.toast.as_ref().is_some_and(|t| t.0.contains("kept in the file of the agentc00pr case")), "{:?}", w.app.toast);
    w.app.case_notes_edit = "from the window".into();
    w.app.do_action(Action::SaveNotes, &ctx);
    w.app.by_score = true;
    w.app.closing();
    assert_eq!(names(&dir), ["WS01.faramir.csv"], "something was left next to a timeline of a case");
    assert_eq!(names(&case), ["case.agentc00pr", "case.json", "processed"]);
    let whole = json_of(&file);
    assert_eq!((whole["agentc00pr_file"].as_u64(), whole["later"]["x"].as_bool()), (Some(2), Some(true)));
    assert_eq!(whole["timelines"][key]["masstin"], serde_json::json!({"views": [1, 2]}));
    assert_eq!(whole["timelines"]["other.csv"], serde_json::json!({"caarea": {"n": 1}}));
    let mine = &whole["timelines"][key]["faramir"];
    assert_eq!(mine["views"]["saved"][0]["name"], "mine");
    assert_eq!(mine["notes"], "from the window");
    assert_eq!((mine["window"]["by_score"].as_bool(), mine["faramir_case"].as_u64(), mine["timeline"].as_str()), (Some(true), Some(1), Some("WS01.faramir.csv")));
    assert_eq!(std::fs::read_to_string(case.join("case.json")).unwrap(), r#"{"name": "lab"}"#, "case.json is agentc00pr's");
    assert_eq!(on_disk(&csv).rows[5].cols[col::VERDICT], "confirmed");
    // the next window finds it all
    let again = Win::open(case.clone(), StartOptions { timelines: vec![csv], ..Default::default() });
    assert_eq!((again.app.by_score, again.app.case_notes.as_str(), again.app.views.len(), again.app.filter.clone()), (true, "from the window", 1, Filter::flagged()));
    // (the two windows share the folder of the test: it is removed once)
    std::mem::forget(again);
}

/// What the window keeps while a run goes on is not refused and not lost:
/// the run, when it ends, writes its own keys and leaves the window's.
#[test]
fn what_is_kept_during_a_run_stays_when_the_run_writes_the_case() {
    let mut w = Win::on_case("keep_run", rows(20));
    let case = w.dir.join("c.faramir");
    let (run, _said) = runner::Run::scripted();
    w.app.run = Some(run);
    let ctx = w.ctx.clone();
    w.app.do_action(Action::SaveView("kept meanwhile".into()), &ctx);
    assert_eq!(w.app.views.len(), 1, "{:?}", w.app.toast);
    // the run ends: it read the case before the view was kept, and writes it now
    let mut of_the_run = crate::case::Case::new(&case);
    of_the_run.settings.alpha = 0.01;
    of_the_run.save(&case).unwrap();
    let after = crate::case::Case::load(&case).unwrap();
    assert_eq!(after.settings.alpha, 0.01);
    assert_eq!(crate::casework::saved_views(&after).iter().map(|v| v.name.as_str()).collect::<Vec<_>>(), ["kept meanwhile"]);
}

/// Two rows that are the same in their 14 event columns (one entry read
/// twice), marked while a run goes on: each mark goes onto its own row.
#[test]
fn marks_made_during_a_run_on_rows_that_are_alike_go_each_to_its_row() {
    let mut all = rows(10);
    let twin = all[4].clone();
    all.insert(5, twin);
    let mut w = Win::on_case("twins", all.clone());
    let csv = w.csv();
    let (run, said) = runner::Run::scripted();
    w.app.run = Some(run);
    let ctx = w.ctx.clone();
    w.app.do_action(Action::Mark(5, "benign".into(), "the second of the two".into()), &ctx);
    w.app.do_action(Action::Mark(4, "confirmed".into(), "the first".into()), &ctx);
    w.app.do_action(Action::Mark(5, "suspicious".into(), "the second, again".into()), &ctx);
    assert_eq!(w.app.owed.iter().map(|o| o.nth).collect::<Vec<_>>(), [0, 1], "one mark a row, each with its place among the alike");
    // the run writes the timeline anew with a row before them
    all.insert(0, Row::from_fields("2026-10-27 01:00:00.000", "WS01", RUN_KEY, r"C:\new.exe", "candidate", "20"));
    Timeline::from_rows(all).save(&csv).unwrap();
    said.send(runner::Msg::Ended(Some(0))).unwrap();
    w.frames(3);
    let disk = on_disk(&csv);
    assert_eq!((disk.rows[5].cols[col::VERDICT].as_str(), disk.rows[5].cols[col::NOTES].as_str()), ("confirmed", "the first"));
    assert_eq!((disk.rows[6].cols[col::VERDICT].as_str(), disk.rows[6].cols[col::NOTES].as_str()), ("suspicious", "the second, again"));
    assert_eq!(disk.rows.iter().filter(|r| r.is_marked()).count(), 2);
    // when the run left one of the two only, the marks go onto the one there is
    let mut w = Win::on_case("twins_one", {
        let mut all = rows(10);
        let twin = all[4].clone();
        all.insert(5, twin);
        all
    });
    let csv = w.csv();
    let (run, said) = runner::Run::scripted();
    w.app.run = Some(run);
    let ctx = w.ctx.clone();
    w.app.do_action(Action::Mark(5, "benign".into(), "the second".into()), &ctx);
    Timeline::from_rows(rows(10)).save(&csv).unwrap();
    said.send(runner::Msg::Ended(Some(0))).unwrap();
    w.frames(3);
    assert_eq!(on_disk(&csv).rows[4].cols[col::VERDICT], "benign");
    assert!(w.app.owed.is_empty());
}

/// The figures of a large timeline (not a check: run by hand, release build).
/// `FARAMIR_MEASURE_CSV=big.csv cargo test --release --features ui --lib -- --ignored --nocapture measure_a_large_timeline`
#[test]
#[ignore]
fn measure_a_large_timeline() {
    let Ok(csv) = std::env::var("FARAMIR_MEASURE_CSV") else { return };
    let ms = |c: std::time::Instant| c.elapsed().as_secs_f64() * 1000.0;
    {
        let c = std::time::Instant::now();
        let t = Timeline::load(Path::new(&csv)).unwrap();
        let read = ms(c);
        let c = std::time::Instant::now();
        let t = Timeline::from_rows(t.rows);
        eprintln!("the timeline read in {read:.0} ms, of which putting its rows together (hosts, techniques, on how many hosts) {:.0} ms", ms(c));
        let c = std::time::Instant::now();
        drop(t);
        eprintln!("(its rows let go of in {:.0} ms)", ms(c));
    }
    let clock = std::time::Instant::now();
    let ctx = egui::Context::default();
    let app = App::new(&ctx, "nothing".to_string(), StartOptions { timelines: vec![PathBuf::from(&csv)], view: Some("timeline".into()), still: true, ..Default::default() });
    let made = ms(clock);
    let mut w = Win { ctx, app, time: 1.0, events: Vec::new(), modifiers: egui::Modifiers::default(), size: vec2(1500.0, 940.0), copied: Vec::new(), asked_again: false, repaint_in: std::time::Duration::MAX, focused: true, texts: Vec::new(), dir: scratch("measure") };
    // the first frame with the rows in it: the window may read them behind
    let mut frames = 0;
    let first = std::time::Instant::now();
    let mut worst_while_opening = 0.0f64;
    loop {
        let c = std::time::Instant::now();
        w.frame();
        worst_while_opening = worst_while_opening.max(ms(c));
        frames += 1;
        if !w.app.timeline.rows.is_empty() && !w.app.working() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    eprintln!("{} rows · the window made in {made:.0} ms (the call that the thread that draws waits for) · the rows on screen {:.0} ms after the start ({frames} frames, the longest {worst_while_opening:.0} ms)", w.app.timeline.rows.len(), ms(clock));
    let _ = first;
    let frame = |w: &mut Win, n: usize| {
        let mut all: Vec<f64> = (0..n)
            .map(|_| {
                let c = std::time::Instant::now();
                w.frame();
                ms(c)
            })
            .collect();
        all.sort_by(|a, b| a.partial_cmp(b).unwrap());
        (all[n / 2], all[n - 1])
    };
    let (half, worst) = frame(&mut w, 60);
    eprintln!("a frame of the table at rest: half under {half:.2} ms, the worst {worst:.2} ms");
    // a filter typed: how long the thread that draws is held, and when the rows are narrowed
    for text in ["app4711", "Vendor77", ""] {
        let c = std::time::Instant::now();
        w.app.filter.text = text.to_string();
        w.app.refilter();
        let held = ms(c);
        let mut worst = 0.0f64;
        while w.app.working() {
            let f = std::time::Instant::now();
            w.frame();
            worst = worst.max(ms(f));
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        eprintln!("filter {text:?}: the thread that draws held {held:.0} ms, the rows narrowed {:.0} ms after it was asked ({} shown, the longest frame meanwhile {worst:.0} ms)", ms(c), w.app.shown.len());
    }
    let c = std::time::Instant::now();
    w.app.by_score = true;
    w.app.refilter();
    let held = ms(c);
    while w.app.working() {
        w.frame();
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    eprintln!("ordered by score: held {held:.0} ms, done {:.0} ms after", ms(c));
    // a mark: the row is changed and its file written again
    if std::env::var("FARAMIR_MEASURE_MARK").is_ok() {
        let c = std::time::Instant::now();
        w.app.mark_row(5, "benign".into(), "measured".into());
        let held = ms(c);
        while w.app.working() {
            w.frame();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        eprintln!("a mark on a row: the thread that draws held {held:.0} ms; the file of the timeline written again {:.0} ms after", ms(c));
    }
}

/// A window nobody touches asks for no frame: with nothing moving (the CPU
/// draws, or motion is off) it sleeps as soon as what opened has opened; with
/// motion on it moves only in front of somebody.
#[test]
fn an_idle_window_asks_for_no_frame() {
    let never = std::time::Duration::MAX;
    for case in [false, true] {
        let mut w = if case { Win::on_case("idle_case", rows(40)) } else { Win::on_rows("idle", rows(40)) };
        let ctx = w.ctx.clone();
        for view in [View::Timeline, View::Overview, View::Chronicle, View::Explorer] {
            w.app.do_action(Action::Show(view), &ctx);
            // (what opens takes a second and a half to open)
            w.frames(40);
            for n in 0..20 {
                w.frame();
                assert_eq!(w.repaint_in, never, "{view:?}, case {case}: frame {n} of an idle window asked to be drawn again");
            }
        }
        // a click wakes it for what the click changed, and it sleeps again
        w.app.do_action(Action::Show(View::Timeline), &ctx);
        w.frames(40);
        w.click(w.row_spot(2));
        w.frames(40);
        w.frame();
        assert_eq!(w.repaint_in, never, "after a click");
        // not in front: the same
        w.focused = false;
        w.frames(3);
        assert_eq!(w.repaint_in, never);
    }
    // motion on (a GPU, or --ui-motion): it moves in front of somebody
    let mut w = Win::on_rows("idle_motion", rows(40));
    w.app.effects = true;
    w.events.push(egui::Event::PointerMoved(pos2(300.0, 300.0)));
    w.frames(5);
    assert!(w.asked_again, "motion on, in front, just touched: nothing moves");
    // the window is not the one in front: nothing moves on its own
    w.focused = false;
    w.frames(40);
    for n in 0..10 {
        w.frame();
        assert_eq!(w.repaint_in, never, "frame {n} of a window that is not in front asked to be drawn again");
    }
    // in front again, it moves
    w.focused = true;
    w.events.push(egui::Event::PointerMoved(pos2(310.0, 300.0)));
    w.frames(3);
    assert!(w.asked_again);
    // a minute with no key, no click, no move: it stops, until the next one
    w.time += IDLE_AFTER + 1.0;
    w.frames(3);
    assert_eq!(w.repaint_in, never, "nobody touched it for a minute and it still moves");
    w.events.push(egui::Event::PointerMoved(pos2(320.0, 300.0)));
    w.frames(2);
    assert!(w.asked_again, "touched again, it does not move");
    // a window that shows itself is watched: it goes on
    w.app.demo = Some("hunt".into());
    w.time += IDLE_AFTER + 1.0;
    w.focused = false;
    w.frames(3);
    assert!(w.asked_again);
}

/// Drawn by the CPU nothing moves on its own; `--ui-motion` keeps it moving;
/// `--ui-still` stops it whatever draws.
#[test]
fn drawn_by_the_cpu_nothing_moves_unless_motion_is_asked_for() {
    let open = |on_cpu: bool, motion: bool, still: bool| {
        let ctx = egui::Context::default();
        App::new(&ctx, "nothing".to_string(), StartOptions { on_cpu, motion, still, ..Default::default() }).effects
    };
    assert!(!open(true, false, false), "drawn by the CPU, things move");
    assert!(open(true, true, false), "--ui-motion did not keep the motion");
    assert!(open(false, false, false), "a GPU draws and nothing moves");
    assert!(!open(false, false, true) && !open(true, false, true));
}

/// The safeguard: frames that come late for more than four seconds turn off
/// what moves; one late frame, or a window that slept, does not.
#[test]
fn frames_that_are_slow_for_long_turn_motion_off() {
    let mut since = None;
    // frames on time: nothing
    for n in 0..200 {
        assert!(!slow_for_long(Some(0.033), n as f64 * 0.033, &mut since));
    }
    assert_eq!(since, None);
    // one late frame among good ones: counted, then forgotten
    assert!(!slow_for_long(Some(0.3), 10.0, &mut since));
    assert_eq!(since, Some(10.0));
    assert!(!slow_for_long(Some(0.02), 10.1, &mut since));
    assert_eq!(since, None);
    // late for four seconds: not yet; a little more: off, and the count starts again
    let mut time = 20.0;
    let mut off_at = None;
    for _ in 0..40 {
        time += 0.2;
        if slow_for_long(Some(0.2), time, &mut since) {
            off_at = Some(time);
            break;
        }
    }
    let off_at = off_at.expect("slow frames for eight seconds did not turn motion off");
    assert!(off_at - 20.2 > 4.0 && off_at - 20.2 < 4.5, "{off_at}");
    assert_eq!(since, None);
    // frames between 60 and 120 ms neither start nor end the count
    assert!(!slow_for_long(Some(0.3), 30.0, &mut since));
    assert!(!slow_for_long(Some(0.09), 30.1, &mut since));
    assert_eq!(since, Some(30.0));
    // the window slept (two seconds and more between frames): not a slow frame
    since = None;
    for n in 0..10 {
        assert!(!slow_for_long(Some(5.0), 40.0 + n as f64 * 5.0, &mut since));
    }
    assert_eq!(since, None);
    assert!(!slow_for_long(None, 0.0, &mut since));
    // in the window: motion goes off, it says so once, and the switch brings it back
    let mut w = Win::on_rows("slow", rows(10));
    w.app.effects = true;
    w.app.toast = None;
    for _ in 0..4 {
        w.frame();
    }
    assert!(w.app.effects && !w.app.calmed);
}

/// A frame over a very large table costs what a frame over a small one
/// costs: only the rows in sight are laid out. The same texts are drawn
/// (counted), and the time of a frame does not grow with the rows.
#[test]
fn a_frame_over_a_very_large_table_costs_what_one_over_a_small_one_costs() {
    let measure = |name: &str, n: usize| {
        let mut w = Win::on_rows(name, rows(n));
        assert_eq!(w.app.shown.len(), n);
        w.frames(40);
        let mut took: Vec<f64> = Vec::new();
        for i in 0..40 {
            // (the pointer moves over the table, as a hand does: nothing is skipped for want of input)
            w.events.push(egui::Event::PointerMoved(pos2(700.0 + i as f32, 400.0)));
            let clock = std::time::Instant::now();
            w.frame();
            took.push(clock.elapsed().as_secs_f64() * 1000.0);
        }
        took.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let in_table = w.texts.iter().filter(|t| t.1.top() > w.app.table.top).count();
        (took[took.len() / 2], w.texts.len(), in_table)
    };
    let (small_ms, small_texts, small_rows) = measure("cost_small", 300);
    let (large_ms, large_texts, large_rows) = measure("cost_large", 120_000);
    // the rows drawn are the ones in sight: as many texts under the heads of the table
    assert_eq!(small_rows, large_rows, "the texts of the table: {small_rows} over 300 rows, {large_rows} over 120,000");
    assert!((small_texts as i64 - large_texts as i64).abs() <= 2, "{small_texts} texts over 300 rows, {large_texts} over 120,000");
    // and the time is the same: four hundred times the rows, not twice the time (and a millisecond for the clock)
    assert!(large_ms < small_ms * 2.0 + 1.0, "a frame over 300 rows: {small_ms:.2} ms; over 120,000: {large_ms:.2} ms");
}

/// A large timeline is read and narrowed by threads behind the window: the
/// window is there at once, draws while they work, and has the rows, what
/// was kept of the timeline and what it was started for when they are done.
#[test]
fn a_large_timeline_is_read_and_narrowed_behind_the_window() {
    // (a timeline of 400 rows taken for a large one)
    BEHIND_FROM.set(Some((1, 1)));
    let dir = scratch("behind");
    let csv = dir.join("t.csv");
    Timeline::from_rows(rows(400)).save(&csv).unwrap();
    crate::case::keep(crate::case::Kept::Timeline(&csv), &[crate::case::Change::Set("notes", serde_json::json!("kept of it"))]).unwrap();
    let ctx = egui::Context::default();
    let app = App::new(&ctx, "nothing".to_string(), StartOptions { timelines: vec![csv.clone()], view: Some("timeline".into()), select: Some(3), still: true, ..Default::default() });
    // the window is made before a row is read
    assert!(app.reading_job.is_some() && app.timeline.rows.is_empty() && app.working());
    let mut w = Win { ctx, app, time: 1.0, events: Vec::new(), modifiers: egui::Modifiers::default(), size: vec2(1500.0, 940.0), copied: Vec::new(), asked_again: false, repaint_in: std::time::Duration::MAX, focused: true, texts: Vec::new(), dir };
    let wait = |w: &mut Win| {
        let since = std::time::Instant::now();
        while w.app.working() {
            assert!(since.elapsed() < std::time::Duration::from_secs(20), "the work behind the window did not end");
            std::thread::sleep(std::time::Duration::from_millis(2));
            w.frame();
        }
        w.frames(3);
    };
    wait(&mut w);
    assert_eq!((w.app.timeline.rows.len(), w.app.shown.len()), (400, 400));
    assert!(!w.says("Reading the timeline"));
    // what was kept of the timeline, and what the window was started for
    assert_eq!(w.app.case_notes, "kept of it");
    assert_eq!(w.app.selected, Some(3), "--ui-select was lost while the timeline was read");
    // a filter: the rows shown stay until the new ones come, and the thread that draws does not wait
    w.app.filter.text = "SRV01".into();
    w.app.refilter();
    assert!(w.app.working());
    assert_eq!(w.app.shown.len(), 400, "the rows shown were taken away before the new ones came");
    wait(&mut w);
    assert_eq!(w.app.shown.len(), 200);
    // asked twice before the first is done: the answer of the last asking is the one taken
    w.app.filter.text = "WS01".into();
    w.app.refilter();
    w.app.filter.text = String::new();
    w.app.by_score = true;
    w.app.refilter();
    wait(&mut w);
    assert_eq!(w.app.shown.len(), 400);
    let rows_now = &w.app.timeline.rows;
    assert!(w.app.shown.windows(2).all(|p| (rows_now[p[0] as usize].hunt, rows_now[p[0] as usize].score) >= (rows_now[p[1] as usize].hunt, rows_now[p[1] as usize].score)), "not in the order of the score");
    // a mark while the rows are being narrowed: put on its row, written, and the rows narrowed again
    w.app.refilter();
    assert!(w.app.working());
    w.app.mark_row(7, "malicious".into(), "seen".into());
    wait(&mut w);
    assert_eq!(on_disk(&csv).rows[7].cols[col::VERDICT], "malicious");
    assert_eq!(w.app.timeline.rows[7].cols[col::NOTES], "seen");
    assert_eq!(w.app.shown.len(), 400);
    // a reading that is stopped: nothing of the timeline is open, and it is said
    w.app.open_timelines(vec![csv.clone()]);
    assert!(w.app.reading_job.is_some());
    w.app.stop_reading();
    wait(&mut w);
    // (the reading may have ended before it was told to stop: then the rows are there)
    if w.app.timeline.rows.is_empty() {
        assert!(w.app.loose.is_empty());
        assert!(w.app.toast.as_ref().is_some_and(|t| t.0.contains("was stopped")), "{:?}", w.app.toast);
    }
    // while a timeline is read the window says which and how far, has a button that stops it, and
    // asks to be drawn again to say more (a reading that never answers, to look at it)
    let (tx, rx) = std::sync::mpsc::channel();
    let reading = std::sync::Arc::new(crate::ui::data::Reading::default());
    reading.done.store(239 * 1024 * 1024, std::sync::atomic::Ordering::Relaxed);
    reading.total.store(583 * 1024 * 1024, std::sync::atomic::Ordering::Relaxed);
    w.app.reading_job = Some(ReadJob { rx, reading: reading.clone(), paths: vec![csv.clone()], loose: true, since: std::time::Instant::now() });
    w.frames(3);
    assert!(w.says("Reading the timeline") && w.says("t.csv") && w.says("41 %  ·  239 MB of 583 MB"), "{:?}", w.texts.iter().map(|t| &t.0).collect::<Vec<_>>());
    assert!(w.repaint_in <= std::time::Duration::from_millis(100), "the window does not ask to be drawn again to say how far the reading is");
    // Stop sets the switch the thread looks at; so does Esc
    w.click_text("Stop");
    assert!(reading.cancel.load(std::sync::atomic::Ordering::Relaxed), "Stop did not stop the reading");
    w.frames(2);
    assert!(w.says("stopping"));
    reading.cancel.store(false, std::sync::atomic::Ordering::Relaxed);
    w.key(egui::Key::Escape);
    assert!(reading.cancel.load(std::sync::atomic::Ordering::Relaxed), "Esc did not stop the reading");
    // the thread answers that it was stopped
    tx.send(Err(crate::ui::data::CANCELLED.to_string())).unwrap();
    w.frames(2);
    assert!(w.app.reading_job.is_none() && w.app.timeline.rows.is_empty() && w.app.loose.is_empty());
    assert!(w.app.toast.as_ref().is_some_and(|t| t.0.contains("was stopped")), "{:?}", w.app.toast);
    // a timeline that is not one: said with its code when the thread answers
    std::fs::write(w.dir.join("other.csv"), "a,b,c\n1,2,3\n").unwrap();
    w.app.open_timelines(vec![w.dir.join("other.csv")]);
    wait(&mut w);
    assert!(w.app.toast.as_ref().is_some_and(|t| t.0.contains("ERR_CASE_UI_TIMELINE") && t.0.contains("not a faramir timeline")), "{:?}", w.app.toast);
    assert!(w.app.timeline.rows.is_empty() && w.app.shown.is_empty());
    BEHIND_FROM.set(None);
}

/// A timeline that would not fit in the memory that is free is not opened:
/// the window says how much it needs and how much there is, with the code.
#[test]
fn a_timeline_that_does_not_fit_in_memory_is_said_and_not_opened() {
    const GB: u64 = 1024 * 1024 * 1024;
    assert!(timeline_fits(GB, Some(8 * GB)).is_ok());
    // (four bytes of memory for each byte of the file: 1 GB needs 4)
    assert!(timeline_fits(GB, Some(4 * GB)).is_ok());
    let e = timeline_fits(GB, Some(3 * GB)).unwrap_err();
    assert!(e.contains("1.0 GB") && e.contains("4.0 GB") && e.contains("3.0 GB") && e.contains("It was not opened") && e.contains("--export"), "{e}");
    // the system does not say how much is free: it is tried
    assert!(timeline_fits(500 * GB, None).is_ok());
    let said = crate::errors::FaramirError::UiTimelineMemory(e).to_string();
    assert!(said.starts_with("[ERR_CASE_UI_TIMELINE_MEMORY - 8024]"), "{said}");
    // the threads of the work behind the window: the cores but one, never none
    assert_eq!([threads_for(0), threads_for(1), threads_for(2), threads_for(8), threads_for(18)], [1, 1, 1, 7, 17]);
}

/// The texts of the last frame that are drawn over each other, among those `keep` takes.
fn over_each_other(w: &Win, keep: impl Fn(&(String, Rect, Rect)) -> bool) -> Vec<(String, String)> {
    let seen: Vec<(&String, Rect)> = w.texts.iter().filter(|t| !t.0.trim().is_empty() && keep(t)).map(|t| (&t.0, t.1.intersect(t.2))).filter(|t| t.1.width() > 1.0 && t.1.height() > 1.0).collect();
    let mut out = Vec::new();
    for (i, a) in seen.iter().enumerate() {
        for b in &seen[i + 1..] {
            if a.1.shrink(1.5).intersects(b.1.shrink(1.5)) {
                out.push((a.0.clone(), b.0.clone()));
            }
        }
    }
    out
}

/// The bar at the top and the bar of the filter, at the widths a window has:
/// no text is drawn over another, whatever does not fit is folded away
/// ("More", "+2"), and what was folded is still there to be asked for.
#[test]
fn the_bars_never_draw_one_thing_over_another_at_any_width() {
    for case in [true, false] {
        for width in [900.0f32, 1040.0, 1280.0, 1500.0, 2200.0] {
            let name = format!("bars_{case}_{width}");
            let mut w = if case { Win::on_case(&name, rows(40)) } else { Win::on_rows(&name, rows(40)) };
            w.size = vec2(width, 720.0);
            let ctx = w.ctx.clone();
            for (view, flagged) in [(View::Timeline, false), (View::Overview, false), (View::Timeline, true)] {
                w.app.do_action(Action::Show(view), &ctx);
                if flagged {
                    // (a view with a long name, the order, "in agentc00pr" and Clear: the fullest the bar gets)
                    w.app.do_action(Action::ApplyView(Box::new(crate::ui::data::builtin_views().remove(1))), &ctx);
                }
                w.frames(4);
                let over = over_each_other(&w, |t| t.1.top() < 104.0);
                assert!(over.is_empty(), "case {case}, {width} wide, {view:?}, flagged {flagged}: drawn over each other: {over:?}");
                // the tabs and what was flagged are always there
                for text in ["Overview", "Chronicle", "Explorer", "8 flagged"] {
                    assert!(w.text_at(text).is_some_and(|r| r.right() < width), "case {case}, {width} wide: no {text:?}");
                }
            }
            // at the narrow widths of a case, what does not fit is under More, and works from there
            if case && width <= 1280.0 {
                w.click_text("More");
                w.frames(2);
                assert!(w.text_at("Show timeline file").is_some(), "{width}: More does not hold what was folded");
                // (not clicked: "Open a case…" asks the system for a file dialog, which no test opens)
                assert!(w.text_at("Open a case…").is_some(), "{width}: More does not hold Open a case");
                w.key(egui::Key::Escape);
                w.frames(2);
            }
            if width >= 2200.0 {
                assert!(w.text_at("More").is_none(), "everything fits at {width} and More is drawn");
            }
        }
    }
}

/// The tabs of the header go to their view, and each view draws what it is for.
#[test]
fn each_tab_opens_its_view_and_the_view_says_what_it_shows() {
    let mut w = Win::on_rows("tabs", rows(40));
    w.click_text("Overview");
    w.frames(3);
    assert_eq!(w.app.view, View::Overview);
    for said in ["READ THESE FIRST", "PERSISTENCE OVER TIME", "SIGNIFICANT", "ROWS", "HOSTS"] {
        assert!(w.says(said), "the overview does not say {said:?}");
    }
    // the tile of the rows says how many there are; the one of the hosts, how many hosts
    assert!(w.text_at("40").is_some() && w.text_at("2").is_some());
    w.click_text("Chronicle");
    w.frames(3);
    assert_eq!(w.app.view, View::Chronicle);
    // one lane a host, with its name
    assert!(w.says("CHRONICLE") && w.text_at("WS01").is_some() && w.text_at("SRV01").is_some());
    w.click_text("Explorer");
    w.frames(3);
    assert_eq!(w.app.view, View::Explorer);
    assert!(w.says("T H E   L A N D") && w.says("2 hosts"));
    // a click on a host of the map opens it: its techniques, each with how many entries
    w.click_text("SRV01");
    w.frames(3);
    assert_eq!(w.app.explorer.host.as_deref(), Some("SRV01"));
    assert!(w.says("All hosts") && w.says("REGISTRY RUN KEY") && w.says("WINDOWS SERVICE"), "{:?}", w.texts.iter().map(|t| &t.0).collect::<Vec<_>>());
    // Esc goes back to the map
    w.key(egui::Key::Escape);
    w.frames(2);
    assert_eq!(w.app.explorer.host, None);
    // the count of the Timeline tab is the rows the filter shows
    assert!(w.text_at("Timeline  40").is_some());
    w.click_text("Timeline  40");
    w.frames(3);
    assert_eq!(w.app.view, View::Timeline);
    for head in ["TIME (UTC)", "HOST", "HUNT", "SCORE", "TECHNIQUE", "COMMAND"] {
        assert!(w.text_at(head).is_some(), "the table has no head {head:?}");
    }
}

/// The chips of the filter bar narrow the rows and say so; with nothing left
/// the table says what to do, and Clear brings every row back.
#[test]
fn a_chip_narrows_the_rows_and_an_empty_table_says_how_to_get_them_back() {
    let mut w = Win::on_rows("chips", rows(40));
    w.click_text("significant 8");
    w.frames(3);
    assert_eq!(w.app.shown.len(), 8);
    assert!(w.text_at("Timeline  8").is_some() && w.says("8 of 40 rows") && w.text_at("Clear").is_some());
    // every row drawn is a significant one
    assert!(w.text_at("habitual").is_none(), "a habitual row is drawn under the filter");
    // a search that nothing answers: the empty table says what it is and what to do
    w.app.filter.text = "nothing has this".into();
    w.app.refilter();
    w.frames(3);
    assert!(w.says("No row passes the current filters") && w.says("Esc, or Clear"));
    assert!(w.text_at("Timeline  0").is_some());
    w.click_text("Clear");
    w.frames(3);
    assert_eq!(w.app.shown.len(), 40);
    assert!(w.app.filter.is_empty());
}

/// The table in a window 1280 wide, with the detail of a row open: the
/// command line is read (it has most of the room), no text of a row is drawn
/// over the next column, and the dialogs fit in the window with their
/// buttons in sight.
#[test]
fn at_1280_wide_the_command_is_read_and_the_dialogs_fit() {
    let mut w = Win::on_case("narrow", rows(40));
    w.size = vec2(1280.0, 720.0);
    w.frames(4);
    w.click(w.row_spot(2));
    w.frames(4);
    assert!(w.app.selected.is_some());
    let head = |w: &Win, name: &str| w.text_at(name).unwrap_or_else(|| panic!("no head {name}"));
    let command = head(&w, "COMMAND");
    assert!(1280.0 - command.left() >= 330.0, "the command line has {} points", 1280.0 - command.left());
    // the user is the column that goes at this width; the state stays
    assert!(w.text_at("USER").is_none() && w.text_at("STATE").is_some());
    // nothing of a row is drawn into the column after it, nor over another text
    let table = w.app.table;
    let over = over_each_other(&w, |t| t.1.top() > table.top - 30.0 && t.1.bottom() < table.top + table.height);
    assert!(over.is_empty(), "{over:?}");
    // wider, every column is back
    w.size = vec2(1700.0, 900.0);
    w.frames(3);
    assert!(w.text_at("USER").is_some());
    w.size = vec2(1280.0, 720.0);
    let ctx = w.ctx.clone();
    // the options are taller than the window: their title and their buttons stay in sight, and Esc closes them
    w.app.do_action(Action::OpenOptions, &ctx);
    w.frames(4);
    for text in ["How the case is hunted", "Save and hunt again", "Cancel"] {
        let at = w.text_at(text).unwrap_or_else(|| panic!("the options do not show {text:?}"));
        assert!(at.top() >= 0.0 && at.bottom() <= 720.0, "{text:?} is outside the window: {at:?}");
    }
    w.key(egui::Key::Escape);
    w.key(egui::Key::Escape);
    assert!(!w.app.options_open);
    // the rules over the options: Esc closes the rules and leaves the options, and again closes those
    w.app.do_action(Action::OpenRules, &ctx);
    w.frames(4);
    assert!(w.says("The rules of the hunt") && w.text_at("Done").is_some_and(|r| r.bottom() <= 720.0));
    w.key(egui::Key::Escape);
    assert!(!w.app.rules_open && w.app.options_open, "Esc in the rules closed the options with them");
    w.frames(2);
    assert!(w.says("How the case is hunted"));
    w.key(egui::Key::Escape);
    assert!(!w.app.options_open);
    // About says what draws the window, and fits
    w.app.do_action(Action::OpenAbout, &ctx);
    w.frames(4);
    assert!(w.says("drawn by") && w.says("KEYS") && w.text_at("Close").is_some_and(|r| r.bottom() <= 720.0));
    w.key(egui::Key::Escape);
    assert!(!w.app.about_open);
}
