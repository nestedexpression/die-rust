//! Native child of the signature editor. All displayed frames and values are
//! snapshots of a suspended JS invocation; running a debug session never starts
//! or attaches to a process for the inspected data.
use super::*;
use egui::{Align, Layout, ScrollArea, Stroke, TextEdit};
use std::ops::Range;
use binaryfacet::signatures::{
    debugger::{Action, Breakpoint, Command, Document, Event, Frame, Local, Session},
    editor::Run,
};
#[path = "debugger_console.rs"]
mod console;
#[path = "debugger_panes.rs"]
mod panes;

const TITLES: [&str; 7] = [
    "Loaded Scripts",
    "Breakpoints",
    "Stack",
    "Locals",
    "Error Log",
    "Debug Output",
    "Console",
];
const WHITE: Color32 = Color32::WHITE;
const LIGHT: Color32 = Color32::from_gray(239);
const EDGE: Color32 = Color32::from_gray(186);
const BLACK: Color32 = Color32::BLACK;
const FONT: f32 = 12.;
const ROW: f32 = 14.;
const MAX_LOG: usize = 96 * 1024;
const COMMANDS: [(&str, &str, Key, Modifiers); 8] = [
    ("Continue", "F5", Key::F5, Modifiers::NONE),
    ("Interrupt", "Shift+F5", Key::F5, Modifiers::SHIFT),
    ("Step Into", "F11", Key::F11, Modifiers::NONE),
    ("Step Over", "F10", Key::F10, Modifiers::NONE),
    ("Step Out", "Shift+F11", Key::F11, Modifiers::SHIFT),
    ("Run to Cursor", "Ctrl+F10", Key::F10, Modifiers::CTRL),
    ("Run to New Script", "", Key::F10, Modifiers::NONE),
    ("Toggle Breakpoint", "F9", Key::F9, Modifiers::NONE),
];
pub(super) struct Panel {
    session: Session,
    documents: Vec<Document>,
    paused: bool,
    frames: Vec<Frame>,
    locals: Vec<Local>,
    level: usize,
    file: usize,
    line: usize,
    focus: bool,
    rows: Vec<(usize, Range<usize>, bool)>,
    cols: usize,
    visible: [bool; 7],
    tab: usize,
    logs: [String; 3],
    input: String,
    history: Vec<String>,
    history_at: usize,
    bps: Vec<Breakpoint>,
    selected: Option<usize>,
    editing: bool,
    condition: String,
    filter: String,
    search: bool,
    goto: bool,
    focus_search: bool,
    goto_text: String,
    highlight: String,
    reason: String,
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    stage: usize,
}
impl Panel {
    pub(super) fn new(session: Session) -> Self {
        let mut panel = Self {
            session,
            documents: vec![],
            paused: false,
            frames: vec![],
            locals: vec![],
            level: 0,
            file: 0,
            line: 1,
            focus: true,
            rows: vec![],
            cols: 0,
            visible: [true; 7],
            tab: 6,
            logs: Default::default(),
            input: String::new(),
            history: vec![],
            history_at: 0,
            bps: vec![],
            selected: None,
            editing: false,
            condition: String::new(),
            filter: String::new(),
            search: false,
            goto: false,
            focus_search: false,
            goto_text: String::new(),
            highlight: String::new(),
            reason: "Loading signature.".into(),
            #[cfg(any(debug_assertions, feature = "gui-capture"))]
            stage: 0,
        };
        panel.log(6,"Welcome to the JavaScript debugger.\nDebugger commands start with a . (period).\nOther input is evaluated as a watch expression in the selected frame.\nType \".help\" for help.\n");
        panel
    }
    fn log(&mut self, tab: usize, line: &str) {
        let s = &mut self.logs[tab - 4];
        s.push_str(line);
        s.push('\n');
        if s.len() > MAX_LOG {
            let mut end = s.len() - MAX_LOG;
            while !s.is_char_boundary(end) {
                end += 1
            }
            s.drain(..end);
        }
    }
    fn error(&mut self, msg: &str) {
        self.log(4, msg);
        self.log(6, &format!("Error: {msg}"))
    }
    fn send(&mut self, cmd: Command) {
        if let Err(e) = self.session.send(cmd) {
            self.error(&e)
        }
    }
    fn select(&mut self, file: usize, line: usize) {
        if let Some(d) = self.documents.get(file) {
            if self.file != file {
                self.file = file;
                self.rows.clear();
                self.cols = 0
            }
            self.line = line.clamp(1, d.source.lines().count().max(1));
            self.focus = true
        }
    }
    fn frame(&mut self, level: usize) {
        if let Some(frame) = self.frames.get(level) {
            self.level = level;
            self.select(frame.file, frame.line);
            self.locals.clear();
            self.send(Command::Inspect(level))
        } else {
            self.error("No such stack frame.")
        }
    }
    fn resume(&mut self, action: Action) {
        if self.paused && self.session.send(Command::Resume(action)).is_ok() {
            self.paused = false;
            self.frames.clear();
            self.locals.clear();
            self.reason = "Running.".into();
        }
    }
    fn poll(&mut self) -> Option<Result<Run, String>> {
        for _ in 0..256 {
            match self.session.try_recv() {
                Ok(Event::Ready(docs)) => {
                    self.documents = docs;
                    self.reason = "Running.".into();
                }
                Ok(Event::Paused {
                    reason,
                    frames,
                    locals,
                }) => {
                    self.paused = true;
                    self.frames = frames;
                    self.locals = locals;
                    self.level = 0;
                    self.reason = reason;
                    if let Some(f) = self.frames.first() {
                        self.select(f.file, f.line);
                        let text = self.documents[self.file]
                            .source
                            .lines()
                            .nth(self.line - 1)
                            .unwrap_or_default();
                        self.log(
                            6,
                            &format!(
                                "{}            {}\n",
                                self.line,
                                text.chars().take(2048).collect::<String>()
                            ),
                        );
                    }
                    if self.reason.starts_with("Condition error:") {
                        self.error(&self.reason.clone())
                    }
                    #[cfg(any(debug_assertions, feature = "gui-capture"))]
                    {
                        self.stage += 1;
                    }
                }
                Ok(Event::Locals { level, values }) => {
                    if level == self.level {
                        self.locals = values
                    }
                }
                Ok(Event::BreakpointHit {
                    file,
                    line,
                    remaining,
                    removed,
                }) => {
                    if let Some(id) = self
                        .bps
                        .iter()
                        .position(|b| b.file == file && b.line == line)
                    {
                        if removed {
                            self.bps.remove(id);
                            self.selected = None;
                            self.editing = false
                        } else {
                            self.bps[id].ignore = remaining
                        }
                    }
                }
                Ok(Event::Output(text)) => self.log(5, &text),
                Ok(Event::Evaluation(Ok(value))) => self.log(6, &value),
                Ok(Event::Evaluation(Err(e))) => self.error(&e),
                Ok(Event::Finished(result)) => return Some(result),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    return Some(Err("Signature debugger stopped.".into()));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
            }
        }
        None
    }
    pub(super) fn show(
        &mut self,
        ctx: &egui::Context,
        #[cfg(any(debug_assertions, feature = "gui-capture"))]
        capture: &mut super::super::native::Capture,
    ) -> Option<Result<Run, String>> {
        if let Some(done) = self.poll() {
            return Some(done);
        }
        ctx.request_repaint_after(Duration::from_millis(if self.paused { 85 } else { 30 }));
        // The original disables the main app root but leaves the Signatures
        // HWND enabled while the Debugger tool is suspended. The editor's own
        // mutating controls are still gated while a debug session is active.
        let id = egui::ViewportId::from_hash_of("strata-script-debugger");
        let builder = egui::ViewportBuilder::default()
            .with_title("Debugger")
            .with_inner_size(vec2(780., 720.))
            .with_min_inner_size(vec2(620., 480.));
        let mut close = false;
        ctx.show_viewport_immediate(id, builder, |child, class| {
            if class != egui::ViewportClass::Embedded
                && child.input(|i| i.viewport().close_requested())
            {
                close = true;
                return;
            }
            let mut draw = |ui: &mut Ui| {
                self.draw(ui);
            };
            if class == egui::ViewportClass::Embedded {
                let mut open = true;
                egui::Window::new("Debugger")
                    .default_size(vec2(780., 720.))
                    .open(&mut open)
                    .show(child, &mut draw);
                close = !open;
            } else {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().fill(LIGHT))
                    .show(child, &mut draw);
                #[cfg(any(debug_assertions, feature = "gui-capture"))]
                capture.tick(child, !self.paused, &format!("debugger-{}", self.stage));
            }
        });
        if close {
            let _ = self.session.send(Command::Stop);
            Some(Err("Signature debugging cancelled.".into()))
        } else {
            None
        }
    }
    fn draw(&mut self, ui: &mut Ui) {
        ui.spacing_mut().item_spacing = vec2(4., 0.);
        ui.spacing_mut().interact_size.y = 18.;
        ui.style_mut().override_font_id = Some(egui::FontId::proportional(FONT));
        ui.style_mut().visuals.override_text_color = Some(BLACK);
        self.shortcuts(ui);
        self.menu(ui);
        self.toolbar(ui);
        let width = ui.available_width();
        let bottom = self.visible[4..].iter().any(|b| *b);
        let height = if bottom {
            (ui.available_height() * 0.60).floor()
        } else {
            ui.available_height()
        };
        let left = self.visible[0] || self.visible[1];
        let right = self.visible[2] || self.visible[3];
        let count = 1 + usize::from(left) + usize::from(right);
        let col = ((width - (count - 1) as f32 * 6.) / count as f32).floor();
        ui.allocate_ui_with_layout(
            vec2(width, height),
            Layout::left_to_right(Align::Min),
            |ui| {
                ui.spacing_mut().item_spacing.x = 6.;
                if left {
                    cell(ui, col, height, |ui| self.side(ui, 0, height))
                }
                cell(ui, col, height, |ui| self.code(ui));
                if right {
                    cell(ui, col, height, |ui| self.side(ui, 2, height))
                }
            },
        );
        if bottom {
            ui.add_space(3.);
            let height = ui.available_height().max(54.);
            cell(ui, width, height, |ui| self.console(ui));
        }
    }
    fn enabled(&self, index: usize) -> bool {
        match index {
            1 => !self.paused && !self.documents.is_empty(),
            7 => !self.documents.is_empty(),
            _ => self.paused,
        }
    }
    fn invoke(&mut self, id: usize) {
        if !self.enabled(id) {
            return;
        }
        match id {
            0 => self.resume(Action::Continue),
            1 => self.session.interrupt(),
            2 => self.resume(Action::StepInto),
            3 => self.resume(Action::StepOver),
            4 => self.resume(Action::StepOut),
            5 => self.run_to(self.file, self.line),
            6 => self.resume(Action::NewScript),
            7 => self.toggle(self.file, self.line),
            _ => {}
        }
    }
    fn run_to(&mut self, file: usize, line: usize) {
        if let Some(line) = self.resolve(file, line) {
            self.resume(Action::RunTo { file, line })
        }
    }
    fn resolve(&mut self, file: usize, line: usize) -> Option<usize> {
        if let Some(&next) = self
            .documents
            .get(file)
            .and_then(|d| d.executable.range(line..).next())
        {
            return Some(next);
        }
        self.error("There is no executable statement at or after this line.");
        None
    }
    fn sync_bp(&mut self) {
        self.send(Command::Breakpoints(self.bps.clone()))
    }
    fn toggle(&mut self, file: usize, line: usize) {
        let Some(line) = self.resolve(file, line) else {
            return;
        };
        if let Some(id) = self
            .bps
            .iter()
            .position(|b| b.file == file && b.line == line)
        {
            self.bps.remove(id);
            self.selected = None
        } else if self.bps.len() < 1024 {
            self.selected = Some(self.bps.len());
            self.bps.push(Breakpoint::new(file, line))
        }
        self.editing = false;
        self.sync_bp()
    }
    fn find(&mut self, back: bool) {
        if self.filter.trim().is_empty() {
            self.open_search(false);
            return;
        }
        if let Some(doc) = self.documents.get(self.file) {
            let needle = self.filter.to_lowercase();
            let matches = doc
                .source
                .lines()
                .enumerate()
                .filter(|(_, l)| l.to_lowercase().contains(&needle))
                .map(|(i, _)| i + 1)
                .collect::<Vec<_>>();
            let hit = if back {
                matches
                    .iter()
                    .rev()
                    .find(|&&i| i < self.line)
                    .or(matches.last())
            } else {
                matches.iter().find(|&&i| i > self.line).or(matches.first())
            };
            if let Some(&line) = hit {
                self.highlight = self.filter.clone();
                self.select(self.file, line)
            } else {
                self.error("No match in this script.")
            }
        }
    }
    fn open_search(&mut self, goto: bool) {
        self.search = true;
        self.goto = goto;
        self.focus_search = true;
        if goto {
            self.goto_text = self.line.to_string()
        }
    }
    fn shortcuts(&mut self, ui: &mut Ui) {
        for (i, &(_, _, key, mods)) in COMMANDS.iter().enumerate() {
            if i != 6 && ui.input_mut(|input| input.consume_key(mods, key)) {
                self.invoke(i)
            }
        }
        for (mods, key, op) in [
            (Modifiers::CTRL, Key::F, 0),
            (Modifiers::CTRL, Key::G, 1),
            (Modifiers::SHIFT, Key::F3, 2),
            (Modifiers::NONE, Key::F3, 3),
        ] {
            if ui.input_mut(|i| i.consume_key(mods, key)) {
                if op < 2 {
                    self.open_search(op == 1)
                } else {
                    self.find(op == 2)
                }
            }
        }
        if self.search && ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
            self.search = false;
            self.highlight.clear()
        }
    }
    fn menu(&mut self, ui: &mut Ui) {
        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), 20.),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.menu_button("Debug", |ui| {
                    ui.set_min_width(245.);
                    for (id, &(name, shortcut, _, _)) in COMMANDS.iter().enumerate() {
                        if id == 7 {
                            ui.separator();
                        }
                        if ui
                            .add_enabled(
                                self.enabled(id),
                                egui::Button::new(name).shortcut_text(shortcut).frame(false),
                            )
                            .clicked()
                        {
                            self.invoke(id);
                            ui.close_menu()
                        }
                    }
                    ui.separator();
                    for i in [5, 4, 6] {
                        if ui.button(format!("Clear {}", TITLES[i])).clicked() {
                            self.logs[i - 4].clear();
                            ui.close_menu()
                        }
                    }
                });
                ui.menu_button("Search", |ui| {
                    ui.set_min_width(207.);
                    for (id, (name, key)) in [
                        ("Find in Script...", "Ctrl+F"),
                        ("Find Next", "F3"),
                        ("Find Previous", "Shift+F3"),
                        ("Go to Line", "Ctrl+G"),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        if id == 3 {
                            ui.separator();
                        }
                        if ui
                            .add(egui::Button::new(name).shortcut_text(key).frame(false))
                            .clicked()
                        {
                            if id == 0 || id == 3 {
                                self.open_search(id == 3)
                            } else {
                                self.find(id == 2)
                            }
                            ui.close_menu()
                        }
                    }
                });
                ui.menu_button("View", |ui| {
                    for id in [0, 1, 2, 3, 6, 5, 4] {
                        if ui.checkbox(&mut self.visible[id], TITLES[id]).changed()
                            && self.visible[id]
                            && id >= 4
                        {
                            self.tab = id
                        }
                    }
                });
            },
        );
        ui.separator();
    }
    fn toolbar(&mut self, ui: &mut Ui) {
        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), 34.),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.add_space(10.);
                ui.spacing_mut().item_spacing.x = 3.;
                for (id, &(name, key, _, _)) in COMMANDS.iter().enumerate().take(7) {
                    let enabled = self.enabled(id);
                    let b = tool_icon(ui, id, enabled).on_hover_text(format!("{name}  {key}"));
                    if b.clicked() {
                        self.invoke(id)
                    }
                }
                ui.separator();
                if tool_icon(ui, 7, true)
                    .on_hover_text("Find in Script.  Ctrl+F")
                    .clicked()
                {
                    self.open_search(false)
                }
                if !self.paused || self.reason.starts_with("Condition error:") {
                    ui.add(egui::Label::new(&self.reason).truncate());
                }
            },
        );
    }
}
fn cell(ui: &mut Ui, w: f32, h: f32, draw: impl FnOnce(&mut Ui)) {
    let (rect, _) = ui.allocate_exact_size(vec2(w.max(1.), h.max(1.)), egui::Sense::hover());
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::top_down(Align::Min)),
    );
    child.set_clip_rect(rect.intersect(ui.clip_rect()));
    child.spacing_mut().item_spacing.y = 0.;
    draw(&mut child)
}
fn tool_icon(ui: &mut Ui, index: usize, enabled: bool) -> egui::Response {
    let (r, response) = ui.allocate_exact_size(
        vec2(30., 28.),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let p = ui.painter();
    let at = |x: f32, y: f32| r.center() + vec2(x, y);
    let dark = if enabled { BLACK } else { Color32::GRAY };
    let stroke = Stroke::new(1.5_f32, dark);
    if response.hovered() && enabled {
        p.rect_filled(r, 2., Color32::from_rgb(206, 229, 248));
    }
    let line = |a, b| {
        p.line_segment([a, b], stroke);
    };
    let arrow = |x, y, d: f32| {
        line(at(x, y), at(x - 3., y - d * 3.));
        line(at(x, y), at(x + 3., y - d * 3.));
    };
    let marker = |x| {
        p.rect_filled(
            egui::Rect::from_min_max(at(x, 0.), at(x + 4., 9.)),
            0.,
            dark,
        );
        p.line_segment(
            [at(x + 2., 1.), at(x + 2., 8.)],
            Stroke::new(2_f32, Color32::YELLOW),
        );
    };
    match index {
        0 => {
            p.add(egui::Shape::convex_polygon(
                vec![at(-7., -8.), at(9., 0.), at(-7., 8.)],
                if enabled {
                    Color32::from_rgb(42, 185, 87)
                } else {
                    LIGHT
                },
                stroke,
            ));
        }
        1 => {
            for x in [-5., 4.] {
                p.line_segment([at(x, -7.), at(x, 7.)], Stroke::new(6_f32, dark));
            }
        }
        2 => {
            marker(-9.);
            marker(5.);
            line(at(-8., -8.), at(0., -8.));
            line(at(0., -8.), at(0., 2.));
            arrow(0., 2., 1.);
        }
        3 => {
            marker(-3.);
            line(at(-9., 0.), at(-6., -7.));
            line(at(-6., -7.), at(5., -7.));
            line(at(5., -7.), at(8., 2.));
            arrow(8., 2., 1.);
        }
        4 => {
            marker(-9.);
            marker(5.);
            line(at(0., 4.), at(0., -8.));
            arrow(0., -8., -1.);
        }
        5 => {
            line(at(-10., 0.), at(0., 0.));
            line(at(0., 0.), at(-3., -4.));
            line(at(0., 0.), at(-3., 4.));
            line(at(5., -8.), at(5., 8.));
            for y in [-8., 8.] {
                line(at(1., y), at(9., y));
            }
        }
        _ => {
            let page = egui::Rect::from_min_max(at(-6., -9.), at(6., 9.));
            p.rect_filled(page, 0., WHITE);
            p.rect_stroke(page, 0., stroke, egui::StrokeKind::Inside);
            if index == 6 {
                p.circle_filled(at(6., 6.), 5., Color32::DARK_GREEN);
                for (a, b) in [((-3., 0.), (3., 0.)), ((0., -3.), (0., 3.))] {
                    p.line_segment(
                        [at(6. + a.0, 6. + a.1), at(6. + b.0, 6. + b.1)],
                        Stroke::new(1_f32, WHITE),
                    );
                }
            } else {
                p.circle(at(-5., -2.), 5., Color32::LIGHT_BLUE, stroke);
                line(at(-1., 2.), at(7., 10.));
            }
        }
    }
    response
}
