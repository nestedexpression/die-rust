//! Native static instruction viewer. The visible page is decoded in its own
//! mapped address space. Nothing from the inspected file is ever executed.
use super::preferences::Preferences;
use super::*;
use egui::{Align2, FontId, Pos2, Rect, Sense, Stroke, pos2};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex};
use widgets::rect;
#[path = "disasm_map.rs"]
mod address;
#[path = "disasm_decode.rs"]
mod decode;
#[path = "disasm_dialogs.rs"]
mod dialogs;
#[path = "disasm_paint.rs"]
mod paint;
use address::{Layout, ViewType};
use decode::{Row, Window};
use dialogs::DialogState;

// XShortcuts::getIconTypeById / getIconTypeByGroupId and the matching
// XOptions asset stems. A menu reserves the same gutter on actions with no
// original glyph (e.g. Start, End, Text, Row, Opcode).
fn viewer_icon(label: &str) -> Option<&'static str> {
    Some(match label {
        "Inspector" => "Inspector",
        "Convertor" => "Convertor",
        "Go to" => "Goto",
        "Offset" => "Offset",
        "Virtual address" | "Address" => "Address",
        "Entry point" => "Entry",
        "Selection" | "Select" => "Select",
        "Find" | "Multisearch" => "Search",
        "String" | "Strings" => "String",
        "Signature" => "Signature",
        "Value" => "Value",
        "Next" => "Next",
        "All" | "Select all" => "All",
        "Copy" => "Copy",
        "Data" => "Data",
        "Dump to file" => "Download",
        "Visualization" => "Image",
        "Bookmarks" => "Bookmark",
        "New" => "Add",
        "List" => "List",
        "Follow in" => "Follow",
        "Disasm" => "Disasm",
        "Memory map" => "MemoryMap",
        "Hex" => "Binary",
        _ => return None,
    })
}

fn viewer_glyph(ui: &Ui, label: &str, response: &egui::Response) {
    if let Some(icon) = viewer_icon(label) {
        let r = response.rect;
        let target = rect(r.left() + 3., r.center().y - 8., 16., 16.);
        widgets::paint_icon(ui, icon, target, response.enabled());
    }
}

pub(super) fn viewer_combo(
    ui: &mut Ui,
    area: Rect,
    id: &str,
    tip: &str,
    label: &str,
    show: impl FnOnce(&mut Ui),
) {
    ui.interact(area, ui.id().with(("viewer-tip", id)), Sense::hover())
        .on_hover_text(tip);
    widgets::combo(ui, area, id, label, show);
}

pub(super) fn viewer_item(ui: &mut Ui, label: &str, shortcut: &str, enabled: bool) -> bool {
    let response = ui.add_enabled(
        enabled,
        egui::Button::new(format!("\u{2003}\u{2002} {label}"))
            .shortcut_text(shortcut)
            .frame(false),
    );
    viewer_glyph(ui, label, &response);
    response.clicked()
}

pub(super) fn viewer_group(ui: &mut Ui, label: &str, show: impl FnOnce(&mut Ui)) {
    let response = ui
        .menu_button(format!("\u{2003}\u{2002} {label}"), |ui| {
            ui.spacing_mut().interact_size.y = 22.;
            ui.spacing_mut().item_spacing.y = 0.;
            show(ui)
        })
        .response;
    viewer_glyph(ui, label, &response);
}

/// Mode choices shared by the read-only instruction and signature panels.
pub(crate) fn mode_choices() -> &'static [(&'static str, &'static str)] {
    address::MODES
}

fn checked_bytes(r: &Report, at: u64, n: usize) -> Result<Vec<u8>, String> {
    let need = r.stamp.len.saturating_sub(at).min(n as u64) as usize;
    if need == 0 {
        return Ok(Vec::new());
    }
    let mut file = r.stamp.checked_file(&r.path)?;
    file.seek(SeekFrom::Start(at)).map_err(|e| e.to_string())?;
    let mut data = vec![0; need];
    file.read_exact(&mut data).map_err(|e| e.to_string())?;
    if model::Stamp::from_path(&r.path)? != r.stamp {
        return Err("File changed. Rescan before viewing the instructions.".into());
    }
    Ok(data)
}
pub(super) fn group(op: &str) -> (&'static str, [u8; 3]) {
    match op.to_ascii_lowercase().as_str() {
        "call" | "callq" | "syscall" => ("call", [140, 0, 176]),
        "ret" | "retq" | "retf" => ("ret", [178, 34, 34]),
        "nop" | "nopl" => ("nop", [150, 150, 150]),
        "push" | "pushq" | "pushw" | "pushl" => ("push", [40, 100, 180]),
        "pop" | "popq" | "popw" | "popl" => ("pop", [40, 100, 180]),
        "jmp" | "jmpq" => ("jmp", [0, 0, 205]),
        "int3" => ("int3", [120, 120, 120]),
        s if s.starts_with('j') || s.starts_with("loop") || s == "cond_jmp" => {
            ("cond_jmp", [30, 140, 30])
        }
        _ => ("Opcode", [0, 0, 160]),
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum Location {
    #[default]
    Address,
    Offset,
    Relative,
    This {
        off: u64,
        address: Option<u64>,
    },
}
fn location(addr: u64, wide: bool, colon: bool) -> String {
    let mut s = if wide {
        format!("{addr:016x}")
    } else {
        format!("{addr:08x}")
    };
    if colon {
        s.insert(s.len() / 2, ':');
    }
    s
}
impl Location {
    fn cycle(&mut self) {
        *self = match self {
            Self::Address => Self::Offset,
            Self::Offset => Self::Relative,
            _ => Self::Address,
        };
    }
    fn title(self) -> &'static str {
        match self {
            Self::Address => "Address",
            Self::Offset => "Offset",
            Self::Relative => "Relative address",
            Self::This { .. } => "",
        }
    }
    fn render(self, row: &Row, map: &Layout, colon: bool) -> String {
        let hex = |n| location(n, map.wide, colon);
        match self {
            Self::Address => row
                .addr
                .map(hex)
                .unwrap_or_else(|| format!("Offset: {}", hex(row.off))),
            Self::Offset => hex(row.off),
            Self::Relative => {
                let name = map
                    .segment(row.off)
                    .map(|s| s.name.as_str())
                    .unwrap_or_default();
                if name.is_empty() {
                    hex(row.off)
                } else {
                    format!("{name}:{}", hex(row.off))
                }
            }
            Self::This { off, address } => {
                let (now, base) = row.addr.zip(address).unwrap_or((row.off, off));
                match now.cmp(&base) {
                    std::cmp::Ordering::Less => format!("$-{:x}", base - now),
                    std::cmp::Ordering::Greater => format!("$+{:x}", now - base),
                    std::cmp::Ordering::Equal => "$ ==>".into(),
                }
            }
        }
    }
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct Position {
    first: u64,
    anchor: u64,
    caret: u64,
}
impl Position {
    fn at(off: u64) -> Self {
        Self {
            first: off,
            anchor: off,
            caret: off,
        }
    }
    fn selection(self) -> (u64, u64) {
        (self.anchor.min(self.caret), self.anchor.max(self.caret))
    }
    fn overlaps(self, row: &Row) -> bool {
        let (lo, hi) = self.selection();
        lo <= row.last() && hi >= row.off
    }
}
#[derive(Clone)]
struct Page {
    identity: (PathBuf, model::Stamp, Duration),
    map: Arc<Layout>,
    mode: &'static str,
    compact: bool,
    analyzed: bool,
    location: Location,
    pos: Position,
    back: Vec<Position>,
    forward: Vec<Position>,
    horizontal: f32,
    cache: Window,
    records: decode::Visible,
    strip: decode::Strip,
    wheel: paint::Wheel,
    painted: paint::PaintCache,
    menu_row: Option<u64>,
    decoded: Option<(u64, usize, &'static str, String, bool)>,
    tools: DialogState,
    error: Option<String>,
    loading_error: Option<String>,
    anchor_row: Option<(u64, u64)>,
    scroll_drag: Option<(bool, f32)>,
}
impl Page {
    fn new(report: &Report, kind: ViewType) -> Result<Self, String> {
        let map = Layout::read(report, kind)?;
        let mode = map.mode.unwrap_or("8086");
        let pos = Position::at(map.entry);
        Ok(Self {
            identity: (report.path.clone(), report.stamp, report.elapsed),
            map: Arc::new(map),
            mode,
            compact: true,
            analyzed: false,
            location: Location::Address,
            pos,
            back: vec![],
            forward: vec![],
            horizontal: 0.,
            cache: Window::default(),
            records: Arc::new(vec![]),
            strip: Default::default(),
            wheel: Default::default(),
            painted: Default::default(),
            menu_row: None,
            decoded: None,
            tools: DialogState::default(),
            error: None,
            loading_error: None,
            anchor_row: None,
            scroll_drag: None,
        })
    }
    fn matches(&self, r: &Report) -> bool {
        self.identity.0 == r.path && self.identity.1 == r.stamp && self.identity.2 == r.elapsed
    }
    fn refresh(&mut self, r: &Report, prefs: &Preferences, count: usize) {
        let first = self.pos.first;
        let current = self
            .decoded
            .as_ref()
            .is_some_and(|(_, _, mode, syntax, upper)| {
                *mode == self.mode
                    && syntax == &prefs.disasm_syntax
                    && *upper == prefs.disasm_uppercase
            });
        if current
            && self
                .decoded
                .as_ref()
                .is_some_and(|k| k.0 == first && k.1 == count)
        {
            return;
        }
        if !current {
            self.strip.clear();
            self.wheel = Default::default();
        }
        self.loading_error = None;
        let source = decode::Source {
            report: r,
            map: &self.map,
            mode: self.mode,
            prefs,
        };
        self.records = match self
            .strip
            .visible(source, &mut self.cache, first, count.min(512 + 1))
        {
            Ok(rows) => rows,
            Err(e) => {
                self.strip.clear();
                self.loading_error = Some(e);
                Arc::new(vec![])
            }
        };
        self.decoded = Some((
            first,
            count,
            self.mode,
            prefs.disasm_syntax.clone(),
            prefs.disasm_uppercase,
        ));
    }
    fn jump(&mut self, off: u64, n: u64) {
        if off >= self.map.len {
            self.error = Some("The location is outside this file.".into());
            return;
        }
        let mut next = Position::at(off);
        next.caret = off
            .saturating_add(n.saturating_sub(1))
            .min(self.map.len - 1);
        if self.pos == next {
            return;
        }
        if self.back.len() >= 256 {
            self.back.remove(0);
        }
        self.back.push(self.pos);
        self.forward.clear();
        self.pos = next;
        self.wheel = Default::default();
        self.error = None;
        self.anchor_row = None;
    }
    fn visit(&mut self, forward: bool) {
        let (from, to) = if forward {
            (&mut self.forward, &mut self.back)
        } else {
            (&mut self.back, &mut self.forward)
        };
        if let Some(target) = from.pop() {
            to.push(self.pos);
            self.pos = target;
            self.wheel = Default::default();
            self.anchor_row = None;
        }
    }
    fn go_to_target(&mut self, addr: u64) {
        if let Some(off) = self.map.offset(addr) {
            self.jump(off, 1);
        } else {
            self.error = Some("The address is not backed by mapped data.".into());
        }
    }
    fn scroll(&mut self, r: &Report, prefs: &Preferences, at: u64) {
        self.wheel = Default::default();
        if at == self.pos.first {
            return;
        }
        if let Some(aligned) = self.strip.align(at, at > self.pos.first) {
            self.pos.first = aligned;
            return;
        }
        match decode::aligned(
            r,
            &mut self.cache,
            &self.map,
            at,
            at > self.pos.first,
            self.mode,
            &prefs.disasm_syntax,
        ) {
            Ok(pos) => self.pos.first = pos,
            Err(e) => self.error = Some(e),
        }
    }
    fn select(&mut self, off: u64, end: u64, extend: bool) {
        if !extend || self.anchor_row.is_none() {
            self.anchor_row = Some((off, end));
        }
        let (a, b) = self.anchor_row.unwrap_or((off, end));
        (self.pos.anchor, self.pos.caret) = if off < a { (b, off) } else { (a, end) };
    }
    fn step(&mut self, r: &Report, prefs: &Preferences, down: bool, extend: bool) {
        let visible = &self.records;
        let maybe = visible
            .iter()
            .position(|row| row.off <= self.pos.caret && row.last() >= self.pos.caret);
        let i = maybe.unwrap_or(0);
        if maybe.is_none()
            && let Some(row) = visible.first()
        {
            self.select(row.off, row.last(), extend);
            return;
        }
        if let Some(row) = if down {
            visible.get(i + 1)
        } else {
            i.checked_sub(1).and_then(|n| visible.get(n))
        } {
            self.select(row.off, row.last(), extend);
            return;
        }
        let target = if down {
            let Some(off) = visible
                .last()
                .map(|row| row.last() + 1)
                .filter(|off| *off < self.map.len)
            else {
                return;
            };
            self.pos.first = visible.get(1).map_or(off, |row| row.off);
            off
        } else {
            if self.pos.first == 0 {
                return;
            }
            self.scroll(r, prefs, self.pos.first - 1);
            self.pos.first
        };
        self.select(target, target, extend);
    }
    fn selection(&self) -> (u64, u64) {
        let (lo, mut hi) = self.pos.selection();
        if lo == hi
            && let Some(row) = self.records.iter().find(|row| row.off == lo)
        {
            hi = row.last();
        }
        (lo, hi - lo + 1)
    }
    fn pick_type(&mut self, r: &Report, kind: ViewType) {
        if kind == self.map.kind {
            return;
        }
        match Page::new(r, kind) {
            Ok(mut page) => {
                page.compact = self.compact;
                *self = page;
            }
            Err(e) => self.error = Some(e),
        }
    }
    fn header(&mut self, ui: &mut Ui, r: &Report, area: Rect) {
        let x = area.left();
        let y = area.top();
        let frame = rect(x + 1., y + 4., area.width() - 1., 30.);
        widgets::border(ui, frame);
        let mut kind = self.map.kind;
        viewer_combo(
            ui,
            rect(x + 4., y + 7., 120., 23.),
            "asm-format",
            "Type",
            &self.map.title,
            |ui| {
                ui.selectable_value(&mut kind, ViewType::Binary, "Binary");
                if r.value["format"]["format"] == "PE"
                    || matches!(r.raw_label.as_str(), "PE32" | "PE64")
                {
                    ui.selectable_value(&mut kind, ViewType::Dos, "MSDOS");
                }
                if r.raw_label != "Binary"
                    && (!items(&r.value["format"]["sections"]).is_empty()
                        || r.value["format"]["bitness"].is_number()
                        || r.raw_label == "MSDOS")
                {
                    ui.selectable_value(&mut kind, ViewType::File, r.selector_label());
                }
            },
        );
        self.pick_type(r, kind);
        let original = self.mode;
        viewer_combo(
            ui,
            rect(x + 130., y + 7., 200., 23.),
            "asm-cpu",
            "Mode",
            address::label(self.mode),
            |ui| {
                if let Some(known) = self.map.mode {
                    ui.selectable_value(&mut self.mode, known, address::label(known));
                } else {
                    for &(key, title) in address::MODES {
                        ui.selectable_value(&mut self.mode, key, title);
                    }
                }
            },
        );
        if original != self.mode {
            self.pos = Position::at(self.map.entry);
            self.back.clear();
            self.forward.clear();
        }
        let nav = |ui: &mut Ui, dx: f32, icon: &str, tip: &str, enabled: bool| {
            let place = rect(x + dx, y + 7., 22., 23.);
            widgets::icon_button(ui, place, icon, "", enabled)
                .on_hover_text(tip)
                .clicked()
        };
        if nav(
            ui,
            336.,
            "Backward",
            "Previous visited",
            !self.back.is_empty(),
        ) {
            self.visit(false);
        }
        if nav(
            ui,
            364.,
            "Forward",
            "Next visited",
            !self.forward.is_empty(),
        ) {
            self.visit(true);
        }
        viewer_combo(
            ui,
            rect(x + 392., y + 7., 120., 23.),
            "asm-view",
            "View",
            if self.compact { "Compact" } else { "Full" },
            |ui| {
                ui.selectable_value(&mut self.compact, true, "Compact");
                ui.selectable_value(&mut self.compact, false, "Full");
            },
        );
        // The native Analyzed method uses an existing analysis database. With
        // no such database the pinned viewer falls through to ordinary decode.
        viewer_combo(
            ui,
            rect(x, y + 40., 120., 23.),
            "asm-method",
            "Method",
            if self.analyzed { "Analyzed" } else { "" },
            |ui| {
                ui.selectable_value(&mut self.analyzed, false, "");
                ui.selectable_value(&mut self.analyzed, true, "Analyzed");
            },
        );
        if let Some(error) = self.error.clone() {
            let place = rect(x + 126., y + 40., (area.width() - 126.).max(1.), 23.);
            widgets::inside(ui, place, "disasm-error", |ui| {
                if ui
                    .add(
                        egui::Label::new(RichText::new(&error).color(Color32::DARK_RED))
                            .truncate()
                            .sense(Sense::click()),
                    )
                    .on_hover_text(&error)
                    .clicked()
                {
                    self.error = None;
                }
            });
        } else if self.tools.busy() {
            widgets::inside(
                ui,
                rect(x + 126., y + 40., 130., 23.),
                "asm-progress",
                |ui| {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Searching...");
                    });
                },
            );
        }
    }
}
/// One-shot, local follow request from a read-only inspector. Bind the
/// offset to a particular snapshot, not merely a path reused after a rescan.
pub(super) fn request_offset(ctx: &egui::Context, report: &Report, offset: u64) {
    if offset < report.stamp.len {
        let request = (report.path.clone(), report.stamp, report.elapsed, offset);
        ctx.data_mut(|d| d.insert_temp(egui::Id::new("disasm-follow-offset"), Some(request)));
    }
}

pub(super) fn draw(ui: &mut Ui, report: &Report, prefs: &Preferences) -> Option<Action> {
    // One retained page per viewport. Switching reports drops its bytes and
    // pending result receiver instead of accumulating every previously opened file.
    let id = ui.id().with("disassembly-page");
    let stored = ui.data_mut(|d| d.remove_temp::<Option<Page>>(id)).flatten();
    let mut page = match stored.filter(|p| p.matches(report)) {
        Some(p) => p,
        None => match Page::new(report, ViewType::File) {
            Ok(p) => p,
            Err(e) => {
                ui.colored_label(Color32::DARK_RED, e);
                return None;
            }
        },
    };
    let request = ui
        .data_mut(|d| {
            d.remove_temp::<Option<(PathBuf, model::Stamp, Duration, u64)>>(egui::Id::new(
                "disasm-follow-offset",
            ))
        })
        .flatten();
    if let Some((path, stamp, elapsed, off)) = request
        && path == report.path
        && stamp == report.stamp
        && elapsed == report.elapsed
        && off < page.map.len
    {
        page.jump(off, 1);
    }
    let area = ui.available_rect_before_wrap();
    page.poll_search(ui.ctx());
    let mut action = None;
    if area.width() > 60. && area.height() > 95. {
        widgets::inside(ui, area, "disasm-control", |ui| {
            if page.tools.popup.is_some() {
                ui.disable();
            }
            page.header(ui, report, area);
            let table = Rect::from_min_max(pos2(area.left(), area.top() + 69.), area.max);
            action = page.table(ui, report, prefs, table);
        });
    }
    page.popup(ui.ctx(), report, prefs);
    ui.data_mut(|d| d.insert_temp(id, Some(page)));
    ui.advance_cursor_after_rect(area);
    action
}
#[cfg(test)]
#[path = "disasm_tests.rs"]
mod tests;
