//! Structured PE memory map / XMemoryMapWidget 85f418ca. Preserve file
//! coordinates separately from a VA/RVA: zero and "no backing byte" differ.
//! The table and the read-only preview share one checked selection.
use super::*;
use crate::app::strings::surface::{edit, scrollbar, table_header};
use widgets::{HIGHLIGHT, TEXT, WINDOW, inside, rect, text};

const BAR: f32 = 14.;
const ROW: f32 = 19.;
const HEADER: f32 = 48.;
const COLUMNS: [(&str, f32); 4] = [
    ("Offset", -88.),
    ("Address", -88.),
    ("Size", -88.),
    ("Name", 0.),
];
const AXES: [&str; 3] = ["File offset", "Virtual address", "Relative virtual address"];

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    #[default]
    Pe,
    Binary,
    Dos,
}
#[derive(Default)]
pub(super) struct Surface {
    kind: Format,
    initialized: bool,
    show_all: bool,
    digits: usize,
    base: u64,
    regions: Vec<InspectorRegion>,
    rows: Vec<TableRow>,
    source: Vec<usize>,
    axis: usize,
    values: [String; 3],
    selection: Option<Extent>,
    seek: bool,
    preview_base: u64,
    grid: DataGrid,
    focused: bool,
    column: usize,
    split: f32,
    widths: [f32; 3],
    top: usize,
    left: usize,
    drag: Option<(bool, f32)>,
    pub(super) find: Option<u64>,
    pub(super) revision: usize,
}
impl Surface {
    fn changed(&mut self, ui: &Ui) {
        self.revision = self.revision.wrapping_add(1);
        ui.ctx().request_repaint();
    }
    fn hex(&self, n: Option<u64>) -> String {
        let digits = self.digits;
        n.map_or_else(String::new, |v| format!("{v:0digits$x}"))
    }
    fn value(&self, index: usize) -> Option<u64> {
        let s = self.values[index].trim();
        u64::from_str_radix(s.trim_start_matches("0x").trim_start_matches("0X"), 16).ok()
    }
    fn dos(book: &StructureBook, total: usize) -> Vec<InspectorRegion> {
        let number = |key: &str| {
            book.find(Dialog::Metadata("IMAGE_DOS_HEADER"))
                .and_then(|d| d.fields.iter().find(|f| f.name == key))
                .and_then(|f| usize::from_str_radix(&f.value, 16).ok())
                .unwrap_or_default()
        };
        let pages = number("e_cp");
        let tail = number("e_cblp");
        let declared = if pages > 0 && tail <= 512 {
            (pages - 1) * 512 + if tail == 0 { 512 } else { tail }
        } else {
            0
        };
        let end = if declared > 0 {
            declared.min(total)
        } else {
            total
        };
        let head = (number("e_cparhdr") * 16).min(end);
        let mut rows = vec![InspectorRegion {
            title: "MSDOS Header".into(),
            file: Some(0),
            address: None,
            len: head,
        }];
        if head < end {
            rows.push(InspectorRegion {
                title: String::new(),
                file: Some(head),
                address: Some(0x10000000),
                len: end - head,
            });
        }
        if end < total {
            rows.push(InspectorRegion {
                title: "Overlay".into(),
                file: Some(end),
                address: None,
                len: total - end,
            });
        }
        rows
    }
    fn reset(&mut self, book: &StructureBook, total: usize) {
        let at = self
            .value(0)
            .filter(|v| *v < total as u64)
            .unwrap_or_default();
        if !self.initialized {
            self.show_all = true;
            self.initialized = true;
        }
        (self.base, self.regions) = match self.kind {
            Format::Pe => (book.base, book.regions.clone()),
            Format::Dos => (0x10000000, Self::dos(book, total)),
            Format::Binary => (
                0,
                vec![InspectorRegion {
                    title: "Data".into(),
                    file: Some(0),
                    address: Some(0),
                    len: total,
                }],
            ),
        };
        // XBinary::getWidthModeFromMemoryMap takes the *exclusive*
        // image end, not the last file-backed address or machine width.
        let declared_end = (self.kind == Format::Pe)
            .then(|| book.find(Dialog::Metadata("IMAGE_OPTIONAL_HEADER")))
            .flatten()
            .and_then(|d| d.fields.iter().find(|f| f.name == "SizeOfImage"))
            .and_then(|f| u64::from_str_radix(&f.value, 16).ok())
            .map(|n| {
                if n == 0 || self.base == u64::MAX {
                    0
                } else {
                    self.base.saturating_add(n)
                }
            });
        let largest = declared_end
            .unwrap_or_else(|| {
                self.regions
                    .iter()
                    .filter_map(|r| r.address.map(|v| v.saturating_add(r.len as u64)))
                    .max()
                    .unwrap_or_default()
            })
            .max(total as u64);
        self.digits = match largest {
            0..=0xfe => 2,
            0xff..=0xfffe => 4,
            0xffff..=0xffff_fffe => 8,
            _ => 16,
        };
        self.widths = match self.digits {
            16 => [132.; 3],
            8 => [88.; 3],
            _ => [74., 82., 66.],
        };
        self.source.clear();
        self.rows.clear();
        for (i, r) in self.regions.iter().enumerate() {
            if !self.show_all && r.file.is_none() {
                continue;
            }
            self.source.push(i);
            self.rows.push(TableRow {
                offset: r.file,
                size: r.len,
                cells: vec![
                    self.hex(r.file.map(|v| v as u64)),
                    self.hex(r.address),
                    self.hex(Some(r.len as u64)),
                    r.title.clone(),
                ],
            });
        }
        self.grid = DataGrid {
            filters: vec![String::new(); 4],
            ..Default::default()
        };
        self.grid.filter(&self.rows);
        self.axis = 0;
        self.top = 0;
        self.left = 0;
        self.focused = false;
        self.locate(0, at, total);
        if at != 0 && self.selection.is_none() {
            self.locate(0, 0, total);
        }
    }
    /// Independent reverse lookup of both physical and virtual regions. An
    /// address in a virtual row still has an RVA, but never a file offset.
    fn locate(&mut self, axis: usize, value: u64, total: usize) {
        let va = match axis {
            1 => Some(value),
            2 => self.base.checked_add(value),
            _ => None,
        };
        let found = self.regions.iter().enumerate().find_map(|(id, r)| {
            let d = if axis == 0 {
                value.checked_sub(r.file? as u64)?
            } else {
                va?.checked_sub(r.address?)?
            };
            (d < r.len as u64).then_some((id, d))
        });
        let (off, addr) = if let Some((id, d)) = found {
            let r = &self.regions[id];
            (
                r.file
                    .and_then(|v| v.checked_add(d as usize))
                    .filter(|&v| v < total),
                r.address.and_then(|v| v.checked_add(d)),
            )
        } else {
            (None, va)
        };
        self.values = [
            self.hex(off.map(|v| v as u64)),
            self.hex(addr),
            self.hex(addr.and_then(|v| v.checked_sub(self.base))),
        ];
        self.values[axis] = self.hex(Some(value));
        self.grid.selected = found.and_then(|(id, _)| self.source.iter().position(|&s| s == id));
        self.selection = off.map(|at| Extent { at, len: 1 });
        self.seek = true;
        self.column = 0;
    }
    fn select(&mut self, index: usize, total: usize, column: usize) {
        let Some(r) = self.source.get(index).and_then(|&id| self.regions.get(id)) else {
            return;
        };
        self.values = [
            self.hex(r.file.map(|v| v as u64)),
            self.hex(r.address),
            self.hex(r.address.and_then(|v| v.checked_sub(self.base))),
        ];
        self.selection = r.file.and_then(|at| Extent::new(at, r.len.max(1), total));
        self.grid.selected = Some(index);
        self.column = column;
        self.focused = true;
        self.seek = true;
    }
    fn address_field(&mut self, ui: &mut Ui, area: Rect, i: usize, total: usize) {
        let enabled = self.axis == i;
        let bold = self.value(i).is_some_and(|v| v != 0);
        if !enabled {
            widgets::field(ui, area, &self.values[i], bold);
            return;
        }
        let id = ui.make_persistent_id(("map-field", i));
        let focused = ui.memory(|m| m.has_focus(id));
        widgets::edit_frame(ui, area, focused);
        let inner = area.shrink2(vec2(3., 1.));
        let response = ui.put(
            inner,
            egui::TextEdit::singleline(&mut self.values[i])
                .id(id)
                .frame(false)
                .margin(egui::Margin::ZERO)
                .font(widgets::controls(ui))
                .horizontal_align(egui::Align::Center)
                .vertical_align(egui::Align::Center)
                .char_limit(self.digits + 2)
                .desired_width(inner.width())
                .min_size(inner.size()),
        );
        if response.changed() {
            let mut s = std::mem::take(&mut self.values[i]);
            if s.starts_with("0x") || s.starts_with("0X") {
                s.drain(..2);
            }
            s.retain(|c| c.is_ascii_hexdigit());
            s.truncate(self.digits);
            self.locate(i, u64::from_str_radix(&s, 16).unwrap_or(0), total);
            self.values[i] = s;
            self.changed(ui);
        }
        if response.gained_focus() {
            self.focused = false;
            self.changed(ui);
        }
        if response.lost_focus() {
            self.values[i] = self.hex(self.value(i));
            self.changed(ui);
        }
        if !response.has_focus() {
            let p = ui.painter().with_clip_rect(inner.intersect(ui.clip_rect()));
            p.rect_filled(area.shrink2(vec2(1., 2.)), 0, Color32::WHITE);
            let font = if bold
                && ui.fonts(|f| {
                    f.families()
                        .contains(&egui::FontFamily::Name("qt-bold".into()))
                }) {
                FontId::new(12., egui::FontFamily::Name("qt-bold".into()))
            } else {
                widgets::controls(ui)
            };
            text(
                &p,
                area.center() - vec2(0.5, 0.),
                Align2::CENTER_CENTER,
                &self.values[i],
                font,
                TEXT,
                Color32::WHITE,
            );
        }
    }
    fn exports(&self, total: usize) -> Vec<(usize, usize, String)> {
        self.grid
            .order
            .iter()
            .filter_map(|&id| {
                let row = self.rows.get(id)?;
                let span = Extent::new(row.offset?, row.size, total)?;
                (span.len > 0).then(|| (span.at, span.len, row.cells[3].clone()))
            })
            .collect()
    }
    fn paint_table(&mut self, ui: &mut Ui, area: Rect, total: usize) -> Option<(Extent, String)> {
        if area.width() < 16. || area.height() < 60. {
            return None;
        }
        let font = FontId::monospace(13.);
        let white = Color32::WHITE;
        let edge = Color32::from_gray(185);
        let grid = Color32::from_gray(200);
        let p = ui.painter().clone();
        p.rect(
            area,
            0,
            white,
            Stroke::new(1.0_f32, edge),
            egui::StrokeKind::Inside,
        );
        let mut view = area.shrink(1.);
        let mut widths = [self.widths[0], self.widths[1], self.widths[2], 28.];
        let required = widths.iter().sum::<f32>();
        let (mut h, mut v) = (false, false);
        for _ in 0..2 {
            h = required > view.width() - if v { BAR } else { 0. };
            v = self.grid.order.len() as f32 * ROW
                > view.height() - HEADER - if h { BAR } else { 0. };
        }
        if v {
            view.max.x -= BAR;
        }
        if h {
            view.max.y -= BAR;
        }
        let body = Rect::from_min_max(view.min + vec2(0., HEADER), view.max);
        let page = (body.height() / ROW).floor().max(1.) as usize;
        widths[3] += (view.width() - required).max(0.);
        let mut room = view.width();
        let columns = widths
            .iter()
            .rev()
            .take_while(|&&w| {
                room -= w;
                room >= 0.
            })
            .count()
            .max(1);
        let max_left = 4 - columns;
        let max_top = self.grid.order.len().saturating_sub(page);
        let before = (self.left, self.top, self.widths);
        if ui.rect_contains_pointer(view) && !ui.memory(|m| m.any_popup_open()) {
            let delta = ui.input(|i| i.raw_scroll_delta);
            let steps = ((delta.y.abs() / 40.).round().max(1.) as usize).saturating_mul(3);
            if delta.y >= 0.1 {
                self.top = self.top.saturating_sub(steps);
            }
            if delta.y <= -0.1 {
                self.top = self.top.saturating_add(steps);
            }
            if delta.x >= 0.1 {
                self.left = self.left.saturating_sub(1);
            }
            if delta.x <= -0.1 {
                self.left = self.left.saturating_add(1);
            }
        }
        self.left = self.left.min(max_left);
        self.top = self.top.min(max_top);
        if h {
            scrollbar(
                ui,
                rect(view.left(), view.bottom(), view.width(), BAR),
                false,
                &mut self.left,
                4,
                columns,
                &mut self.drag,
            );
        }
        if v {
            scrollbar(
                ui,
                rect(view.right(), view.top(), BAR, view.height()),
                true,
                &mut self.top,
                self.grid.order.len(),
                page,
                &mut self.drag,
            );
        }
        let overflow = (required - view.width()).max(0.);
        let origin = view.left()
            - if self.left == max_left {
                overflow
            } else {
                widths[..self.left].iter().sum::<f32>().min(overflow)
            };
        let top = rect(view.left(), view.top(), view.width(), HEADER);
        p.rect_filled(top, 0, WINDOW);
        let focus = ui.make_persistent_id("pe-grid-focus");
        let target = ui.interact(area, focus, Sense::focusable_noninteractive());
        // A native QTableView keeps its selection active after the
        // mouse is released. egui may move widget focus from the table
        // proxy to the individual row for a frame. Only leave the table
        // when a control elsewhere is actually activated.
        let outside = ui.input(|input| {
            input.pointer.any_pressed()
                && input
                    .pointer
                    .interact_pos()
                    .is_none_or(|p| !body.contains(p))
        });
        if self.focused && (outside || ui.input(|i| i.key_pressed(Key::Tab))) {
            self.focused = false;
            self.changed(ui);
        }
        let focused = self.focused;
        inside(ui, top, "map-header", |ui| {
            ui.set_clip_rect(top.intersect(ui.clip_rect()));
            let mut x = origin;
            for (i, &w) in widths.iter().enumerate() {
                let cell = rect(x, view.top(), w, 20.);
                if cell.intersects(top) {
                    let sort = match self.grid.sort {
                        Some((k, rev)) if k == i => Some(!rev),
                        None if i == 0 => Some(false),
                        _ => None,
                    };
                    let title = COLUMNS[i].0;
                    let head =
                        widgets::elide(ui, title, &font, w - if sort.is_some() { 19. } else { 4. });
                    if table_header(ui, cell, i, &head, i < 3, i == 3, sort, &font).clicked() {
                        self.grid.sort = Some((i, self.grid.sort == Some((i, false))));
                        self.grid.dirty = true;
                        self.focused = true;
                        target.request_focus();
                    }
                    let e = rect(x, view.top() + 22., w - 2., 24.);
                    let hint = format!("Filter {title}");
                    let shown = widgets::elide(ui, &hint, &font, e.width() - 8.);
                    if edit(
                        ui,
                        e,
                        &hint,
                        &mut self.grid.filters[i],
                        &shown,
                        true,
                        font.clone(),
                        512,
                        false,
                    )
                    .changed()
                    {
                        self.grid.dirty = true;
                    }
                    if i < 3 {
                        let grip = ui
                            .interact(
                                rect(cell.right() - 3., cell.top(), 6., 20.).intersect(top),
                                ui.make_persistent_id(("width", i)),
                                Sense::click_and_drag(),
                            )
                            .on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
                        if grip.dragged() {
                            self.widths[i] = (self.widths[i] + grip.drag_delta().x)
                                .round()
                                .clamp(28., 1600.);
                        }
                        if grip.double_clicked() {
                            let widest = self
                                .rows
                                .iter()
                                .map(|r| r.cells[i].len())
                                .max()
                                .unwrap_or_default();
                            self.widths[i] = (widgets::text_width(ui, title, &font) + 18.)
                                .max(widest as f32 * 8. + 8.)
                                .max(28.);
                        }
                    }
                }
                x += w;
            }
        });
        if self.grid.dirty {
            self.grid.filter(&self.rows);
            self.top = 0;
            self.changed(ui);
        }
        if before != (self.left, self.top, self.widths) {
            self.changed(ui);
        }
        if focused && !self.grid.order.is_empty() && !ui.memory(|m| m.any_popup_open()) {
            let at = self
                .grid
                .order
                .iter()
                .position(|&i| Some(i) == self.grid.selected)
                .unwrap_or_default();
            let next = ui.input(|i| {
                if i.key_pressed(Key::ArrowDown) {
                    Some(at + 1)
                } else if i.key_pressed(Key::ArrowUp) {
                    Some(at.saturating_sub(1))
                } else if i.key_pressed(Key::PageDown) {
                    Some(at + page)
                } else if i.key_pressed(Key::PageUp) {
                    Some(at.saturating_sub(page))
                } else if i.key_pressed(Key::Home) {
                    Some(0)
                } else if i.key_pressed(Key::End) {
                    Some(self.grid.order.len() - 1)
                } else {
                    None
                }
            });
            if let Some(pos) = next {
                let pos = pos.min(self.grid.order.len() - 1);
                self.top = self.top.min(pos).max((pos + 1).saturating_sub(page));
                self.select(self.grid.order[pos], total, self.column);
                self.changed(ui);
            }
            if ui.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy)))
                && let Some(index) = self.grid.selected
            {
                ui.ctx().copy_text(self.rows[index].cells.join("\t"));
            }
        }
        if !body.is_positive() {
            return None;
        }
        let clip = body.intersect(ui.clip_rect());
        let paint = p.with_clip_rect(clip);
        let mut dump = None;
        let limit = self.grid.order.len().min(self.top.saturating_add(page + 1));
        for n in self.top..limit {
            let index = self.grid.order[n];
            let y = body.top() + (n - self.top) as f32 * ROW;
            let row = rect(body.left(), y, body.width(), ROW);
            let hit = row.intersect(clip);
            if !hit.is_positive() {
                break;
            }
            let response = ui.interact(
                hit,
                ui.make_persistent_id(("map-row", index)),
                Sense::click(),
            );
            if response.clicked() || response.double_clicked() || response.secondary_clicked() {
                let mut x = response.interact_pointer_pos().unwrap_or(hit.center()).x - origin;
                let col = widths
                    .iter()
                    .position(|&w| {
                        x -= w;
                        x < 0.
                    })
                    .unwrap_or(3);
                self.select(index, total, col);
                target.request_focus();
                self.changed(ui);
            }
            let record = &self.rows[index];
            let selected = self.grid.selected == Some(index);
            let active = selected && self.focused;
            let ink = if active {
                white
            } else if !selected && record.offset.is_none() {
                Color32::from_gray(120)
            } else {
                TEXT
            };
            let fill = if active {
                HIGHLIGHT
            } else if selected {
                WINDOW
            } else if response.hovered() {
                Color32::from_rgb(225, 240, 255)
            } else {
                white
            };
            if fill != white {
                paint.rect_filled(row, 0, fill);
            }
            let mut x = origin;
            for (i, &w) in widths.iter().enumerate() {
                let cell = rect(x, y, w - 1., ROW - 1.);
                if cell.intersects(clip) {
                    if active && i == self.column {
                        tree_highlight(&paint, cell);
                    }
                    let label = &record.cells[i];
                    let display = widgets::elide(ui, label, &font, w - 7.);
                    let (at, align) = if i < 3 {
                        (cell.right_center() - vec2(3., 0.), Align2::RIGHT_CENTER)
                    } else {
                        (cell.left_center() + vec2(3., 0.), Align2::LEFT_CENTER)
                    };
                    text(
                        &paint.with_clip_rect(cell.intersect(clip)),
                        at,
                        align,
                        &display,
                        font.clone(),
                        ink,
                        fill,
                    );
                    if display != *label && ui.rect_contains_pointer(cell) {
                        response.clone().on_hover_text(label);
                    }
                }
                paint.rect_filled(rect(x + w - 1., y, 1., ROW), 0, grid);
                x += w;
            }
            paint.rect_filled(
                rect(row.left(), row.bottom() - 1., row.width(), 1.),
                0,
                grid,
            );
            response.context_menu(|ui| {
                let valid = record
                    .offset
                    .and_then(|at| Extent::new(at, record.size, total));
                if bp_map::table_menu(
                    ui,
                    &COLUMNS,
                    record,
                    valid.is_some() && record.size > 0,
                    false,
                )
                .0
                {
                    dump = valid.map(|s| (s, record.cells[3].clone()));
                }
            });
        }
        dump
    }
    pub(super) fn draw(
        &mut self,
        ui: &mut Ui,
        r: &Report,
        book: &StructureBook,
    ) -> Result<(), String> {
        let total = r.stamp.len as usize;
        let pane = ui.available_rect_before_wrap();
        if pane.width() < 240. || pane.height() < 145. {
            return Ok(());
        }
        if !self.initialized {
            self.reset(book, total);
            self.changed(ui);
        }
        let x = pane.left();
        let y = pane.top();
        let choice = self.kind;
        let label = match self.kind {
            Format::Pe => r.selector_label(),
            Format::Dos => "MSDOS",
            Format::Binary => "Binary",
        };
        widgets::combo(ui, rect(x, y, 120., 23.), "map-type", label, |ui| {
            for (kind, title) in [
                (Format::Binary, "Binary"),
                (Format::Dos, "MSDOS"),
                (Format::Pe, r.selector_label()),
            ] {
                if ui.selectable_value(&mut self.kind, kind, title).clicked() {
                    ui.close_menu();
                }
            }
        });
        let kind = match self.kind {
            Format::Pe => "Sections",
            Format::Dos => "Segments",
            Format::Binary => "Regions",
        };
        widgets::combo(ui, rect(x + 126., y, 120., 23.), "map-mode", kind, |ui| {
            if ui.selectable_label(true, kind).clicked() {
                ui.close_menu();
            }
        });
        let change = widgets::checkbox(
            ui,
            rect(x + 252., y, 66., 23.),
            "Show all",
            &mut self.show_all,
        )
        .on_hover_text("Show all")
        .changed();
        let [reload, dump_all, save] = bp_map::map_toolbar(ui, pane, total > 0);
        if change || reload || choice != self.kind {
            self.reset(book, total);
            self.changed(ui);
        }
        let before = self.split;
        let (controls, table, preview) = bp_map::map_layout(ui, pane, &mut self.split);
        if before != self.split {
            self.changed(ui);
        }
        for (i, key) in AXES.iter().enumerate() {
            let at = controls.top() + i as f32 * 29.;
            if bp_map::radio(ui, rect(x, at, 145., 23.), key, self.axis == i) && self.axis != i {
                self.axis = i;
                self.focused = false;
                let previous = self.value(i);
                self.locate(i, previous.unwrap_or_default(), total);
                if previous.is_none() {
                    // Switching to a blank offset keeps the edit blank;
                    // Qt uses the validator's zero value for the preview.
                    self.values[i].clear();
                }
                self.changed(ui);
            }
            let field = rect(x + 151., at, (controls.width() - 179.).max(40.), 23.);
            inside(ui, field, key, |ui| self.address_field(ui, field, i, total));
            if bp_map::find_button(ui, rect(controls.right() - 22., at, 22., 22.), true) {
                self.find = Some(self.value(i).unwrap_or_default());
                self.changed(ui);
            }
        }
        let info = match self.kind {
            Format::Pe => ["Mode", "Endianness", "Architecture"].map(|k| r.header_field(k, false)),
            Format::Dos => ["16-bit", "LE", "8086"],
            Format::Binary => ["Unknown", "Unknown", "NOEXEC"],
        };
        bp_map::map_info(ui, controls, info);
        let dump = inside(ui, table, "pe-map-table", |ui| {
            self.paint_table(ui, table, total)
        });
        if save {
            save_new(
                r,
                "Memory map",
                "txt",
                self.grid.export(&COLUMNS, &self.rows).as_bytes(),
            )?;
        }
        if let Some((span, label)) = dump {
            bp_map::dump_one(r, span.at, span.len, &label)?;
        }
        if dump_all {
            bp_map::dump_all(r, &self.exports(total))?;
        }
        if preview.is_positive() {
            if let Some(span) = self.selection {
                let seek = std::mem::take(&mut self.seek);
                if seek {
                    self.preview_base = span.at as u64;
                }
                let base = self.preview_base;
                let selection = seek.then_some((span.at as u64, span.len as u64));
                let (_, (off, size)) = inside(ui, preview, "pe-map-preview", |ui| {
                    ui.set_clip_rect(preview.intersect(ui.clip_rect()));
                    binary_hex_control(ui, r, base, r.stamp.len.saturating_sub(base), selection)
                });
                if !seek
                    && size != 0
                    && off < r.stamp.len
                    && (off != span.at as u64 || size != span.len as u64)
                {
                    self.locate(0, off, total);
                    self.selection = Extent::new(off as usize, size as usize, total);
                    self.seek = false;
                    self.focused = false;
                    self.changed(ui);
                }
            } else {
                let fill = Color32::from_gray(237);
                let shade = Color32::from_gray(120);
                ui.painter().rect_filled(preview, 0, fill);
                text(
                    ui.painter(),
                    preview.center(),
                    Align2::CENTER_CENTER,
                    "No file data at this location",
                    widgets::controls(ui),
                    shade,
                    fill,
                );
            }
        }
        ui.advance_cursor_after_rect(pane);
        Ok(())
    }
}

#[cfg(test)]
#[path = "original_structure_map_tests.rs"]
mod tests;
