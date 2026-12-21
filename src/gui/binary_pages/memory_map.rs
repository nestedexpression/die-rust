// Flat-file memory map. Structured formats use their own address model.
use super::*;

include!("memory_map_dump.rs");
include!("memory_map_actions.rs");

#[derive(Default)]
pub(super) struct MapView {
    split: f32,
    left: usize,
    drag: Option<(bool, f32)>,
    widths: [f32; 4],
    base: u64,
    count: u64,
    initialized: bool,
    dump: bool,
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    revision: u64,
}

const BP_MAP: &[(&str, f32)] = &[
    ("Offset", -74.),
    ("Address", -82.),
    ("Size", -66.),
    ("Name", 0.),
];

/// Toolbar is 23 points, with a six-point gutter. The vertical splitter
/// acts on the whole page, not just the portion below the toolbar.
fn map_rects(pane: Rect, fraction: f32) -> (Rect, Rect, Rect) {
    let edge = (pane.height() - 4.).max(1.);
    let split = (edge * fraction)
        .round()
        .clamp(168_f32.min(edge), (edge - 87.).max(168.).min(edge));
    let left = ((pane.width() - 6.) / 2.)
        .round()
        .max(303.)
        .min((pane.width() - 44.).max(1.));
    let controls = Rect::from_min_size(pane.min + vec2(0., 29.), vec2(left, (split - 29.).max(1.)));
    let table = Rect::from_min_max(
        controls.right_top() + vec2(6., 0.),
        pos2(pane.right(), controls.bottom()),
    );
    let group = Rect::from_min_max(pane.min + vec2(0., split + 5.), pane.max);
    (controls, table, group)
}

pub(super) fn map_layout(ui: &mut Ui, pane: Rect, fraction: &mut f32) -> (Rect, Rect, Rect) {
    if *fraction <= 0. {
        *fraction = 0.6475;
    }
    let (_, table, _) = map_rects(pane, *fraction);
    let handle = Rect::from_min_size(pos2(pane.left(), table.bottom()), vec2(pane.width(), 4.));
    let r = ui
        .interact(
            handle,
            ui.make_persistent_id("memory-map-split"),
            Sense::drag(),
        )
        .on_hover_cursor(egui::CursorIcon::ResizeVertical);
    if r.dragged()
        && let Some(p) = r.interact_pointer_pos()
    {
        *fraction = ((p.y - pane.top() - 2.) / (pane.height() - 4.).max(1.)).clamp(0.05, 0.95);
    }
    let (controls, table, group) = map_rects(pane, *fraction);
    for shift in (-7..=7).step_by(2) {
        let p = pos2(pane.center().x.floor() + shift as f32, table.bottom() + 1.);
        ui.painter()
            .rect_filled(Rect::from_min_size(p, vec2(1., 1.)), 0, widgets::EDGE);
    }
    if group.height() > 25. {
        widgets::text(
            ui.painter(),
            group.left_top(),
            Align2::LEFT_TOP,
            "Hex",
            widgets::controls(ui),
            widgets::TEXT,
            widgets::WINDOW,
        );
        widgets::border(ui, Rect::from_min_max(group.min + vec2(1., 18.), group.max));
    }
    let preview = Rect::from_min_max(group.min + vec2(3., 20.), group.max - vec2(3., 3.));
    (controls, table, preview)
}

pub(super) fn radio(ui: &mut Ui, rect: Rect, caption: &str, checked: bool) -> bool {
    let hit = ui.interact(
        rect,
        ui.make_persistent_id(("memory-map-axis", caption)),
        Sense::click(),
    );
    hit.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::RadioButton,
            ui.is_enabled(),
            checked,
            caption,
        )
    });
    let center = rect.left_center() + vec2(7., -0.5);
    let p = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    let edge = if hit.hovered() || hit.has_focus() {
        widgets::HIGHLIGHT
    } else {
        Color32::from_gray(171)
    };
    p.circle(center, 6.45, Color32::WHITE, Stroke::new(1.0_f32, edge));
    if checked {
        p.circle_filled(center, 3.15, Color32::from_gray(55));
    }
    widgets::text(
        &p,
        rect.left_center() + vec2(20., 0.),
        Align2::LEFT_CENTER,
        caption,
        widgets::controls(ui),
        widgets::TEXT,
        widgets::WINDOW,
    );
    hit.clicked()
}

pub(super) fn map_info(ui: &mut Ui, controls: Rect, values: [&str; 3]) {
    let unit = (controls.width() + 6.) / 3.;
    for (i, label) in ["Mode", "Endianness", "Architecture"].iter().enumerate() {
        let x = (unit * i as f32).round();
        let stop = (unit * (i + 1) as f32).round() - 6.;
        let block =
            Rect::from_min_max(controls.min + vec2(x, 89.), controls.min + vec2(stop, 138.));
        if block.width() < 15. {
            continue;
        }
        widgets::border(ui, Rect::from_min_max(block.min + vec2(1., 17.), block.max));
        widgets::text(
            ui.painter(),
            pos2(block.center().x.floor(), block.top() + 7.5),
            Align2::CENTER_CENTER,
            label,
            widgets::controls(ui),
            widgets::TEXT,
            widgets::WINDOW,
        );
        let field = Rect::from_min_size(block.min + vec2(5., 21.), vec2(block.width() - 10., 23.));
        widgets::field(ui, field, values[i], false);
    }
}

pub(super) fn width_for(length: u64) -> usize {
    if length < 0xff {
        2
    } else if length < 0xffff {
        4
    } else if length < u32::MAX as u64 {
        8
    } else {
        16
    }
}

fn display_at(address: u64, digits: usize) -> String {
    format!("{address:0digits$x}")
}

pub(super) fn parse_at(text: &str) -> Option<u64> {
    let v = text.trim();
    let v = v
        .strip_prefix("0x")
        .or_else(|| v.strip_prefix("0X"))
        .unwrap_or(v);
    let s = v.replace(':', "");
    if s.len() > 16 {
        return None;
    }
    u64::from_str_radix(&s, 16).ok()
}

fn address_edit(
    ui: &mut Ui,
    area: Rect,
    id: &str,
    value: &mut String,
    nonzero: bool,
    digits: usize,
) -> bool {
    widgets::inside(ui, area, id, |ui| {
        let focus = ui.make_persistent_id("address");
        let text = area.shrink2(vec2(3., 1.));
        let active = ui.memory(|m| m.has_focus(focus));
        widgets::edit_frame(ui, area, active);
        let hit = ui.put(
            text,
            egui::TextEdit::singleline(value)
                .id(focus)
                .frame(false)
                .margin(egui::Margin::ZERO)
                .font(widgets::controls(ui))
                .char_limit(digits + 5)
                .horizontal_align(egui::Align::Center)
                .vertical_align(egui::Align::Center)
                .desired_width(text.width())
                .min_size(text.size()),
        );
        if !hit.has_focus() {
            // The text box itself owns focus, including double-click selection.
            // Avoid adding a second, read-only copy-on-double-click widget.
            let font = if nonzero
                && ui.fonts(|f| {
                    f.families()
                        .contains(&egui::FontFamily::Name("qt-bold".into()))
                }) {
                FontId::new(12., egui::FontFamily::Name("qt-bold".into()))
            } else {
                widgets::controls(ui)
            };
            widgets::edit_frame(ui, area, false);
            widgets::text(
                &ui.painter().with_clip_rect(text.intersect(ui.clip_rect())),
                area.center() - vec2(0.5, 0.),
                Align2::CENTER_CENTER,
                value,
                font,
                widgets::TEXT,
                Color32::WHITE,
            );
        }
        hit.changed()
    })
}

fn map_row(len: u64, digits: usize) -> TableRow {
    let start = display_at(0, digits);
    TableRow {
        offset: Some(0),
        size: len as usize,
        cells: vec![start.clone(), start, display_at(len, digits), "Data".into()],
    }
}

impl MapView {
    // The flat-file page has one real, file-backed region. Keep viewport,
    // filter, row selection and resize state independent of the Hex cursor.
    fn table(
        &mut self,
        ui: &mut Ui,
        area: Rect,
        grid: &mut DataGrid,
        rows: &[TableRow],
        digits: usize,
    ) -> bool {
        const N: usize = 4;
        if area.width() < 16. || area.height() < 60. {
            return false;
        }
        if grid.filters.len() != N {
            grid.filters = vec![String::new(); N];
            grid.sort = Some((0, false));
            grid.reset();
        }
        if self.widths[0] == 0. {
            let field = digits as f32 * 8. + 24.;
            self.widths = [74_f32.max(field), 82_f32.max(field), 66_f32.max(field), 32.];
        }
        let mut picked = false;
        body(ui, area, "binary-memory-map-table", |ui| {
            let bounds = area.shrink(1.);
            let mut view = bounds;
            let mut widths = self.widths;
            let total = widths.iter().sum::<f32>();
            let overflow = (total - bounds.width()).max(0.);
            if overflow > 0. {
                view.max.y -= 14.;
                let mut room = bounds.width();
                let page = widths
                    .iter()
                    .rev()
                    .take_while(|&&w| {
                        room -= w;
                        room >= 0.
                    })
                    .count()
                    .max(1);
                self.left = self.left.min(N - page);
                if ui.rect_contains_pointer(view) {
                    let delta = ui.input(|i| i.smooth_scroll_delta.x);
                    if delta.abs() >= 0.75 {
                        self.left = self
                            .left
                            .saturating_add_signed(if delta > 0. { -1 } else { 1 })
                            .min(N - page);
                    }
                }
                strings::surface::scrollbar(
                    ui,
                    Rect::from_min_max(view.left_bottom(), bounds.max),
                    false,
                    &mut self.left,
                    N,
                    page,
                    &mut self.drag,
                );
            } else {
                widths[N - 1] += bounds.width() - total;
                self.left = 0;
            }
            let start = view.left() - widths[..self.left.min(N)].iter().sum::<f32>().min(overflow);
            let font = FontId::monospace(13.);
            let mut x = start;
            let header = Rect::from_min_size(view.min, vec2(view.width(), 47.));
            ui.painter().rect_filled(header, 0, widgets::WINDOW);
            widgets::inside(ui, header, "map-list-header", |ui| {
                for (i, (title, _)) in BP_MAP.iter().enumerate() {
                    let w = widths[i];
                    let cell = widgets::rect(x, view.top(), w, 20.);
                    if cell.intersects(header) {
                        let sort = grid.sort.filter(|(col, _)| *col == i).map(|p| p.1);
                        let head = widgets::elide(
                            ui,
                            title,
                            &font,
                            w - if sort.is_some() {
                                19.
                            } else if i == 3 {
                                0.
                            } else {
                                4.
                            },
                        );
                        if strings::surface::table_header(
                            ui,
                            cell,
                            i,
                            &head,
                            i < 3,
                            i == 3,
                            sort,
                            &font,
                        )
                        .clicked()
                        {
                            grid.sort = Some((i, grid.sort == Some((i, false))));
                            grid.dirty = true;
                        }
                        let edit = widgets::rect(x, view.top() + 22., w - 2., 24.);
                        let hint = format!("Filter {title}");
                        if strings::surface::edit(
                            ui,
                            edit,
                            &format!("map-filter-{i}"),
                            &mut grid.filters[i],
                            &hint,
                            true,
                            font.clone(),
                            512,
                            false,
                        )
                        .changed()
                        {
                            grid.dirty = true;
                        }
                        let grip = ui
                            .interact(
                                widgets::rect(cell.right() - 3., cell.top(), 6., 20.)
                                    .intersect(header),
                                ui.make_persistent_id(("map-width", i)),
                                Sense::click_and_drag(),
                            )
                            .on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
                        if grip.dragged() {
                            self.widths[i] =
                                (self.widths[i] + grip.drag_delta().x).clamp(28., 1600.);
                        }
                        if grip.double_clicked() {
                            let widest = rows
                                .first()
                                .map_or(0., |row| widgets::text_width(ui, &row.cells[i], &font));
                            self.widths[i] = (widgets::text_width(ui, title, &font) + 18.)
                                .max(widest + 8.)
                                .max(28.);
                        }
                    }
                    x += w;
                }
            });
            if grid.dirty {
                grid.filter(rows);
            }
            let Some(row) = grid.order.first().and_then(|i| rows.get(*i)) else {
                return;
            };
            let line =
                widgets::rect(view.left(), view.top() + 47., view.width(), 20.).intersect(view);
            if !line.is_positive() {
                return;
            }
            let hit = ui.interact(line, ui.make_persistent_id("region-row"), Sense::click());
            if hit.clicked() || hit.secondary_clicked() {
                grid.selected = Some(0);
                hit.request_focus();
                picked = true;
            }
            // The private native child may not own global keyboard focus.
            // Paint explicit row selection, not the application activation flag.
            let active = grid.selected.is_some();
            let bg = if active {
                widgets::HIGHLIGHT
            } else {
                Color32::from_gray(240)
            };
            let fg = if active {
                Color32::WHITE
            } else {
                widgets::TEXT
            };
            let p = ui.painter().with_clip_rect(line.intersect(ui.clip_rect()));
            p.rect_filled(line, 0, bg);
            if active {
                p.hline(
                    line.x_range(),
                    line.top() + 0.5,
                    Stroke::new(1.0_f32, Color32::from_rgb(86, 169, 235)),
                );
            }
            x = start;
            for (i, &w) in widths.iter().enumerate() {
                let cell = widgets::rect(x, line.top(), w, 19.);
                let (at, align) = if i < 3 {
                    (cell.right_center() - vec2(4., 0.), Align2::RIGHT_CENTER)
                } else {
                    (cell.left_center() + vec2(3., 0.), Align2::LEFT_CENTER)
                };
                let display = widgets::elide(ui, &row.cells[i], &font, w - 6.);
                widgets::text(
                    &p.with_clip_rect(cell.intersect(p.clip_rect())),
                    at,
                    align,
                    &display,
                    font.clone(),
                    fg,
                    bg,
                );
                p.vline(
                    cell.right() - 0.5,
                    cell.y_range(),
                    Stroke::new(1.0_f32, Color32::from_gray(200)),
                );
                x += w;
            }
            p.hline(
                line.x_range(),
                line.bottom() - 0.5,
                Stroke::new(1.0_f32, Color32::from_gray(200)),
            );
            hit.context_menu(|ui| {
                self.dump |= table_menu(ui, BP_MAP, row, row.size > 0, false).0;
            });
        });
        picked
    }
}

fn numeric_query(value: u64, big: bool) -> (bp_data::Query, &'static str) {
    let (width, label) = if value <= u8::MAX as u64 {
        (0, "byte")
    } else if value <= u16::MAX as u64 {
        (1, "word")
    } else if value <= u32::MAX as u64 {
        (2, "dword")
    } else {
        (3, "qword")
    };
    (
        bp_data::Query {
            kind: 2,
            text: display_at(value, 2 << width),
            big,
            width,
            ..Default::default()
        },
        label,
    )
}

#[cfg(test)]
fn numeric_rows(query: &bp_data::Query, name: &str, data: &[u8]) -> Result<Vec<TableRow>, String> {
    assert_eq!(name, query.type_name());
    query.run(data)
}

impl BinaryPages {
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    pub(super) fn map_capture(&self) -> u64 {
        self.map_view.revision
    }

    pub(super) fn map_find(
        &mut self,
        ui: &Ui,
        report: &Report,
        value: u64,
        big_endian: bool,
    ) -> bool {
        if self.search.pending.is_some() {
            return false;
        }
        let (query, _) = numeric_query(value, big_endian);
        self.search_for(ui, report, query)
    }

    pub(super) fn map(
        &mut self,
        ui: &mut Ui,
        p: BpRect,
        report: &Report,
        _icons: &Icons,
        choice: &mut Option<Dialog>,
    ) -> Option<Action> {
        let len = report.stamp.len;
        let digits = width_for(len);
        if !self.map_view.initialized {
            self.map_view.initialized = true;
            if self.address == "0000" {
                self.address = display_at(0, digits);
            }
        }
        p.types(ui, report);
        let changed =
            widgets::checkbox(ui, p.at(252., 0., 66., 23.), "Show all", &mut self.show_all)
                .on_hover_text("Show all")
                .changed();
        let [reload, dump, save] = map_toolbar(ui, p.0, len > 0);
        let rows = [map_row(len, digits)];
        let mut select = None;
        if changed || reload {
            self.address_kind = 0;
            self.mapping.reset();
            if self.jump >= len {
                self.jump = 0;
                self.address = display_at(0, digits);
            }
            self.map_view.base = self.jump;
            self.map_view.count = 1;
            select = Some((self.map_view.base, 1));
        }
        let (controls, table, preview) = map_layout(ui, p.0, &mut self.map_view.split);
        let mut find = None;
        for (i, caption) in ["File offset", "Virtual address", "Relative virtual address"]
            .iter()
            .enumerate()
        {
            let y = controls.top() + i as f32 * 29.;
            let button = widgets::rect(controls.left(), y, 145., 23.);
            if radio(ui, button, caption, self.address_kind == i) && self.address_kind != i {
                self.address_kind = i;
                self.mapping.selected = None;
                self.address = display_at(self.jump, digits);
                self.map_view.base = self.jump;
                select = Some((self.jump, 1));
            }
            let edit = widgets::rect(controls.left() + 151., y, controls.width() - 179., 23.);
            let active = self.address_kind == i;
            if active {
                if address_edit(ui, edit, caption, &mut self.address, self.jump != 0, digits) {
                    if let Some(value) =
                        parse_at(&self.address).or_else(|| self.address.is_empty().then_some(0))
                    {
                        self.jump = value;
                        self.map_view.base = value;
                        self.mapping.selected = None;
                        select = Some((value, 1));
                    } else {
                        self.address = display_at(self.jump, digits);
                    }
                    ui.ctx().request_repaint();
                }
            } else {
                let v = if self.jump < len {
                    display_at(self.jump, digits)
                } else {
                    String::new()
                };
                widgets::field(ui, edit, &v, self.jump != 0);
            }
            let target = if active {
                parse_at(&self.address)
            } else {
                (self.jump < len).then_some(self.jump)
            };
            if find_button(
                ui,
                widgets::rect(controls.right() - 22., y, 22., 22.),
                target.is_some(),
            ) {
                find = target;
            }
        }
        if let Some(value) = find {
            if value < len && value != self.jump {
                self.jump = value;
                self.map_view.base = value;
                select = Some((value, 1));
            }
            if self.map_find(ui, report, value, false) {
                *choice = Some(Dialog::Metadata("Search"));
            }
        }
        map_info(ui, controls, ["Unknown", "Unknown", "NOEXEC"]);
        if self
            .map_view
            .table(ui, table, &mut self.mapping, &rows, digits)
        {
            self.jump = 0;
            self.address = display_at(0, digits);
            self.map_view.base = 0;
            select = Some((0, len));
            ui.ctx().request_repaint();
        }
        if save {
            self.error = save_new(
                report,
                "Memory map",
                "txt",
                self.mapping.export(BP_MAP, &rows).as_bytes(),
            )
            .err();
        }
        if dump {
            self.error = dump_all(report, &[(0, len as usize, "Data".to_owned())]).err();
        } else if std::mem::take(&mut self.map_view.dump) {
            self.error = dump_one(report, 0, len as usize, "Data").err();
        }
        let base = self.map_view.base;
        if preview.is_positive() && base >= len {
            widgets::text(
                ui.painter(),
                preview.center(),
                Align2::CENTER_CENTER,
                "No file data at this location",
                widgets::controls(ui),
                widgets::DISABLED,
                Color32::from_gray(237),
            );
        } else if preview.is_positive() {
            let (_, (at, count)) =
                widgets::inside(ui, preview, "binary-memory-map-preview", |ui| {
                    binary_hex_control(ui, report, base, len - base, select)
                });
            if count != 0 {
                self.map_view.count = count;
                if at != self.jump && select.is_none() {
                    self.jump = at;
                    self.address = display_at(at, digits);
                    self.mapping.selected = None;
                    ui.ctx().request_repaint();
                }
            }
        }
        #[cfg(any(debug_assertions, feature = "gui-capture"))]
        {
            use std::hash::{Hash, Hasher};
            let mut s = std::collections::hash_map::DefaultHasher::new();
            (
                self.jump,
                self.show_all,
                self.address_kind,
                &self.address,
                self.map_view.count,
                self.map_view.base,
                self.map_view.left,
                self.mapping.sort,
                self.mapping.selected,
                &self.mapping.filters,
                self.map_view.split.to_bits(),
            )
                .hash(&mut s);
            self.map_view.revision = s.finish();
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn memory_map_split_matches_four_real_qt_clients() {
        for (w, h, x, y) in [
            (815., 486., 548., 319.),
            (1363., 653., 799., 427.),
            (1548., 700., 891., 457.),
            (780., 450., 548., 295.),
        ] {
            let pane = Rect::from_min_max(pos2(239., 39.), pos2(w - 11., h - 11.));
            let (left, table, group) = map_rects(pane, 0.6475);
            assert_eq!(table.left_top(), pos2(x, 68.));
            assert_eq!(table.right_bottom(), pos2(w - 11., y));
            assert_eq!(group.top(), y + 5.);
            assert_eq!(left.right(), x - 6.);
            assert_eq!(group.bottom(), h - 11.);
        }
    }

    #[test]
    fn memory_map_live_hex_and_widths_are_not_truncated() {
        assert_eq!(parse_at("fe"), Some(254));
        assert_eq!(parse_at("0X0000:0123"), Some(291));
        assert_eq!(parse_at("0x"), None);
        assert_eq!(parse_at("12345678901234567"), None);
        assert_eq!(
            map_row(1024, width_for(1024)).cells,
            ["0000", "0000", "0400", "Data"]
        );
        assert_eq!(
            map_row(131072, width_for(131072)).cells,
            ["00000000", "00000000", "00020000", "Data"]
        );
        assert_eq!(width_for(u64::MAX), 16);
        assert_eq!(width_for(0xfe), 2);
        assert_eq!(width_for(0xff), 4);
        assert_eq!(width_for(0xffff), 8);
        assert_eq!(width_for(u32::MAX as u64), 16);
    }

    #[test]
    fn memory_map_arrow_emits_the_reference_numeric_search() {
        let data = (0_u8..=255).cycle().take(1024).collect::<Vec<_>>();
        let (query, name) = numeric_query(0x13, false);
        assert_eq!((name, &*query.text), ("byte", "13"));
        let rows = numeric_rows(&query, name, &data).unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(
            rows[0].cells,
            ["0", "0013", "0013", "Data", "1", "byte", "13"]
        );
        assert_eq!(
            rows[3].cells,
            ["3", "0313", "0313", "Data", "1", "byte", "13"]
        );
        assert_eq!(rows[3].offset, Some(0x313));
        let (query, name) = numeric_query(0x123, false);
        assert_eq!((name, &*query.text), ("word", "0123"));
        assert!(numeric_rows(&query, name, &data).unwrap().is_empty());
        assert_eq!(numeric_rows(&query, name, &[0x23, 1]).unwrap().len(), 1);
        let (big, name) = numeric_query(0x123, true);
        assert_eq!(numeric_rows(&big, name, &[1, 0x23]).unwrap().len(), 1);
        for (value, bits) in [
            (0xff, 0),
            (0x100, 1),
            (0xffff, 1),
            (0x1_0000, 2),
            (0x1_0000_0000, 3),
        ] {
            assert_eq!(numeric_query(value, false).0.width, bits);
        }
    }
}
