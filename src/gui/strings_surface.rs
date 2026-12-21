//! SearchStringsWidget geometry. This pane may be much wider than its first
//! 565×436 Binary viewport. Keep the toolbar in one row and scroll the table
//! in whole items, as XTableView does; never wrap controls onto a second row.
use super::*;
use egui::{Align2, Color32, CursorIcon, FontId, Painter, Pos2, Rect, Sense, Stroke, StrokeKind};
use widgets::{HIGHLIGHT, TEXT, WINDOW, inside, rect, text};
const WHITE: Color32 = Color32::WHITE;
const GRID: Color32 = Color32::from_gray(200);
const EDGE: Color32 = Color32::from_gray(185);
const ROW: f32 = 19.;
const BASE_WIDTHS: [f32; 7] = [34., 74., 82., 74., 58., 73., 329.];
const BAR: f32 = 14.;
const HEADER: f32 = 48.;
const NAMES: [&str; 7] = ["#", "Offset", "Address", "Region", "Size", "Info", "String"];
const FILTERS: [&str; 7] = [
    "Filter #",
    "Filter Offset",
    "Filter Address",
    "Filter Region",
    "Filter Size",
    "Filter Info",
    "Filter String",
];
#[derive(Default)]
pub(super) struct Surface {
    top: usize,
    left: usize,
    selected_row: Option<usize>,
    widths: [Option<f32>; 7],
    pub(super) auto: [f32; 7],
    dragging: Option<(bool, f32)>,
    spin: String,
    demangle: Option<String>,
    fresh: bool,
    status_set: bool,
}
impl Surface {
    pub(super) fn mark_indirect(&mut self) {
        self.fresh = false;
        self.status_set = true;
    }
    pub(super) fn reset(&mut self, fresh: bool) {
        self.top = 0;
        self.left = 0;
        self.selected_row = None;
        self.dragging = None;
        if fresh {
            self.widths = Default::default();
            self.fresh = !self.status_set;
            self.status_set = true;
        }
    }
}

/// Let the mask take the available space. In a compact inspector retain
/// a single toolbar row, using Qt's icon-only buttons with named tooltips
/// rather than clipping the labels of every preceding control.
fn controls(area: Rect) -> [Rect; 11] {
    let width = area.width().round().max(1.) as i32;
    let (mut slots, gap) = match width {
        848.. => ([120, 120, 51, 69, 110, 52, 39, 63, 37, 58, 69], 6),
        720.. => ([66, 72, 48, 66, 110, 48, 39, 61, 23, 58, 69], 6),
        643.. => ([66, 72, 48, 66, 110, 48, 39, 61, 23, 25, 25], 6),
        552.. => ([64, 68, 48, 66, 44, 48, 39, 61, 24, 25, 25], 4),
        _ => ([61, 66, 46, 64, 42, 46, 39, 58, 18, 24, 24], 2),
    };
    let natural = slots.iter().sum::<i32>() + 10 * gap;
    slots[8] += (width - natural).max(0);
    // Extremely small embedded preview clients have no minimum size.
    let factor = (width as f32 / natural as f32).min(1.);
    let mut x = 0;
    std::array::from_fn(|i| {
        let left = (x as f32 * factor).round();
        x += slots[i];
        let right = (x as f32 * factor).round();
        x += gap;
        rect(area.left() + left, area.top(), right - left, 24.)
    })
}
fn ink_arrow(p: &Painter, center: Pos2, dx: f32, dy: f32, ink: Color32) {
    let axis = vec2(dx, dy);
    let tangent = vec2(-dy, dx);
    p.add(egui::Shape::convex_polygon(
        vec![
            center + axis * 2.,
            center - axis * 2. + tangent * 4.,
            center - axis * 2. - tangent * 4.,
        ],
        ink,
        Stroke::NONE,
    ));
}
/// Draw editable text with the native font while idle and keep egui's
/// keyboard, Unicode, clipboard, IME and focus handling while editing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn edit(
    ui: &mut Ui,
    area: Rect,
    id: &str,
    value: &mut String,
    hint: &str,
    enabled: bool,
    font: FontId,
    limit: usize,
    right: bool,
) -> egui::Response {
    inside(ui, area, id, |ui| {
        if !enabled {
            ui.disable();
        }
        let focus_id = ui.make_persistent_id("edit");
        let focused = ui.memory(|m| m.has_focus(focus_id));
        widgets::edit_frame(ui, area, focused);
        let clearable = !hint.is_empty() && !value.is_empty() && area.width() >= 40.;
        let mut inner = area.shrink2(vec2(3., 1.));
        if clearable {
            inner.max.x -= 21.;
        }
        let mut response = ui.put(
            inner,
            egui::TextEdit::singleline(value)
                .id(focus_id)
                .frame(false)
                .margin(egui::Margin::ZERO)
                .font(font.clone())
                .char_limit(limit)
                .horizontal_align(if right {
                    egui::Align::Max
                } else {
                    egui::Align::Min
                })
                .vertical_align(egui::Align::Center)
                .desired_width(inner.width())
                .min_size(inner.size()),
        );
        if !response.has_focus() {
            let fill = if ui.is_enabled() { WHITE } else { WINDOW };
            let mut p = ui.painter().clone();
            p.set_fade_to_color(None);
            p.rect_filled(area.shrink2(vec2(1., 2.)), 0, fill);
            let p = p.with_clip_rect(inner.intersect(ui.clip_rect()));
            let caption = if value.is_empty() {
                hint
            } else {
                value.as_str()
            };
            if !caption.is_empty() {
                let display = if value.is_empty() {
                    widgets::elide(ui, caption, &font, inner.width())
                } else {
                    caption.to_string()
                };
                let (at, align) = if right {
                    (inner.right_center() - vec2(4., 0.), Align2::RIGHT_CENTER)
                } else {
                    (inner.left_center(), Align2::LEFT_CENTER)
                };
                text(
                    &p,
                    at,
                    align,
                    &display,
                    font,
                    if value.is_empty() || !ui.is_enabled() {
                        Color32::from_gray(127)
                    } else {
                        TEXT
                    },
                    fill,
                );
            }
        }
        if clearable {
            let at = area.right_center() - vec2(15., 0.);
            let hit = Rect::from_center_size(at, vec2(18., 18.));
            let clear = ui
                .interact(hit, ui.make_persistent_id("clear-filter"), Sense::click())
                .on_hover_text("Clear");
            ui.painter().circle_filled(
                at,
                7.,
                Color32::from_gray(if clear.hovered() { 45 } else { 75 }),
            );
            for sign in [-1., 1.] {
                let v = vec2(3., 3. * sign);
                ui.painter()
                    .line_segment([at - v, at + v], Stroke::new(1.7_f32, WHITE));
            }
            if clear.clicked() {
                value.clear();
                response.mark_changed();
                response.request_focus();
            }
        }
        response
    })
}
fn spinbox(ui: &mut Ui, area: Rect, value: &mut usize, buffer: &mut String) {
    let r = area.shrink2(vec2(0., 1.));
    let entry = rect(r.left(), r.top(), r.width() - 14., r.height());
    if buffer.is_empty() {
        *buffer = value.to_string();
    }
    let resp = edit(
        ui,
        entry,
        "strings-length",
        buffer,
        "",
        true,
        widgets::controls(ui),
        2,
        true,
    );
    if resp.changed() {
        buffer.retain(|c| c.is_ascii_digit());
        if let Ok(n) = buffer.parse::<usize>() {
            *value = n.clamp(2, 99);
        }
    }
    if resp.lost_focus() {
        *buffer = value.to_string();
    }
    let mut step = 0;
    if resp.has_focus() {
        if ui.input(|i| i.key_pressed(Key::ArrowUp)) {
            step = 1;
        }
        if ui.input(|i| i.key_pressed(Key::ArrowDown)) {
            step = -1;
        }
    }
    if ui.rect_contains_pointer(r) {
        let dy = ui.input(|i| i.raw_scroll_delta.y);
        if dy.abs() > 0.1 {
            step = if dy > 0. { 1 } else { -1 };
        }
    }
    resp.on_hover_text("Min length");
    for i in 0..2 {
        let b = rect(entry.right() - 1., r.top() + i as f32 * 11., 15., 11.);
        let resp = ui
            .interact(b, ui.make_persistent_id(("min-step", i)), Sense::click())
            .on_hover_text("Min length");
        let p = ui.painter();
        let frame = rect(entry.right() - 1., r.top(), 15., r.height());
        for line in 0..11 {
            let at = i * 11 + line;
            let shade = if resp.is_pointer_button_down_on() {
                223
            } else {
                (255. - at as f32 * 0.8).round() as u8
            };
            p.rect_filled(
                rect(frame.left(), frame.top() + at as f32, frame.width(), 1.),
                0,
                Color32::from_gray(shade),
            );
        }
        p.rect_stroke(
            frame,
            1,
            Stroke::new(1.0_f32, Color32::from_gray(171)),
            StrokeKind::Inside,
        );
        let dir = if i == 0 { 1 } else { -1 };
        ink_arrow(
            p,
            b.center() + vec2(0., 1.5 * dir as f32),
            0.,
            -dir as f32,
            Color32::from_gray(90),
        );
        if resp.clicked() {
            step = dir;
        }
    }
    if step != 0 {
        *value = (*value as i32 + step).clamp(2, 99) as usize;
        *buffer = value.to_string();
    }
}

impl Strings {
    fn toolbar(&mut self, ui: &mut Ui, r: &Report, area: Rect) -> (bool, bool) {
        let places = controls(area);
        let q = &mut self.query;
        let sel = if self.scope.is_some() {
            "Region"
        } else {
            r.selector_label()
        };
        let combo = |i: usize| Rect::from_min_size(places[i].min, vec2(places[i].width(), 23.));
        widgets::combo(
            ui,
            combo(0),
            "strings-type",
            if q.binary { "Binary" } else { sel },
            |ui| {
                if sel != "Binary" && self.scope.is_none() {
                    ui.selectable_value(&mut q.binary, true, "Binary");
                }
                ui.selectable_value(&mut q.binary, false, sel);
            },
        );
        let file_mode = !q.binary && self.scope.is_none();
        let sections = file_mode && !items(&r.value["format"]["sections"]).is_empty();
        let mode = if sections && !q.whole {
            "Sections"
        } else {
            "Regions"
        };
        widgets::combo(ui, combo(1), "strings-mode", mode, |ui| {
            if sections {
                ui.selectable_value(&mut q.whole, false, "Sections");
            }
            ui.selectable_value(&mut q.whole, true, "Regions");
        });
        widgets::checkbox(ui, places[2], "ANSI", &mut q.ansi).on_hover_text("ANSI");
        widgets::checkbox(ui, places[3], "Unicode", &mut q.unicode).on_hover_text("Unicode");
        let enabled = q.ansi || q.unicode;
        inside(ui, places[4], "strings-null", |ui| {
            if !enabled {
                ui.disable();
            }
            let caption = if places[4].width() < 100. {
                "Null"
            } else {
                "Null-terminated"
            };
            widgets::checkbox(ui, places[4], caption, &mut q.terminated)
                .on_hover_text("Null-terminated");
        });
        widgets::checkbox(ui, places[5], "Links", &mut q.links).on_hover_text("Links");
        spinbox(ui, places[6], &mut q.min, &mut self.surface.spin);
        widgets::checkbox(ui, places[7], "RegExp", &mut self.regex)
            .on_hover_text("Regular expression");
        let mask = rect(places[8].left(), places[8].top(), places[8].width(), 23.);
        let reg = edit(
            ui,
            mask,
            "strings-mask",
            &mut q.mask,
            "",
            self.regex,
            widgets::controls(ui),
            1024,
            false,
        );
        if reg.changed() {
            self.invalid_mask = regex_mask(&q.mask).err();
        }
        let by_enter = reg.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        reg.on_hover_text(self.invalid_mask.as_deref().unwrap_or("Mask"));
        let save = widgets::icon_button(
            ui,
            places[9],
            "Save",
            if places[9].width() < 58. { "" } else { "Save" },
            self.index.is_some() && self.pending_filter.is_none(),
        )
        .on_hover_text("Save")
        .clicked();
        let valid = self.invalid_mask.is_none();
        let search = widgets::icon_button(
            ui,
            places[10],
            "Search",
            if places[10].width() < 69. {
                ""
            } else {
                "Search"
            },
            valid,
        )
        .on_hover_text("Search")
        .clicked();
        (save, enabled && valid && (by_enter || search))
    }
}

pub(super) fn metrics(i: &Index) -> [f32; 7] {
    let mut m = BASE_WIDTHS;
    let span = |n: usize| n as f32 * 8. + 9.;
    m[0] = span(i.spans.len().saturating_sub(1).to_string().len()).max(m[0]);
    m[1] = span(i.layout.offset_digits).max(m[1]);
    m[2] = span(i.layout.address_digits).max(m[2]);
    for region in &i.layout.regions {
        let w = if region.name.starts_with("Section (") {
            265.
        } else {
            span(region.name.chars().count())
        };
        m[3] = w.clamp(74., 425.).max(m[3]);
    }
    m
}
#[derive(Clone, Debug)]
// Same XModel_MSRecord geometry as the ordinary Search results.
pub(crate) struct Grid {
    pub(crate) viewport: Rect,
    pub(crate) body: Rect,
    pub(crate) vertical: Option<Rect>,
    pub(crate) horizontal: Option<Rect>,
    pub(crate) widths: [f32; 7],
    pub(crate) page: usize,
    pub(crate) cols: usize,
}
impl Grid {
    pub(crate) fn layout(bounds: Rect, mut widths: [f32; 7], count: usize) -> Self {
        let full = bounds.shrink(1.);
        let required = widths.iter().sum::<f32>();
        let mut v = false;
        let mut h = false;
        for _ in 0..2 {
            h = required > full.width() - if v { BAR } else { 0. };
            v = count as f32 * ROW > full.height() - HEADER - if h { BAR } else { 0. };
        }
        let mut viewport = full;
        if v {
            viewport.max.x -= BAR;
        }
        if h {
            viewport.max.y -= BAR;
        }
        let mut body = viewport;
        body.min.y += HEADER;
        let vertical = v.then(|| rect(viewport.right(), viewport.top(), BAR, viewport.height()));
        let horizontal = h.then(|| rect(viewport.left(), viewport.bottom(), viewport.width(), BAR));
        let page = (body.height() / ROW).floor().max(1.) as usize;
        widths[6] += (viewport.width() - required).max(0.);
        let mut available = viewport.width();
        let cols = widths
            .iter()
            .rev()
            .take_while(|&&w| {
                available -= w;
                available >= 0.
            })
            .count()
            .max(1);
        Self {
            viewport,
            body,
            vertical,
            horizontal,
            widths,
            page,
            cols,
        }
    }
    pub(crate) fn left(&self, first: usize) -> f32 {
        let max = (self.widths.iter().sum::<f32>() - self.viewport.width()).max(0.);
        let begin = self.widths[..first.min(6)].iter().sum::<f32>();
        self.viewport.left()
            - if first >= 7 - self.cols {
                max
            } else {
                begin.min(max)
            }
    }
}

/// Whole-row and whole-column paging. Integer scroll origins keep distant
/// rows selectable even when there are more rows than precise f32 integers.
pub(crate) fn scrollbar(
    ui: &mut Ui,
    area: Rect,
    vertical: bool,
    value: &mut usize,
    total: usize,
    page: usize,
    drag: &mut Option<(bool, f32)>,
) {
    if area.width() <= 0. || area.height() <= 0. {
        return;
    }
    let max = total.saturating_sub(page);
    let response = ui.interact(
        area,
        ui.make_persistent_id(("string-scroll", vertical)),
        Sense::click_and_drag(),
    );
    let p = ui.painter();
    p.rect_filled(area, 0, Color32::from_gray(230));
    let (a, len) = if vertical {
        (area.top(), area.height())
    } else {
        (area.left(), area.width())
    };
    let axis = |v: Pos2| if vertical { v.y } else { v.x };
    let box_at = |start: f32, size: f32| {
        if vertical {
            rect(area.left(), start, area.width(), size)
        } else {
            rect(start, area.top(), size, area.height())
        }
    };
    let track = (len - 2. * BAR).max(1.);
    let thumb = (track * page as f32 / total.max(1) as f32)
        .round()
        .max(26.)
        .min(track);
    let travel = track - thumb;
    let start = a + BAR + (travel * (*value).min(max) as f32 / max.max(1) as f32).round();
    let slider = box_at(start, thumb);
    let axis_paint = |r: Rect, values: [u8; 14]| {
        for (i, shade) in values.into_iter().enumerate() {
            let line = if vertical {
                rect(r.left() + i as f32, r.top(), 1., r.height())
            } else {
                rect(r.left(), r.top() + i as f32, r.width(), 1.)
            };
            p.rect_filled(line, 0, Color32::from_gray(shade));
        }
    };
    // Fusion draws a recessed track and a convex scroll handle. These ramps
    // are measured in the two different orientations at Windows 100% DPI.
    axis_paint(
        area,
        if vertical {
            [
                188, 221, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 228, 226,
            ]
        } else {
            [
                186, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 228, 226,
            ]
        },
    );
    let face = if vertical {
        [
            188, 254, 252, 252, 251, 249, 249, 248, 246, 245, 245, 243, 242, 244,
        ]
    } else {
        [
            188, 254, 253, 252, 251, 250, 249, 248, 247, 246, 245, 243, 243, 244,
        ]
    };
    for (r, sign) in [(box_at(a, BAR), -1.), (box_at(a + len - BAR, BAR), 1.)] {
        axis_paint(r, face);
        let (x, y) = if vertical { (0., sign) } else { (sign, 0.) };
        ink_arrow(p, r.center(), x, y, Color32::from_gray(93));
    }
    for end in [a + BAR - 1., a + len - BAR] {
        let r = box_at(end, 1.);
        p.rect_filled(r, 0, Color32::from_gray(194));
    }
    let mut handle = face;
    handle[0] = 196;
    axis_paint(slider, handle);
    if start > a + BAR + 0.5 {
        p.rect_filled(box_at(start, 1.), 0, Color32::from_gray(189));
    }
    p.rect_filled(box_at(start + thumb - 1., 1.), 0, Color32::from_gray(189));
    if response.drag_stopped() {
        *drag = None;
    }
    let Some(pointer) = response.interact_pointer_pos() else {
        return;
    };
    let at = axis(pointer);
    if response.drag_started() {
        let origin = ui
            .input(|i| i.pointer.press_origin())
            .map(axis)
            .unwrap_or(at);
        *drag = Some((vertical, (origin - start).clamp(0., thumb)));
    }
    if response.dragged()
        && let Some((v, d)) = *drag
        && v == vertical
    {
        let frac = ((at - a - BAR - d) / travel.max(1.)).clamp(0., 1.);
        *value = (frac as f64 * max as f64).round() as usize;
    }
    if response.clicked() {
        if at < a + BAR {
            *value = value.saturating_sub(1);
        } else if at >= a + len - BAR {
            *value = value.saturating_add(1).min(max);
        } else if at < start {
            *value = value.saturating_sub(page);
        } else if at >= start + thumb {
            *value = value.saturating_add(page).min(max);
        }
    }
}
const GRADIENT: [[u8; 3]; 16] = [
    [0, 86, 154],
    [52, 164, 253],
    [3, 141, 250],
    [2, 139, 247],
    [2, 137, 244],
    [2, 136, 242],
    [2, 134, 239],
    [2, 133, 236],
    [1, 131, 234],
    [1, 129, 231],
    [1, 128, 228],
    [1, 126, 226],
    [1, 125, 223],
    [0, 123, 220],
    [50, 148, 225],
    [0, 86, 154],
];
fn status(ui: &mut Ui, bar: Rect, caption: &str, percent: usize) {
    let p = ui.painter();
    let fill = (bar.width() * percent.min(100) as f32 / 100.).round();
    for (i, [r, g, b]) in GRADIENT.into_iter().enumerate() {
        let blank = Color32::from_gray(if i == 0 || i == 15 {
            171
        } else {
            if i == 14 { 244 } else { 255 - i as u8 }
        });
        let line = rect(bar.left(), bar.top() + i as f32, bar.width(), 1.);
        p.rect_filled(line, 0, blank);
        if fill > 0. {
            p.rect_filled(
                rect(line.left(), line.top(), fill, 1.),
                0,
                Color32::from_rgb(r, g, b),
            );
        }
    }
    p.rect_stroke(
        bar,
        2,
        Stroke::new(
            1.0_f32,
            if percent == 100 {
                Color32::from_rgb(0, 86, 154)
            } else {
                Color32::from_gray(171)
            },
        ),
        StrokeKind::Inside,
    );
    if fill > 2. && percent < 100 {
        p.rect_stroke(
            rect(bar.left(), bar.top(), fill, bar.height()),
            2,
            Stroke::new(1.0_f32, Color32::from_rgb(0, 86, 154)),
            StrokeKind::Inside,
        );
    }
    let x = bar.left() + fill;
    let mut left = bar;
    left.max.x = x;
    let mut right = bar;
    right.min.x = x;
    for (part, color, bg) in [
        (left, WHITE, Color32::from_rgb(1, 130, 232)),
        (right, TEXT, Color32::from_gray(246)),
    ] {
        if part.is_positive() {
            text(
                &p.with_clip_rect(part.intersect(ui.clip_rect())),
                bar.center(),
                Align2::CENTER_CENTER,
                caption,
                widgets::controls(ui),
                color,
                bg,
            );
        }
    }
}
fn header(
    ui: &mut Ui,
    cell: Rect,
    col: usize,
    sorted: Option<bool>,
    font: &FontId,
) -> egui::Response {
    table_header(
        ui,
        cell,
        col,
        NAMES[col],
        matches!(col, 0 | 1 | 2 | 4),
        col == 6,
        sorted,
        font,
    )
}

/// The Strings and PE Import grids are both XTableView controls. Reuse the
/// same DPI-aware rendering, with each model supplying alignment and labels.
#[allow(clippy::too_many_arguments)]
pub(crate) fn table_header(
    ui: &mut Ui,
    cell: Rect,
    col: usize,
    label: &str,
    right: bool,
    last: bool,
    sorted: Option<bool>,
    font: &FontId,
) -> egui::Response {
    let p = ui.painter().with_clip_rect(cell.intersect(ui.clip_rect()));
    let shades = widgets::header_shades(cell.height().round() as usize);
    let mut mesh = egui::epaint::Mesh::default();
    for (i, &gray) in shades.iter().enumerate() {
        let y = cell.top() + i as f32;
        mesh.add_colored_rect(
            rect(cell.left(), y, cell.width(), 1.),
            Color32::from_gray(gray),
        );
        if i + 1 < shades.len() && !last {
            let light = gray + (((255 - gray) as u16 * 30 + 127) / 255) as u8;
            let dark = ((gray as u16 * 215 + 127) / 255) as u8;
            mesh.add_colored_rect(
                rect(cell.right() - 2., y, 1., 1.),
                Color32::from_gray(light),
            );
            mesh.add_colored_rect(rect(cell.right() - 1., y, 1., 1.), Color32::from_gray(dark));
        }
    }
    p.add(egui::Shape::mesh(mesh));
    let space = if sorted.is_some() { 14. } else { 0. };
    let (at, align) = if right {
        (
            cell.right_center() - vec2(2. + space, 0.),
            Align2::RIGHT_CENTER,
        )
    } else {
        (cell.left_center() + vec2(2., 0.), Align2::LEFT_CENTER)
    };
    widgets::header_text(&p, at, align, label, font, cell.height());
    if let Some(descending) = sorted {
        ink_arrow(
            &p,
            cell.right_center() - vec2(9., 1.),
            0.,
            if descending { -1. } else { 1. },
            Color32::from_gray(74),
        );
    }
    ui.interact(
        cell.intersect(ui.clip_rect()),
        ui.make_persistent_id(("string-sort", col)),
        Sense::click(),
    )
}

include!("strings_table.rs");
#[cfg(test)]
#[path = "strings_ui_tests.rs"]
mod tests;
