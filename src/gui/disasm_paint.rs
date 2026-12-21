//! Fixed-pitch Qt-style columns and byte-based navigation. The thumb spans
//! the whole file even if only one screen of instructions has been decoded.
use super::*;
use egui::{Color32, Painter, StrokeKind};
const BAR: f32 = 14.;
fn color(p: &Preferences, k: &str, fallback: [u8; 3]) -> Color32 {
    if !p.disasm_highlight {
        return widgets::TEXT;
    }
    let c = p.disasm_colors.get(k).copied().unwrap_or(fallback);
    Color32::from_rgb(c[0], c[1], c[2])
}
fn operand(prefs: &Preferences, token: &str) -> Color32 {
    // QSettings palette from the released Windows profile. The native
    // classifier resolves x86 stack aliases before the special stack class.
    let lower;
    let token = if token.as_bytes().iter().any(u8::is_ascii_uppercase) {
        lower = token.to_ascii_lowercase();
        lower.as_str()
    } else {
        token
    };
    let rgb = match token {
        "" | "byte" | "word" | "dword" | "qword" | "ptr" | "short" | "near" | "far" | "tbyte"
        | "fword" | "xmmword" | "ymmword" | "zmmword" => return widgets::TEXT,
        "es" | "cs" | "ss" | "ds" | "fs" | "gs" => [0, 128, 128],
        "dr0" | "dr1" | "dr2" | "dr3" | "dr6" | "dr7" => [128, 128, 0],
        "ip" | "eip" | "rip" => [199, 21, 133],
        "flags" | "eflags" | "rflags" => [128, 0, 128],
        "st" | "st0" | "st1" | "st2" | "st3" | "st4" | "st5" | "st6" | "st7" => [85, 107, 47],
        s if s.starts_with("xmm") || s.starts_with("ymm") || s.starts_with("zmm") => [46, 139, 87],
        s if s.starts_with(|c: char| c.is_ascii_digit()) => {
            return color(prefs, "Numbers", [0, 120, 0]);
        }
        _ => [150, 0, 0],
    };
    color(prefs, "Regs", rgb)
}
fn code(paint: &Painter, text: &str, prefs: &Preferences, font: &FontId) -> Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::default();
    job.wrap.max_width = f32::INFINITY;
    let mut add = |s: &str, tint: Color32| {
        if !s.is_empty() {
            job.append(
                s,
                0.,
                egui::TextFormat {
                    font_id: font.clone(),
                    color: tint,
                    ..Default::default()
                },
            );
        }
    };
    let (op, args) = text.split_once(' ').unwrap_or((text, ""));
    let (key, default) = group(op);
    add(op, color(prefs, key, default));
    if !args.is_empty() {
        add(" ", widgets::TEXT);
        let mut start = 0;
        for (i, c) in args
            .char_indices()
            .filter(|(_, c)| !c.is_alphanumeric() && *c != '_')
            .chain(std::iter::once((args.len(), '\0')))
        {
            let t = &args[start..i];
            let ink = operand(prefs, t);
            add(t, ink);
            if c != '\0' {
                add(&args[i..i + c.len_utf8()], widgets::TEXT);
            }
            start = i + c.len_utf8();
        }
    }
    paint.layout_job(job)
}

type Atlas = egui::epaint::mutex::Mutex<egui::epaint::TextureAtlas>;
#[derive(Clone)]
struct Glyphs {
    row: Arc<Row>,
    address: Arc<egui::Galley>,
    bytes: Arc<egui::Galley>,
    code: Arc<egui::Galley>,
}

/// Galleys carry font texture coordinates. Never reuse them across an atlas
/// reset (including DPI, new font definitions or atlas exhaustion), a palette
/// change or a new interpretation of an offset.
#[derive(Clone, Default)]
pub(super) struct PaintCache {
    atlas: std::sync::Weak<Atlas>,
    font: Option<FontId>,
    location: Location,
    colons: bool,
    highlight: bool,
    colors: std::collections::BTreeMap<String, [u8; 3]>,
    rows: std::collections::HashMap<u64, Glyphs>,
}
impl PaintCache {
    fn prepare(
        &mut self,
        ui: &Ui,
        location: Location,
        prefs: &Preferences,
        font: &FontId,
        visible: &[Arc<Row>],
    ) {
        let atlas = ui.fonts(|f| f.texture_atlas());
        if !self.atlas.ptr_eq(&Arc::downgrade(&atlas))
            || self.font.as_ref() != Some(font)
            || self.location != location
            || self.colons != prefs.disasm_colons
            || self.highlight != prefs.disasm_highlight
            || self.colors != prefs.disasm_colors
        {
            self.atlas = Arc::downgrade(&atlas);
            self.font = Some(font.clone());
            self.location = location;
            self.colons = prefs.disasm_colons;
            self.highlight = prefs.disasm_highlight;
            self.colors.clone_from(&prefs.disasm_colors);
            self.rows.clear();
        } else if self.rows.len() > visible.len().saturating_mul(2).clamp(128, 768) {
            self.rows
                .retain(|off, _| visible.binary_search_by_key(off, |row| row.off).is_ok());
        }
    }
    fn get(
        &mut self,
        p: &Painter,
        row: &Arc<Row>,
        map: &Layout,
        prefs: &Preferences,
        font: &FontId,
    ) -> &Glyphs {
        let location = self.location;
        let build = || Glyphs {
            row: Arc::clone(row),
            address: p.layout_no_wrap(
                location.render(row, map, prefs.disasm_colons),
                font.clone(),
                widgets::TEXT,
            ),
            bytes: p.layout_no_wrap(row.hex.clone(), font.clone(), widgets::TEXT),
            code: code(p, &row.code, prefs, font),
        };
        let slot = self.rows.entry(row.off).or_insert_with(build);
        if !Arc::ptr_eq(&slot.row, row) {
            *slot = build();
        }
        slot
    }
}
/// Share the viewport clip rect for normal cells. In the previous path every
/// byte, address and opcode always created its own GPU scissor/draw batch.
fn draw_cell(p: &Painter, cell: Rect, pad: f32, galley: &Arc<egui::Galley>) {
    if !cell.intersects(p.clip_rect()) {
        return;
    }
    let at = cell.left_center() + vec2(pad, -galley.size().y * 0.5);
    let g = Arc::clone(galley);
    if pad + g.size().x + 1. <= cell.width() && g.size().y <= cell.height() {
        p.galley(at, g, widgets::TEXT);
    } else {
        p.with_clip_rect(cell.intersect(p.clip_rect()))
            .galley(at, g, widgets::TEXT);
    }
}

#[test]
fn pinned_windows_disassembly_colors() {
    let mut prefs = Preferences::default();
    for (name, rgb) in [
        ("al", [150, 0, 0]),
        ("es", [0, 128, 128]),
        ("XMM2", [46, 139, 87]),
        ("0xf", [0, 120, 0]),
    ] {
        assert_eq!(
            operand(&prefs, name),
            Color32::from_rgb(rgb[0], rgb[1], rgb[2])
        );
    }
    assert_eq!(group("pop").1, [40, 100, 180]);
    assert_eq!(group("add").1, [0, 0, 160]);
    prefs.disasm_colors.insert("Regs".into(), [1, 2, 3]);
    assert_eq!(operand(&prefs, "ebx"), Color32::from_rgb(1, 2, 3));
    prefs.disasm_highlight = false;
    assert_eq!(operand(&prefs, "ebx"), widgets::TEXT);
}
fn triangle(p: &Painter, pos: Pos2, direction: egui::Vec2, ink: Color32) {
    let perp = vec2(-direction.y, direction.x);
    p.add(egui::Shape::convex_polygon(
        vec![
            pos + direction * 2.,
            pos - direction * 2. + perp * 4.,
            pos - direction * 2. - perp * 4.,
        ],
        ink,
        Stroke::NONE,
    ));
}
fn arrow(
    p: &Painter,
    cell: Rect,
    row: &Row,
    records: &[Arc<Row>],
    height: f32,
    top: f32,
    selected: bool,
) {
    if !row.branch {
        return;
    }
    let Some(target) = row.target else {
        return;
    };
    let x = cell.right() - 2.;
    let y = cell.center().y;
    let guide = x - if row.conditional { 8. } else { 13. };
    let ink = if selected {
        Color32::RED
    } else {
        Color32::from_gray(128)
    };
    let width = if selected { 1.5_f32 } else { 1.0_f32 };
    let stroke = Stroke::new(width, ink);
    let dst = records.iter().position(|r| r.addr == Some(target));
    let end = dst.map_or_else(
        || {
            if target < row.addr.unwrap_or(u64::MAX) {
                top + 3.
            } else {
                top + (records.len() as f32) * height - 3.
            }
        },
        |i| top + (i as f32 + 0.5) * height,
    );
    p.line_segment([pos2(x, y), pos2(guide, y)], stroke);
    if row.conditional {
        let mut start = y.min(end);
        let bottom = y.max(end);
        // One mesh per guide instead of hundreds of individually allocated
        // and tessellated egui shapes for a branch crossing the viewport.
        let mut dashes = egui::Mesh::default();
        let scale = p.ctx().pixels_per_point();
        let left = ((guide - width * 0.5) * scale).round() / scale;
        let n = ((bottom - start) / 3.).ceil() as usize;
        dashes.reserve_vertices(4 * n);
        dashes.reserve_triangles(2 * n);
        while start < bottom {
            dashes.add_colored_rect(rect(left, start, width, (bottom - start).min(1.5)), ink);
            start += 3.;
        }
        if !dashes.is_empty() {
            p.add(dashes);
        }
    } else {
        p.line_segment([pos2(guide, y), pos2(guide, end)], stroke);
    }
    if dst.is_some() {
        p.line_segment([pos2(guide, end), pos2(x, end)], stroke);
        triangle(p, pos2(x - 2., end), vec2(1., 0.), ink);
    } else {
        triangle(
            p,
            pos2(guide, end),
            vec2(0., if end > y { 1. } else { -1. }),
            ink,
        );
    }
}
#[derive(Clone, Copy)]
struct Columns {
    arrow: f32,
    addr: f32,
    label: f32,
    bytes: f32,
    opcode: f32,
    comment: f32,
    pad: f32,
}
impl Columns {
    fn new(glyph: f32, wide: bool, compact: bool) -> Self {
        let glyph = glyph.max(4.);
        let unit = glyph + 2.;
        Self {
            arrow: unit * if compact { 2. } else { 5. },
            addr: unit * 2.
                + if wide {
                    glyph * 17. - 1.
                } else {
                    glyph * 9. - 1.
                },
            label: if compact { 0. } else { 10. * unit },
            bytes: if compact {
                10. * unit
            } else {
                2. * unit + 32. * glyph - 1.
            },
            opcode: 40. * unit,
            comment: if compact { 0. } else { 60. * unit },
            pad: unit,
        }
    }
    fn total(self) -> f32 {
        self.arrow + self.addr + self.label + self.bytes + self.opcode + self.comment
    }
}
/// Fractional rows, not nominal file bytes. A high resolution pad can
/// move a couple of screen points without snapping to a different opcode.
/// A detented wheel eases to the same ten-byte request as the Qt viewer.
#[derive(Clone, Copy, Default)]
pub(super) struct Wheel {
    pub(super) phase: f32,
    pub(super) pending: f32,
}
impl Wheel {
    fn extra(self) -> usize {
        usize::from(self.phase > 0.)
    }
    fn tick(&mut self, dt: f32) -> f32 {
        if self.pending.abs() < 0.015 {
            return std::mem::take(&mut self.pending);
        }
        let part = 1. - (-dt.clamp(1. / 480., 1. / 30.) * 36.).exp();
        let delta = (self.pending * part).clamp(-16., 16.);
        self.pending -= delta;
        delta
    }
}
impl Page {
    fn move_view(&mut self, src: decode::Source<'_>, delta: f32) -> Result<(), String> {
        if delta == 0. || self.records.is_empty() {
            return Ok(());
        }
        let mut f = self.wheel.phase + delta;
        if (f - f.round()).abs() < 0.0001 {
            f = f.round();
        }
        let by = f.floor() as isize;
        if by != 0 {
            let (next, edge) = self
                .strip
                .move_rows(src, &mut self.cache, self.pos.first, by)?;
            self.pos.first = next;
            if edge {
                self.wheel = Default::default();
                return Ok(());
            }
        }
        // Never translate the last file row completely out of the viewport.
        if self.strip.at_end(self.pos.first, src.map.len) {
            self.wheel = Default::default();
        } else {
            self.wheel.phase = f - by as f32;
        }
        Ok(())
    }
    fn motion(
        &mut self,
        ui: &Ui,
        r: &Report,
        prefs: &Preferences,
        body: Rect,
        height: f32,
    ) -> Result<(), String> {
        let hovered = ui.rect_contains_pointer(body);
        let (points, lines, dt, interrupt) = ui.input(|input| {
            let mut px = 0.;
            let mut notches = 0.;
            let mut interrupt = input.pointer.any_pressed();
            for event in &input.events {
                match event {
                    egui::Event::MouseWheel {
                        unit,
                        delta,
                        modifiers,
                    } if hovered && !modifiers.ctrl && !modifiers.command && !modifiers.shift => {
                        match unit {
                            egui::MouseWheelUnit::Point => px -= delta.y,
                            egui::MouseWheelUnit::Line => notches -= delta.y,
                            egui::MouseWheelUnit::Page => px -= delta.y * body.height(),
                        }
                    }
                    egui::Event::Key { pressed: true, .. } => interrupt = true,
                    _ => {}
                }
            }
            (px, notches, input.stable_dt, interrupt)
        });
        if interrupt {
            self.wheel.pending = 0.;
        }
        if !points.is_finite() || !lines.is_finite() {
            return Ok(());
        }
        let map = Arc::clone(&self.map);
        let src = decode::Source {
            report: r,
            map: &map,
            mode: self.mode,
            prefs,
        };
        let mut direct = 0.;
        let detents = lines.trunc().clamp(-10., 10.) as i64;
        if detents != 0 {
            let logical = (self.wheel.phase + self.wheel.pending).round() as isize;
            let target =
                self.strip
                    .notch(src, &mut self.cache, self.pos.first, logical, detents)?;
            self.wheel.pending = target - self.wheel.phase;
        }
        if points.abs() > 0. || lines.fract() != 0. {
            let rows = points / height + lines.fract() * 3.;
            if points.abs() < 8. && detents == 0 {
                // Touchpad gestures are already paced by the OS. Don't feed
                // them through a second animation filter.
                self.wheel.pending = 0.;
                direct = rows;
            } else {
                self.wheel.pending = (self.wheel.pending + rows).clamp(-80., 80.);
            }
        }
        let delta = direct + self.wheel.tick(dt);
        self.move_view(src, delta)?;
        if self.wheel.pending != 0. {
            ui.ctx().request_repaint();
        }
        Ok(())
    }
    fn slider(
        &mut self,
        ui: &mut Ui,
        area: Rect,
        vertical: bool,
        current: f64,
        max: f64,
        step: f64,
        visible: f64,
    ) -> Option<f64> {
        if area.width() < 2. || area.height() < 2. {
            return None;
        }
        let (size, start, dir) = if vertical {
            (area.height(), area.top(), vec2(0., 1.))
        } else {
            (area.width(), area.left(), vec2(1., 0.))
        };
        let axis = |p: Pos2| if vertical { p.y } else { p.x };
        let make = |a: f32, n: f32| {
            if vertical {
                rect(area.left(), a, area.width(), n)
            } else {
                rect(a, area.top(), n, area.height())
            }
        };
        let btn = BAR.min(size / 3.);
        let length = size - 2. * btn;
        let thumb_size = ((visible / (max + visible).max(1.)) as f32 * length)
            .max(27.)
            .min(length);
        let extent = (length - thumb_size).max(0.);
        let thumb_start = start + btn + (current / max.max(1.)).clamp(0., 1.) as f32 * extent;
        let thumb = make(thumb_start, thumb_size);
        let id = ui.id().with(("asm-scroll", vertical));
        let resp = ui.interact(area, id, Sense::click_and_drag());
        let p = ui.painter();
        p.rect_filled(area, 0, Color32::from_gray(231));
        for (r, sign) in [(make(start, btn), -1.), (make(start + size - btn, btn), 1.)] {
            p.rect(
                r,
                0,
                Color32::from_gray(246),
                Stroke::new(1.0_f32, Color32::from_gray(192)),
                StrokeKind::Inside,
            );
            triangle(p, r.center(), dir * sign, Color32::DARK_GRAY);
        }
        p.rect(
            thumb,
            0,
            Color32::from_gray(if resp.dragged() { 220 } else { 249 }),
            Stroke::new(1.0_f32, Color32::from_gray(190)),
            StrokeKind::Inside,
        );
        if resp.drag_stopped() {
            self.scroll_drag = None;
        }
        let at = resp.interact_pointer_pos().map(axis)?;
        if resp.drag_started() {
            let origin = ui
                .input(|i| i.pointer.press_origin())
                .map(axis)
                .unwrap_or(at);
            if (thumb_start..=thumb_start + thumb_size).contains(&origin) {
                self.scroll_drag = Some((vertical, origin - thumb_start));
            }
        }
        if resp.dragged()
            && let Some((v, d)) = self.scroll_drag
            && v == vertical
            && extent > 0.
        {
            return Some(((at - start - btn - d) / extent).clamp(0., 1.) as f64 * max);
        }
        if resp.clicked() {
            let diff = if at < start + btn {
                -step
            } else if at > start + size - btn {
                step
            } else if at < thumb_start {
                -visible
            } else if at > thumb_start + thumb_size {
                visible
            } else {
                0.
            };
            return Some((current + diff).clamp(0., max));
        }
        None
    }
    pub(super) fn table(
        &mut self,
        ui: &mut Ui,
        r: &Report,
        prefs: &Preferences,
        area: Rect,
    ) -> Option<Action> {
        let font = prefs.font(4);
        let glyph = ui.fonts(|f| f.glyph_width(&font, '0')).max(4.).round();
        let height = (font.size + 3.).max(13.).ceil();
        let cols = Columns::new(glyph, self.map.wide, self.compact);
        let mut visible = area.shrink(1.);
        visible.max.x -= BAR;
        let hscroll = cols.total() > visible.width();
        if hscroll {
            visible.max.y -= BAR;
        }
        let mut body = visible;
        body.min.y += 20.;
        if body.height() < height {
            return None;
        }
        let count = (body.height() / height).floor().clamp(1., 512.) as usize;
        body.max.y = body.min.y + count as f32 * height;
        let old_extra = self.wheel.extra();
        self.refresh(r, prefs, count + old_extra);
        let old_pos = self.pos;
        let p = ui.painter().clone();
        p.rect(
            area,
            0,
            Color32::WHITE,
            Stroke::new(1.0_f32, widgets::EDGE),
            StrokeKind::Inside,
        );
        let max = self.map.len.saturating_sub(1);
        let bar = rect(visible.right(), visible.top(), BAR, visible.height());
        let scroll = self.slider(ui, bar, true, self.pos.first as f64, max as f64, 1., 10.);
        if let Some(at) = scroll {
            self.scroll(r, prefs, at.round() as u64);
        }
        let dx_max = (cols.total() - visible.width()).max(0.);
        self.horizontal = self.horizontal.clamp(0., dx_max);
        if hscroll {
            let bar = rect(visible.left(), visible.bottom(), visible.width(), BAR);
            if let Some(at) = self.slider(
                ui,
                bar,
                false,
                self.horizontal as f64,
                dx_max as f64,
                10.,
                visible.width() as f64,
            ) {
                self.horizontal = at as f32;
            }
            p.rect_filled(
                rect(bar.right(), bar.top(), BAR, BAR),
                0,
                Color32::from_gray(237),
            );
        }
        let mut action = None;
        if ui.is_enabled() {
            if self
                .menu_row
                .is_some_and(|off| !self.records.iter().any(|row| row.off == off))
            {
                self.menu_row = None;
            }
            if !ui.memory(|m| m.any_popup_open()) && self.menu_row.is_none() {
                if ui.rect_contains_pointer(visible) {
                    let dx = ui.input(|i| i.smooth_scroll_delta.x);
                    self.horizontal = (self.horizontal - dx).clamp(0., dx_max);
                }
                if scroll.is_none()
                    && self.scroll_drag.is_none()
                    && let Err(error) = self.motion(ui, r, prefs, visible, height)
                {
                    self.wheel = Default::default();
                    self.error = Some(error);
                }
                action = self.key(ui, r, prefs);
            } else {
                self.wheel.pending = 0.;
            }
        }
        if self.pos.first != old_pos.first || self.wheel.extra() != old_extra {
            self.refresh(r, prefs, count + self.wheel.extra());
        }
        let x = visible.left() - self.horizontal;
        let mut left = x;
        let clip = visible.intersect(ui.clip_rect());
        let painter = p.with_clip_rect(clip);
        for (i, (name, w)) in [
            ("", cols.arrow),
            (self.location.title(), cols.addr),
            ("", cols.label),
            ("Bytes", cols.bytes),
            ("Opcode", cols.opcode),
            ("Comment", cols.comment),
        ]
        .into_iter()
        .enumerate()
        {
            if w <= 0. {
                continue;
            }
            let box_ = rect(left, visible.top(), w, 20.);
            painter.rect(
                box_,
                2,
                Color32::from_gray(247),
                Stroke::new(1.0_f32, Color32::from_gray(176)),
                StrokeKind::Inside,
            );
            painter.with_clip_rect(box_.intersect(clip)).text(
                box_.left_center() + vec2(4., 0.),
                Align2::LEFT_CENTER,
                name,
                font.clone(),
                widgets::TEXT,
            );
            if i == 1
                && box_.intersects(clip)
                && ui
                    .interact(
                        box_.intersect(clip),
                        ui.id().with("asm-address"),
                        Sense::click(),
                    )
                    .on_hover_text("Address / offset / relative address")
                    .clicked()
            {
                self.location.cycle();
                ui.ctx().request_repaint();
            }
            left += w;
        }
        let body_clip = body.intersect(ui.clip_rect());
        let painter = p.with_clip_rect(body_clip);
        if let Some(reason) = &self.loading_error {
            painter.text(
                body.left_top() + vec2(4., 4.),
                Align2::LEFT_TOP,
                reason,
                FontId::proportional(12.),
                Color32::DARK_RED,
            );
            return action;
        }
        if self.map.len == 0 {
            painter.text(
                body.left_top() + vec2(4., 4.),
                Align2::LEFT_TOP,
                "Empty file.",
                FontId::proportional(12.),
                widgets::TEXT,
            );
            return action;
        }
        let records = self.records.clone();
        self.painted
            .prepare(ui, self.location, prefs, &font, &records);
        let top = body.top() - self.wheel.phase * height;
        for (i, row) in records.iter().enumerate() {
            let y = top + i as f32 * height;
            let line = rect(x, y, cols.total(), height);
            let hit = line.intersect(body_clip);
            if !hit.is_positive() {
                continue;
            }
            let resp = ui.interact(
                hit,
                ui.id().with(("insn", row.off)),
                Sense::click_and_drag(),
            );
            let rel = resp.interact_pointer_pos().map_or(0., |p| p.x - x);
            if resp.clicked()
                || resp.drag_started()
                || resp.secondary_clicked() && !self.pos.overlaps(row)
            {
                self.select(row.off, row.last(), ui.input(|i| i.modifiers.shift));
            }
            if resp.dragged()
                && let Some(pt) = resp.interact_pointer_pos()
            {
                let idx = ((pt.y - top) / height)
                    .floor()
                    .clamp(0., records.len().saturating_sub(1) as f32)
                    as usize;
                if let Some(end) = records.get(idx) {
                    self.select(end.off, end.last(), true);
                }
            }
            if resp.double_clicked() {
                if (cols.arrow..cols.arrow + cols.addr).contains(&rel) {
                    self.location = Location::This {
                        off: row.off,
                        address: row.addr,
                    };
                } else if rel >= cols.arrow + cols.addr + cols.label + cols.bytes
                    && let Some(at) = row.target
                {
                    self.go_to_target(at);
                }
                ui.ctx().request_repaint();
            }
            // egui 0.31 rebuilds a click response and loads/stores the menu
            // state for every context_menu call. Only the triggering row or
            // its already-open popup needs the interaction.
            if resp.secondary_clicked() || self.menu_row == Some(row.off) {
                resp.context_menu(|ui| {
                    if let Some(a) = self.menu(ui, r, row, prefs) {
                        action = Some(a);
                    }
                });
                self.menu_row = resp.context_menu_opened().then_some(row.off);
            }
            let selected = self.pos.overlaps(row);
            if selected {
                painter.rect_filled(
                    rect(x + cols.arrow, y, cols.total() - cols.arrow, height),
                    0,
                    Color32::from_gray(236),
                );
            }
            let a = rect(x + cols.arrow, y, cols.addr, height);
            let b = rect(a.right() + cols.label, y, cols.bytes, height);
            let o = rect(b.right(), y, cols.opcode, height);
            let glyphs = self.painted.get(&painter, row, &self.map, prefs, &font);
            draw_cell(&painter, a, cols.pad, &glyphs.address);
            draw_cell(&painter, b, cols.pad, &glyphs.bytes);
            draw_cell(&painter, o, cols.pad, &glyphs.code);
            if !self.compact
                && self.analyzed
                && i == 0
                && row.off == self.map.entry
                && self.map.entry != 0
            {
                let cell = rect(a.right(), y, cols.label, height);
                painter.with_clip_rect(cell.intersect(body_clip)).text(
                    cell.left_center() + vec2(3., 0.),
                    Align2::LEFT_CENTER,
                    "Entry point",
                    font.clone(),
                    widgets::TEXT,
                );
            }
            arrow(
                &painter,
                rect(x, y, cols.arrow, height),
                row,
                &records,
                height,
                top,
                selected,
            );
        }
        if old_pos != self.pos {
            ui.ctx().request_repaint();
        }
        action
    }
}
