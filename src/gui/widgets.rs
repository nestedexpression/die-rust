//! Qt Fusion geometry and the unmodified MIT-licensed icons from the pinned
//! DIE-engine f2cc3cfcc83b9e676a2c6891ddab74a1cce91a13 release (see icons/LICENSE.txt).
use eframe::egui::{
    self, Align2, Color32, Context, FontId, Rect, Response, Stroke, Ui, pos2, vec2,
};

#[path = "icon_texture.rs"]
mod icon_texture;

#[cfg(windows)]
#[path = "windows_labels.rs"]
mod windows_labels;

/// Draw device-aligned labels where the desktop font is available. Preserve
/// egui glyph support for multiline values, other operating systems and
/// selected custom typefaces that cannot be represented by the native face.
pub(crate) fn text(
    p: &egui::Painter,
    at: egui::Pos2,
    align: Align2,
    value: &str,
    font: FontId,
    color: Color32,
    bg: Color32,
) {
    draw_label(p, at, align, value, font, color, bg, None);
}

#[allow(clippy::too_many_arguments)]
fn draw_label(
    p: &egui::Painter,
    at: egui::Pos2,
    align: Align2,
    value: &str,
    font: FontId,
    color: Color32,
    _bg: Color32,
    _gradient: Option<f32>,
) {
    if value.is_empty() {
        return;
    }
    #[cfg(all(windows, not(test)))]
    if windows_labels::draw(
        p,
        at,
        align,
        value,
        &font,
        color,
        _bg,
        _gradient.map(|height| (height, windows_labels::Backdrop::Button)),
    ) {
        return;
    }
    p.text(at, align, value, font, color);
}

/// Fusion's tree and table headings are one device row apart at 96 DPI.
/// Painting and anti-aliased text use the same gradient to avoid a halo.
pub(crate) fn header_shades(lines: usize) -> &'static [u8] {
    if lines == 19 {
        &[
            251, 251, 250, 249, 248, 248, 247, 246, 245, 242, 241, 240, 240, 239, 239, 238, 237,
            231, 171,
        ]
    } else {
        &[
            251, 251, 250, 249, 249, 248, 247, 246, 246, 245, 241, 241, 240, 240, 239, 238, 238,
            237, 231, 171,
        ]
    }
}
pub(crate) fn header_text(
    p: &egui::Painter,
    at: egui::Pos2,
    align: Align2,
    value: &str,
    font: &FontId,
    _height: f32,
) {
    #[cfg(all(windows, not(test)))]
    if windows_labels::draw(
        p,
        at,
        align,
        value,
        font,
        TEXT,
        WINDOW,
        Some((
            _height,
            windows_labels::Backdrop::Header(if _height < 19.5 { 19 } else { 20 }),
        )),
    ) {
        return;
    }
    p.text(at, align, value, font.clone(), TEXT);
}

fn button_gray(y: i32, height: i32) -> u8 {
    if y == height - 2 {
        return 239;
    }
    (255. - 18. * (y as f32 + 1.) / (height as f32 - 0.5).max(1.))
        .round()
        .clamp(237., 255.) as u8
}

pub(crate) const WINDOW: Color32 = Color32::from_gray(240);
pub(crate) const TEXT: Color32 = Color32::BLACK;
pub(crate) const EDGE: Color32 = Color32::from_gray(185);
pub(crate) const DISABLED: Color32 = Color32::from_gray(120);
pub(crate) const HIGHLIGHT: Color32 = Color32::from_rgb(0, 120, 215);

pub(crate) fn configure(ctx: &Context) {
    ctx.set_theme(egui::Theme::Light);
    let mut v = egui::Visuals::light();
    v.panel_fill = WINDOW;
    v.window_fill = WINDOW;
    v.extreme_bg_color = Color32::WHITE;
    v.faint_bg_color = Color32::from_gray(233);
    v.selection.bg_fill = HIGHLIGHT;
    v.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, EDGE);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    for state in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        state.corner_radius = egui::CornerRadius::same(3);
        state.bg_stroke = Stroke::new(1.0_f32, Color32::from_gray(161));
        state.fg_stroke = Stroke::new(1.0_f32, TEXT);
        state.bg_fill = Color32::from_gray(248);
        state.weak_bg_fill = Color32::from_gray(245);
        state.expansion = 0.;
    }
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, HIGHLIGHT);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(229, 241, 251);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(203, 228, 251);
    v.window_corner_radius = egui::CornerRadius::same(2);
    v.window_stroke = Stroke::new(1.0_f32, EDGE);
    ctx.set_visuals(v);
    ctx.style_mut(|style| {
        style.animation_time = 0.;
        style.spacing.item_spacing = vec2(6., 6.);
        style.spacing.button_padding = vec2(6., 3.);
        style.spacing.interact_size = vec2(20., 23.);
        style.spacing.icon_width = 13.;
        style.spacing.icon_width_inner = 8.;
        style.spacing.combo_width = 60.;
        style.spacing.window_margin = egui::Margin::same(9);
        style.spacing.menu_margin = egui::Margin::same(4);
        for kind in [egui::TextStyle::Body, egui::TextStyle::Button] {
            style.text_styles.insert(kind, FontId::proportional(12.));
        }
        style
            .text_styles
            .insert(egui::TextStyle::Monospace, FontId::monospace(13.));
        style
            .text_styles
            .insert(egui::TextStyle::Heading, FontId::proportional(14.));
    });
}

// Keep the large illustration and individual tool glyphs lazy.
pub(crate) struct Icons {
    ctx: Context,
    about: std::cell::OnceCell<egui::TextureHandle>,
}
impl Icons {
    pub(crate) fn new(ctx: &Context) -> Self {
        Self {
            ctx: ctx.clone(),
            about: Default::default(),
        }
    }
    pub(crate) fn image(&self, name: &str) -> &egui::TextureHandle {
        debug_assert_eq!(name, "about");
        self.about.get_or_init(|| {
            let rgba = eframe::icon_data::from_png_bytes(include_bytes!("icons/about.png"))
                .expect("Invalid built-in PNG");
            let image = egui::ColorImage::from_rgba_unmultiplied(
                [rgba.width as usize, rgba.height as usize],
                &rgba.rgba,
            );
            self.ctx
                .load_texture("about", image, egui::TextureOptions::LINEAR)
        })
    }

    pub(crate) fn button(
        &self,
        ui: &mut Ui,
        r: Rect,
        icon: &str,
        label: &str,
        enabled: bool,
    ) -> Response {
        draw_button(ui, r, icon, label, enabled)
    }
}

/// A fixed-geometry Fusion push button; caller controls placement, label,
/// and disabled state. The same renderer is used by primary and child controls.
pub(crate) fn button(ui: &mut Ui, r: Rect, label: &str, enabled: bool) -> Response {
    draw_button(ui, r, "", label, enabled)
}

/// QCheckBox draws a 14-pixel indicator and a five-pixel label gap. Truncate
/// the label at its actual layout boundary (compact Strings panes can be
/// narrower than all of the filter captions). Preserve keyboard activation,
/// accessibility and Response::changed for the caller's scan scheduling.
pub(crate) fn checkbox(ui: &mut Ui, r: Rect, label: &str, checked: &mut bool) -> Response {
    let enabled = ui.is_enabled();
    let mut response = ui.interact(
        r,
        ui.make_persistent_id(("fusion-check", label, r.min.x.to_bits(), r.min.y.to_bits())),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    if enabled && response.clicked() {
        *checked = !*checked;
        response.mark_changed();
    }
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::Checkbox, enabled, *checked, label)
    });
    let p = paint(ui).with_clip_rect(r.intersect(ui.clip_rect()));
    let tick = rect(r.left(), (r.center().y - 7.5).floor(), 14., 14.);
    let hover = enabled && (response.hovered() || response.has_focus());
    let edge = if hover {
        HIGHLIGHT
    } else {
        Color32::from_gray(189)
    };
    let base = if !enabled {
        WINDOW
    } else if response.is_pointer_button_down_on() {
        Color32::from_rgb(201, 226, 245)
    } else {
        Color32::WHITE
    };
    p.rect(
        tick,
        1,
        base,
        Stroke::new(1.0_f32, edge),
        egui::StrokeKind::Inside,
    );
    p.rect_filled(
        rect(tick.left() + 1., tick.top() + 1., 12., 1.),
        0,
        if hover {
            Color32::from_rgb(209, 225, 237)
        } else {
            WINDOW
        },
    );
    let color = if enabled { TEXT } else { DISABLED };
    if *checked {
        p.add(egui::Shape::line(
            vec![
                tick.min + vec2(3.65, 7.03),
                tick.min + vec2(5.96, 11.25),
                tick.min + vec2(9.98, 3.25),
            ],
            Stroke::new(1.75_f32, color),
        ));
    }
    let at = pos2(tick.right() + 5., r.center().y - 0.5);
    text(
        &p,
        at,
        Align2::LEFT_CENTER,
        label,
        controls(ui),
        color,
        WINDOW,
    );
    if response.has_focus() {
        let start = at.x;
        let width = p
            .layout_no_wrap(label.to_owned(), controls(ui), color)
            .size()
            .x
            .min(r.right() - start);
        if width > 0. {
            p.rect_stroke(
                rect(start - 2., r.center().y - 9., width + 4., 18.),
                1,
                Stroke::new(1.0_f32, HIGHLIGHT),
                egui::StrokeKind::Inside,
            );
        }
    }
    response
}

fn draw_button(ui: &mut Ui, r: Rect, icon: &str, label: &str, enabled: bool) -> Response {
    let enabled = enabled && ui.is_enabled();
    let id = ui.make_persistent_id((label, icon, r.left().round() as i32, r.top().round() as i32));
    let resp = ui.interact(
        r,
        id,
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    resp.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::WidgetType::Button,
            enabled,
            if label.is_empty() { icon } else { label },
        )
    });
    let hover = enabled && (resp.hovered() || resp.has_focus());
    let down = enabled && resp.is_pointer_button_down_on();
    let p = paint(ui);
    fusion_frame(&p, r, enabled, hover, down);
    let clip = p.with_clip_rect(r.shrink(1.).intersect(p.clip_rect()));
    let font = controls(ui);
    let (origin, rendered) =
        if icon_texture::asset(icon).is_some() && r.width() >= 16. && r.height() >= 14. {
            let side = r.height().min(16.);
            let gap = if label.is_empty() { 0. } else { 4. };
            let available = (r.width() - 6. - side - gap).max(0.);
            let rendered = if text_width(ui, label, &font) <= available {
                std::borrow::Cow::Borrowed(label)
            } else {
                std::borrow::Cow::Owned(elide(ui, label, &font, available))
            };
            let width = text_width(ui, &rendered, &font);
            let gap = if rendered.is_empty() { 0. } else { gap };
            let x = r.center().x - (side + gap + width) * 0.5;
            let icon_rect = rect(x, r.center().y - side * 0.5, side, side);
            draw_icon(ui, &clip, icon, icon_rect, enabled);
            (pos2(x + side + gap + width * 0.5, r.center().y), rendered)
        } else {
            (r.center(), std::borrow::Cow::Borrowed(label))
        };
    if !rendered.is_empty() {
        draw_label(
            &clip,
            origin,
            Align2::CENTER_CENTER,
            &rendered,
            font,
            if enabled { TEXT } else { DISABLED },
            Color32::from_gray(if down { 221 } else { 245 }),
            (!down && !hover).then_some(r.height()),
        );
    }
    resp
}

pub(crate) fn icon_button(
    ui: &mut Ui,
    r: Rect,
    name: &str,
    label: &str,
    enabled: bool,
) -> Response {
    draw_button(ui, r, name, label, enabled)
}

/// Paint a stock icon in the supplied box, without allocating hit-test space.
pub(crate) fn paint_icon(ui: &Ui, name: &str, target: Rect, enabled: bool) -> bool {
    draw_icon(ui, &paint(ui), name, target, enabled && ui.is_enabled())
}

fn draw_icon(ui: &Ui, p: &egui::Painter, name: &str, target: Rect, enabled: bool) -> bool {
    if !target.is_positive() || !target.intersects(p.clip_rect()) {
        return false;
    }
    let Some(texture) = icon_texture::texture(ui, name, enabled) else {
        return false;
    };
    let scale = ui.ctx().pixels_per_point();
    let min = (target.min.to_vec2() * scale).round() / scale;
    p.image(
        texture.id(),
        Rect::from_min_size(min.to_pos2(), target.size()),
        Rect::from_min_max(pos2(0., 0.), pos2(1., 1.)),
        Color32::WHITE,
    );
    true
}

fn fixed_pitch_glyph(c: char) -> bool {
    matches!(c as u32,0x20..=0x7e | 0xa0..=0x2ff | 0x370..=0x52f | 0x2000..=0x206f)
}

/// Measure in logical points. Fixed-pitch Windows tables use the same
/// device-pixel advance as the native Courier renderer, not an egui estimate.
pub(crate) fn text_width(ui: &Ui, value: &str, font: &FontId) -> f32 {
    if value.is_empty() {
        return 0.;
    }
    #[cfg(windows)]
    if let Some(width) = windows_labels::measure(ui.ctx(), value, font) {
        return width;
    }
    ui.painter()
        .layout_no_wrap(value.to_owned(), font.clone(), TEXT)
        .size()
        .x
}

/// Qt ElideRight for a single display label. Preserve UTF-8 boundaries and
/// avoid rasterizing an unbounded string when only a short prefix is visible.
pub(crate) fn elide(ui: &Ui, value: &str, font: &FontId, max_width: f32) -> String {
    if value.is_empty() || max_width <= 0. || max_width.is_nan() {
        return String::new();
    }
    let ellipsis = "…";
    if font.family == egui::FontFamily::Monospace {
        let step = text_width(ui, "M", font).max(0.1);
        let capacity = ((max_width + 0.001) / step).floor() as usize;
        if capacity == 0 {
            return String::new();
        }
        // Stop inspecting the source as soon as the first clipped glyph is
        // known. Long, single-line data must not delay horizontal scrolling.
        let mut end = 0;
        let mut chars = value.char_indices();
        for index in 0..=capacity {
            let Some((at, ch)) = chars.next() else {
                return value.to_owned();
            };
            if !fixed_pitch_glyph(ch) {
                break;
            }
            if index == capacity {
                return format!("{}{ellipsis}", &value[..end]);
            }
            end = at;
        }
    }
    let bounds: Vec<_> = value.char_indices().map(|(i, _)| i).take(4096).collect();
    if bounds.len() < 4096 && text_width(ui, value, font) <= max_width {
        return value.to_owned();
    }
    let room = max_width - text_width(ui, ellipsis, font);
    if room < 0. {
        return String::new();
    }
    if bounds.is_empty() {
        return ellipsis.to_owned();
    }
    let mut low = 0;
    let mut high = bounds.len();
    while low + 1 < high {
        let mid = low + (high - low) / 2;
        if text_width(ui, &value[..bounds[mid]], font) <= room {
            low = mid;
        } else {
            high = mid;
        }
    }
    let end = bounds[low];
    format!("{}{ellipsis}", &value[..end])
}

pub(crate) fn controls(ui: &Ui) -> FontId {
    egui::TextStyle::Body.resolve(ui.style())
}
pub(crate) fn rect(x: f32, y: f32, w: f32, h: f32) -> Rect {
    Rect::from_min_size(pos2(x, y), vec2(w.max(1.), h.max(1.)))
}

fn paint(ui: &Ui) -> egui::Painter {
    let mut p = ui.painter().clone();
    p.set_fade_to_color(None);
    p
}

pub(crate) fn fusion_frame(p: &egui::Painter, r: Rect, enabled: bool, hover: bool, down: bool) {
    let edge = if hover {
        HIGHLIGHT
    } else if enabled {
        Color32::from_gray(171)
    } else {
        Color32::from_gray(197)
    };
    let scale = p.ctx().pixels_per_point();
    let height = (r.height() * scale).round().clamp(2., 4096.) as i32;
    let mut mesh = egui::epaint::Mesh::default();
    let inner = r.shrink(1.);
    let flat = !down && !hover;
    // A Fusion button is a vertical gradient plus a thin inset highlight.
    // Quantize once per device row to avoid interpolation-space differences
    // between the Windows paint engine and OpenGL.
    for row in 1..height - 1 {
        let gray = if flat {
            button_gray(row, height)
        } else {
            let t = row as f32 / height as f32;
            if down {
                (215. + 13. * t) as u8
            } else {
                (255. - 20. * t) as u8
            }
        };
        let row_rect = Rect::from_min_max(
            pos2(inner.left(), r.top() + row as f32 / scale),
            pos2(inner.right(), r.top() + (row + 1) as f32 / scale),
        );
        mesh.add_colored_rect(row_rect, Color32::from_gray(gray));
        // A 30/255 white inset over the gradient. Compute its final channel
        // value directly, so the two sides don't depend on sRGB blending.
        if flat && row > 1 && row < height - 2 && row_rect.width() > 2. {
            let shade = gray + (((255 - gray) as u16 * 30 + 127) / 255) as u8;
            if shade != gray {
                let w = 1.0 / scale;
                for x in [row_rect.left(), row_rect.right() - w] {
                    mesh.add_colored_rect(
                        Rect::from_min_size(pos2(x, row_rect.top()), vec2(w, row_rect.height())),
                        Color32::from_gray(shade),
                    );
                }
            }
        }
    }
    p.add(mesh);
    p.rect_stroke(r, 3, Stroke::new(1.0_f32, edge), egui::StrokeKind::Inside);
}

pub(crate) fn border(ui: &Ui, r: Rect) {
    group_frame(ui, r, false);
}

fn group_frame(ui: &Ui, r: Rect, nested: bool) {
    let p = paint(ui);
    let fill = Color32::from_gray(if nested { 234 } else { 237 });
    p.rect(
        r,
        2,
        fill,
        Stroke::new(1.0_f32, Color32::from_gray(if nested { 214 } else { 216 })),
        egui::StrokeKind::Inside,
    );
    p.rect_stroke(
        r.shrink(1.),
        1,
        Stroke::new(1.0_f32, Color32::from_gray(if nested { 230 } else { 233 })),
        egui::StrokeKind::Inside,
    );
}

pub(crate) fn group(ui: &Ui, r: Rect, title: &str) -> Rect {
    labeled_group(ui, r, title, false, ui.is_enabled())
}

pub(crate) fn nested_group(ui: &Ui, r: Rect, title: &str, enabled: bool) -> Rect {
    labeled_group(ui, r, title, true, enabled && ui.is_enabled())
}

fn labeled_group(ui: &Ui, r: Rect, title: &str, nested: bool, enabled: bool) -> Rect {
    let p = paint(ui);
    text(
        &p,
        r.left_top() + vec2(0., if nested { 0. } else { 1. }),
        Align2::LEFT_TOP,
        title,
        controls(ui),
        if enabled { TEXT } else { DISABLED },
        if nested {
            Color32::from_gray(237)
        } else {
            WINDOW
        },
    );
    let body = Rect::from_min_max(r.min + vec2(1., 18.), r.max);
    group_frame(ui, body, nested);
    let mut content = body.shrink(4.);
    content.max -= vec2(1., 1.);
    content
}

pub(crate) fn edit_frame(ui: &Ui, r: Rect, focused: bool) {
    let p = paint(ui);
    let fill = if ui.is_enabled() {
        Color32::WHITE
    } else {
        WINDOW
    };
    let edge = if focused {
        Color32::from_rgb(65, 173, 255)
    } else {
        Color32::from_gray(171)
    };
    p.rect(
        r,
        2,
        fill,
        Stroke::new(1.0_f32, edge),
        egui::StrokeKind::Inside,
    );
    if focused {
        p.rect_stroke(
            r.shrink(1.),
            1,
            Stroke::new(1.0_f32, Color32::from_rgb(225, 242, 255)),
            egui::StrokeKind::Inside,
        );
    }
    p.rect_filled(
        rect(r.left() + 2., r.top() + 1., r.width() - 4., 1.),
        0,
        if focused {
            Color32::from_rgb(209, 225, 237)
        } else if ui.is_enabled() {
            Color32::from_gray(237)
        } else {
            Color32::from_gray(223)
        },
    );
}

pub(crate) fn field(ui: &mut Ui, r: Rect, text: &str, mono: bool) {
    let p = paint(ui);
    edit_frame(ui, r, false);
    let font = if mono
        && cfg!(windows)
        && ui.fonts(|f| {
            f.families()
                .contains(&egui::FontFamily::Name("qt-bold".into()))
        }) {
        FontId::new(12., egui::FontFamily::Name("qt-bold".into()))
    } else {
        controls(ui)
    };
    self::text(
        &p.with_clip_rect(r.shrink(1.).intersect(p.clip_rect())),
        r.center() - vec2(0.5, 0.),
        Align2::CENTER_CENTER,
        text,
        font,
        if ui.is_enabled() { TEXT } else { DISABLED },
        if ui.is_enabled() {
            Color32::WHITE
        } else {
            WINDOW
        },
    );
    if !text.is_empty() {
        let resp = ui
            .interact(
                r,
                ui.make_persistent_id(("field", r.min.x.to_bits(), r.min.y.to_bits())),
                egui::Sense::click(),
            )
            .on_hover_text(text);
        if resp.double_clicked() {
            ui.ctx().copy_text(text.to_owned());
        }
        resp.context_menu(|ui| {
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(text.to_owned());
                ui.close_menu();
            }
        });
    }
}

pub(crate) fn inside<R>(ui: &mut Ui, r: Rect, id: &str, draw: impl FnOnce(&mut Ui) -> R) -> R {
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .id_salt(id)
            .max_rect(r)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    child.set_clip_rect(r.intersect(ui.clip_rect()));
    draw(&mut child)
}

pub(crate) fn combo<R>(
    ui: &mut Ui,
    r: Rect,
    id: &str,
    label: &str,
    show: impl FnOnce(&mut Ui) -> R,
) -> Option<R> {
    inside(ui, r, id, |ui| {
        let enabled = ui.is_enabled();
        let response = ui.interact(
            r,
            ui.make_persistent_id((id, "combo-rect")),
            egui::Sense::click(),
        );
        let popup = ui.make_persistent_id((id, "popup"));
        if response.clicked() {
            ui.memory_mut(|m| m.toggle_popup(popup));
        }
        let opened = ui.memory(|m| m.is_popup_open(popup));
        #[cfg(any(debug_assertions, feature = "gui-capture"))]
        if opened && ui.ctx().viewport_id() == egui::ViewportId::ROOT {
            let suffix = match id {
                "flags" => Some("main-flags"),
                "database" => Some("main-database"),
                "Include tags" => Some("main-include"),
                "Exclude tags" => Some("main-exclude"),
                "file-type" | "nfd-file-type" => Some("main-filetype"),
                "scan-engine" => Some("main-scan"),
                _ => None,
            };
            if let Some(key) = suffix {
                ui.data_mut(|d| d.insert_temp(egui::Id::new("root-popup-capture"), key.to_owned()));
            }
        }
        let p = paint(ui);
        fusion_frame(
            &p,
            r,
            enabled,
            enabled && (response.hovered() || response.has_focus()),
            opened,
        );
        let arrow = pos2(r.right() - 11.5, r.center().y);
        p.add(egui::Shape::convex_polygon(
            vec![
                arrow + vec2(-4., -2.),
                arrow + vec2(4., -2.),
                arrow + vec2(0., 2.),
            ],
            Color32::from_gray(if enabled { 92 } else { 163 }),
            Stroke::NONE,
        ));
        let size = if r.width() < 98. && label.len() > 10 {
            11.
        } else {
            12.
        };
        draw_label(
            &p.with_clip_rect(
                Rect::from_min_max(r.left_top(), pos2(r.right() - 15., r.bottom()))
                    .intersect(p.clip_rect()),
            ),
            pos2(r.left() + 5., r.center().y),
            Align2::LEFT_CENTER,
            label,
            {
                let mut f = controls(ui);
                if size < 12. {
                    f.size = (f.size - 1.).max(8.);
                }
                f
            },
            if enabled { TEXT } else { DISABLED },
            Color32::from_gray(245),
            (!opened && !response.hovered()).then_some(r.height()),
        );
        response
            .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::ComboBox, enabled, label));
        let many = matches!(id, "flags" | "database" | "Include tags" | "Exclude tags");
        let close = if many {
            egui::PopupCloseBehavior::CloseOnClickOutside
        } else {
            egui::PopupCloseBehavior::CloseOnClick
        };
        egui::popup_above_or_below_widget(
            ui,
            popup,
            &response,
            if response.rect.center().y > ui.ctx().screen_rect().center().y {
                egui::AboveOrBelow::Above
            } else {
                egui::AboveOrBelow::Below
            },
            close,
            |ui| {
                ui.set_min_width(r.width().max(105.) - 8.);
                ui.spacing_mut().item_spacing.y = if many { 0. } else { 1. };
                if many {
                    ui.spacing_mut().interact_size.y = 15.;
                    ui.spacing_mut().button_padding.y = 0.;
                    let _ = ui.add_sized(
                        [r.width() - 8., 15.],
                        egui::SelectableLabel::new(true, label),
                    );
                }
                egui::ScrollArea::vertical()
                    .max_height(if many {
                        (ui.ctx().screen_rect().height() - 60.).clamp(120., 810.)
                    } else {
                        280.
                    })
                    .show(ui, show)
                    .inner
            },
        )
    })
}

#[cfg(test)]
mod binary_control_tests {
    use super::*;
    use egui::{CentralPanel, Event, PointerButton, RawInput, ViewportId};

    #[test]
    fn readonly_and_reload_hit_testing() {
        let ctx = Context::default();
        configure(&ctx);
        let mut readonly = false;
        let mut frame = |pointer: Option<(egui::Pos2, bool)>, enabled: bool| {
            let mut input = RawInput {
                screen_rect: Some(rect(0., 0., 815., 486.)),
                ..Default::default()
            };
            if let Some((pos, pressed)) = pointer {
                input.events.extend([
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed,
                        modifiers: Default::default(),
                    },
                ]);
            }
            let mut flags = (false, false, false);
            let _output = ctx.run(input, |ctx| {
                CentralPanel::default().show(ctx, |ui| {
                    let reload = button(ui, rect(11., 11., 50., 22.), "Reload", enabled);
                    if !enabled {
                        ui.disable();
                    }
                    let check = checkbox(ui, rect(730., 11., 74., 22.), "Readonly", &mut readonly);
                    flags = (readonly, check.changed(), reload.clicked());
                });
            });
            flags
        };
        let indicator = pos2(737., 21.);
        let label = pos2(780., 24.);
        let reload = pos2(35., 19.);
        assert_eq!(frame(None, true), (false, false, false));
        assert_eq!(frame(Some((indicator, true)), true), (false, false, false));
        assert_eq!(frame(Some((indicator, false)), true), (true, true, false));
        assert_eq!(frame(Some((label, true)), true), (true, false, false));
        assert_eq!(frame(Some((label, false)), true), (false, true, false));
        assert_eq!(frame(Some((reload, true)), true), (false, false, false));
        assert_eq!(frame(Some((reload, false)), true), (false, false, true));
        frame(None, false);
        for at in [label, indicator, reload] {
            for down in [true, false] {
                assert_eq!(frame(Some((at, down)), false), (false, false, false));
            }
        }
    }

    #[test]
    fn fixed_pitch_mixed_scripts_elision_at_client_scales() {
        for scale in [1.0, 1.25, 1.5, 2.0] {
            let ctx = Context::default();
            configure(&ctx);
            let mut input = RawInput::default();
            input
                .viewports
                .get_mut(&ViewportId::ROOT)
                .unwrap()
                .native_pixels_per_point = Some(scale);
            let _output = ctx.run(input, |ctx| {
                CentralPanel::default().show(ctx, |ui| {
                    let font = FontId::monospace(13.);
                    let pitch = text_width(ui, "M", &font);
                    let latin_cyrillic = "a\u{411}\u{410}eZ";
                    assert_eq!(elide(ui, latin_cyrillic, &font, pitch * 5.), latin_cyrillic);
                    assert_eq!(
                        elide(ui, latin_cyrillic, &font, pitch * 3.),
                        "a\u{411}\u{2026}"
                    );
                    assert_eq!(elide(ui, latin_cyrillic, &font, pitch), "\u{2026}");
                    assert_eq!(elide(ui, latin_cyrillic, &font, pitch * 0.9), "");
                    assert_eq!(elide(ui, latin_cyrillic, &font, 0.), "");
                    #[cfg(windows)]
                    {
                        let face = strata_winui::text::Face::Courier;
                        let extent = strata_winui::text::measure(
                            latin_cyrillic,
                            face,
                            (13. * scale).round() as i32,
                        )
                        .unwrap();
                        assert!((pitch * 5. * scale - extent[0] as f32).abs() < 0.01);
                        if scale == 1. {
                            assert_eq!(pitch, 8.);
                        }
                    }
                });
            });
        }
    }
}
