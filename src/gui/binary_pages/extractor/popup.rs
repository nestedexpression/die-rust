//! Qt-style combo popups. Use an owned, undecorated child for the full
//! options list so the 452px dropdown isn't cut off by a 486px inspector.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Which {
    Type,
    Map,
    Mode,
    Options,
}

pub(super) struct Menu {
    kind: Which,
    position: egui::Pos2,
    size: egui::Vec2,
    index: usize,
    focused: bool,
}

fn button(ui: &mut Ui, r: Rect, kind: Which, label: &str, enabled: bool, opened: bool) -> bool {
    let response = ui.interact(
        r,
        ui.make_persistent_id(("extractor-combo", kind as u8)),
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let p = ui.painter();
    widgets::fusion_frame(
        p,
        r,
        enabled,
        enabled && (response.hovered() || response.has_focus()),
        opened,
    );
    let at = r.right_center() - vec2(11.5, 0.);
    p.add(egui::Shape::convex_polygon(
        vec![at + vec2(-4., -2.), at + vec2(4., -2.), at + vec2(0., 2.)],
        Color32::from_gray(if enabled { 92 } else { 163 }),
        Stroke::NONE,
    ));
    text(
        &p.with_clip_rect(r.intersect(ui.clip_rect())),
        r.left_center() + vec2(5., 0.),
        Align2::LEFT_CENTER,
        label,
        widgets::controls(ui),
        if enabled { TEXT } else { widgets::DISABLED },
        Color32::from_gray(245),
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::ComboBox, enabled, label));
    let hint = match kind {
        Which::Type => "Type",
        Which::Mode | Which::Map => "Mode",
        Which::Options => "Options",
    };
    enabled && response.on_hover_text(hint).clicked()
}

pub(super) fn combos(
    ui: &mut Ui,
    p: BpRect,
    e: &mut State,
    types: &[&str],
    next_type: &mut usize,
    label: &str,
    map: &str,
) {
    // XExtractorWidget::setData creates the Mode/Options lists once for
    // the initial file. Choosing Binary in a PE leaves its extra option row.
    let with_format = types.first().is_some_and(|t| can_format(t));
    let mode = ["Heuristic", "Format", "Raw"][e.settings.mode];
    let room = (p.0.width() - 256.).max(60.);
    let w = room.min((room * 0.5).round().max(309.));
    let buttons = [
        (
            Which::Type,
            p.at(0., 0., 120., 23.),
            label,
            true,
            types.len(),
        ),
        (Which::Map, p.at(126., 0., 120., 23.), map, true, 1),
        (
            Which::Mode,
            p.at(0., 29., 120., 23.),
            mode,
            true,
            if with_format { 3 } else { 2 },
        ),
        (
            Which::Options,
            p.at(171., 29., w, 23.),
            "Options",
            !e.settings.all,
            if with_format { 31 } else { 30 },
        ),
    ];
    let mut just_opened = false;
    for (kind, r, text, enabled, count) in buttons {
        let open = e.menu.as_ref().is_some_and(|m| m.kind == kind);
        if button(ui, r, kind, text, enabled, open) {
            just_opened = true;
            e.sequence = e.sequence.wrapping_add(1);
            let options = kind == Which::Options;
            let size = vec2(
                if options {
                    r.width().max(346.)
                } else {
                    r.width()
                },
                count as f32 * if options { 15. } else { 23. } + 2.,
            );
            let index = match kind {
                Which::Type if types.len() > 1 => {
                    if *next_type == 0 {
                        types.len() - 1
                    } else {
                        *next_type - 1
                    }
                }
                Which::Mode if !with_format && e.settings.mode == 2 => 1,
                Which::Mode => e.settings.mode,
                _ => 0,
            };
            let pos = ui
                .ctx()
                .input(|i| i.viewport().inner_rect.map_or(egui::Pos2::ZERO, |s| s.min))
                + r.left_bottom().to_vec2();
            e.menu = if open {
                None
            } else {
                Some(Menu {
                    kind,
                    position: pos,
                    size,
                    index,
                    focused: false,
                })
            };
        }
    }
    if !just_opened && ui.input(|i| i.pointer.any_pressed() || i.key_pressed(egui::Key::Escape)) {
        e.menu = None;
    }
    let Some(m) = e.menu.as_mut() else {
        return;
    };
    let size = m.size;
    let vp = egui::ViewportId::from_hash_of(("extractor-menu", m.kind as u8));
    let mut close = false;
    let id = egui::ViewportBuilder::default()
        .with_title("BinaryFacet")
        .with_app_id("BinaryFacet")
        .with_taskbar(false)
        .with_decorations(false)
        .with_resizable(false)
        .with_position(m.position)
        .with_inner_size(size)
        .with_drag_and_drop(false)
        .with_clamp_size_to_monitor_size(true);
    ui.ctx().show_viewport_immediate(vp, id, |ctx, class| {
        if ctx.input(|i| i.key_pressed(egui::Key::Escape) || i.viewport().close_requested()) {
            close = true;
            return;
        }
        if class != egui::ViewportClass::Embedded {
            let focus = ctx.input(|i| i.focused);
            if m.focused && !focus {
                close = true;
                return;
            }
            m.focused |= focus;
        }
        let mut content = |ui: &mut Ui| {
            let bounds = Rect::from_min_size(ui.max_rect().min, size);
            ui.painter().rect(
                bounds,
                0,
                Color32::WHITE,
                Stroke::new(1.0_f32, Color32::from_gray(149)),
                egui::StrokeKind::Inside,
            );
            let options = m.kind == Which::Options;
            let step = if options { 15. } else { 23. };
            let count = ((size.y - 2.) / step) as usize;
            if ui.input(|i| i.key_pressed(egui::Key::Home)) {
                m.index = 0;
            }
            if ui.input(|i| i.key_pressed(egui::Key::End)) {
                m.index = count - 1;
            }
            if ui.input(|i| i.key_pressed(egui::Key::ArrowDown)) {
                m.index = (m.index + 1).min(count - 1);
            }
            if ui.input(|i| i.key_pressed(egui::Key::ArrowUp)) {
                m.index = m.index.saturating_sub(1);
            }
            for i in 0..count {
                let r = rect(
                    bounds.left() + 1.,
                    bounds.top() + 1. + i as f32 * step,
                    size.x - 2.,
                    step,
                );
                let mut key = i;
                let (name, help) = match m.kind {
                    Which::Type => {
                        key = if i + 1 == types.len() { 0 } else { i + 1 };
                        (types[key], "Type")
                    }
                    Which::Map => (map, "Mode"),
                    Which::Mode => {
                        if !with_format && i == 1 {
                            key = 2;
                        }
                        (["Heuristic", "Format", "Raw"][key], "Mode")
                    }
                    Which::Options if i == 0 => ("Options", "Options"),
                    Which::Options => {
                        key = if with_format { i - 1 } else { i };
                        (OPTIONS[key].1, OPTIONS[key].2)
                    }
                };
                let response = ui.interact(
                    r,
                    ui.make_persistent_id(("extract-menu-item", i)),
                    Sense::click(),
                );
                if response.hovered() && ui.input(|i| i.pointer.delta() != egui::Vec2::ZERO) {
                    m.index = i;
                }
                let checked = options && i != 0;
                let selected = m.index == i;
                let bg = if selected {
                    widgets::HIGHLIGHT
                } else {
                    Color32::WHITE
                };
                if selected {
                    let width = if options {
                        (name.chars().count() as f32 * 6.8 + if checked { 23. } else { 1. })
                            .min(r.width())
                    } else {
                        r.width()
                    };
                    ui.painter()
                        .rect_filled(Rect::from_min_size(r.min, vec2(width, step)), 0, bg);
                }
                if checked {
                    let mark = rect(r.left() + 3., r.top(), 14., 14.);
                    ui.painter().rect(
                        mark,
                        0,
                        Color32::WHITE,
                        Stroke::new(1.0_f32, widgets::EDGE),
                        egui::StrokeKind::Inside,
                    );
                    if e.settings.selected[key] {
                        ui.painter().add(egui::Shape::line(
                            vec![
                                mark.min + vec2(3.5, 6.),
                                mark.min + vec2(6., 10.),
                                mark.min + vec2(10.5, 3.),
                            ],
                            Stroke::new(1.75_f32, TEXT),
                        ));
                    }
                }
                text(
                    ui.painter(),
                    r.left_center() + vec2(if checked { 23. } else { 4. }, 0.),
                    Align2::LEFT_CENTER,
                    name,
                    widgets::controls(ui),
                    if selected { Color32::WHITE } else { TEXT },
                    bg,
                );
                if response.clicked()
                    || (selected
                        && ui.input(|i| {
                            i.key_pressed(egui::Key::Enter) || i.key_pressed(egui::Key::Space)
                        }))
                {
                    e.sequence = e.sequence.wrapping_add(1);
                    match m.kind {
                        Which::Type => *next_type = key,
                        Which::Mode => e.settings.mode = key,
                        Which::Options if checked => {
                            e.settings.selected[key] = !e.settings.selected[key]
                        }
                        _ => {}
                    }
                    close = !checked;
                }
                if name.is_empty() {
                    response.on_hover_text(help);
                }
            }
        };
        if class == egui::ViewportClass::Embedded {
            egui::Area::new(egui::Id::new("extractor-dropdown"))
                .order(egui::Order::Foreground)
                .fixed_pos(m.position)
                .show(ctx, |ui| {
                    ui.set_min_size(size);
                    content(ui);
                });
        } else {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show(ctx, &mut content);
        }
    });
    if close {
        e.menu = None;
        e.sequence = e.sequence.wrapping_add(1);
        ui.ctx().request_repaint();
    }
}
