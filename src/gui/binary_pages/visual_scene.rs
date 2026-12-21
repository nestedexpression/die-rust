//! Cached image, selection and diagram interactions. The scene uses a single
//! nearest-neighbour texture, not an egui widget or mesh per file tile.
use super::{
    model::{Area, Grid},
    *,
};
use egui::{Pos2, Vec2};
use widgets::rect;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Item {
    Region(usize),
    Picture,
    Highlight(usize),
}
#[derive(Clone)]
struct Placed {
    kind: Item,
    bounds: Rect,
}
impl Item {
    fn area(self, grid: &Grid) -> Option<&Area> {
        match self {
            Self::Picture => None,
            Self::Region(i) => grid.regions.get(i),
            Self::Highlight(i) => grid.highlights.get(i),
        }
    }
}

pub(super) struct Scene {
    pub zoom: i32,
    pub selected: [usize; 2],
    drag: Option<(bool, f32)>,
    scroll: [usize; 2],
    offsets: std::collections::HashMap<Item, Vec2>,
    selected_items: Vec<Item>,
    rubber: Option<Pos2>,
    items: Vec<Placed>,
    viewport: Rect,
    pub revision: usize,
}
impl Default for Scene {
    fn default() -> Self {
        Self {
            zoom: 250,
            selected: [0, 0],
            drag: None,
            scroll: [0, 0],
            offsets: Default::default(),
            selected_items: Vec::new(),
            rubber: None,
            items: Vec::new(),
            viewport: Rect::NOTHING,
            revision: 0,
        }
    }
}
fn draw_texture(ui: &Ui, texture: &egui::TextureHandle, area: Rect, block: usize) {
    // Match Qt raster's 16.16 source-pixmap step when expanding small
    // tiles. Keep a single nearest-filtered GPU image for large grids.
    let extent = |span: f32, n: usize| {
        let units = (n * block) as f64 * 65536.;
        let q = (units / span as f64).floor();
        if q >= 1. {
            (q * span as f64 / units) as f32
        } else {
            1.
        }
    };
    let [nx, ny] = texture.size();
    ui.painter().image(
        texture.id(),
        area,
        Rect::from_min_max(
            pos2(0., 0.),
            pos2(extent(area.width(), nx), extent(area.height(), ny)),
        ),
        Color32::WHITE,
    );
}

fn tile_at(point: Pos2, r: Rect, [nx, ny]: [usize; 2]) -> [usize; 2] {
    let tile = |x: f32, len: f32, n: usize| {
        ((x.max(0.).floor() * n as f32 / len.max(1.)) as usize).min(n - 1)
    };
    [
        tile(point.x - r.left(), r.width(), nx),
        tile(point.y - r.top(), r.height(), ny),
    ]
}
fn marker(r: Rect, [nx, ny]: [usize; 2], [x, y]: [usize; 2]) -> Rect {
    let at = |x: usize, y: usize| {
        r.min
            + vec2(
                (x as f32 * r.width() / nx as f32).round(),
                (y as f32 * r.height() / ny as f32).round(),
            )
    };
    Rect::from_min_max(at(x, y), at(x + 1, y + 1))
}

impl Scene {
    pub fn reset(&mut self) {
        let selected = self.selected;
        let revision = self.revision.wrapping_add(1);
        *self = Self {
            selected,
            revision,
            ..Self::default()
        };
    }
    pub fn image(&mut self, ui: &mut Ui, area: Rect, grid: &Grid, texture: &egui::TextureHandle) {
        let [nx, ny] = grid.config.dims;
        let response = ui.interact(area, ui.make_persistent_id("viz-image"), Sense::click());
        // A fast click can deliver press and release in the same frame.
        // In that case egui clears press_origin but retains interact_pointer_pos.
        let pressed = ui.input(|i| i.pointer.any_pressed()) && response.contains_pointer();
        if (pressed || response.clicked() || response.secondary_clicked())
            && let Some(point) = response
                .interact_pointer_pos()
                .or_else(|| ui.input(|i| i.pointer.press_origin()))
                .filter(|&p| area.contains(p))
        {
            self.selected = tile_at(point, area, [nx, ny]);
            response.request_focus();
        }
        let [x, y] = self.selected;
        if x < nx && y < ny {
            if let Some(c) = grid.cells.get(y * nx + x) {
                // Surface the location through accessibility without adding
                // a statistics panel or hijacking double-click as Open Hex.
                response.widget_info(|| {
                    egui::WidgetInfo::labeled(
                        egui::WidgetType::Image,
                        ui.is_enabled(),
                        format!("Offset: {:X}, Size: {}", c.offset, c.size),
                    )
                });
            }
        }
        draw_texture(ui, texture, area, grid.config.block);
        if x < nx && y < ny {
            ui.painter()
                .rect_filled(marker(area, [nx, ny], [x, y]), 0, Color32::RED);
        }
    }

    fn slider(&mut self, ui: &mut Ui, r: Rect) {
        let resp = ui.interact(
            r,
            ui.make_persistent_id("viz-zoom"),
            Sense::click_and_drag(),
        );
        let width = (r.width() - 13.).max(1.);
        let cx = r.left() + 6.5 + (self.zoom as f32 / 500. * width).round();
        let cy = r.center().y.round() + 1.5;
        let old = self.zoom;
        if let Some(p) = resp.interact_pointer_pos() {
            if resp.dragged() {
                self.zoom = (((p.x - r.left() - 6.5) * 500. / width).round() as i32).clamp(0, 500);
            } else if resp.clicked() && (p.x - cx).abs() > 6.5 {
                self.zoom += if p.x < cx { -10 } else { 10 };
            }
        }
        if resp.has_focus() {
            self.zoom += ui.input(|i| {
                i32::from(i.key_pressed(egui::Key::ArrowRight))
                    - i32::from(i.key_pressed(egui::Key::ArrowLeft))
            });
        }
        if resp.hovered() {
            self.zoom += ui.input(|i| (i.raw_scroll_delta.y / 10.).round() as i32);
        }
        self.zoom = self.zoom.clamp(0, 500);
        if old != self.zoom {
            ui.ctx().request_repaint();
        }
        let p = ui.painter();
        let colors = [
            (0, 86, 154),
            (37, 146, 231),
            (12, 137, 235),
            (44, 155, 244),
            (0, 86, 154),
        ];
        for (i, (red, green, blue)) in colors.into_iter().enumerate() {
            let y = cy - 2.5 + i as f32;
            let inset = if i == 0 || i == 4 { 1. } else { 0. };
            p.rect_filled(
                rect(r.left() + inset, y, cx - r.left() - inset, 1.),
                0,
                Color32::from_rgb(red, green, blue),
            );
            p.rect_filled(
                rect(cx, y, r.right() - cx - inset, 1.),
                0,
                Color32::from_gray([171, 211, 218, 225, 171][i]),
            );
        }
        p.rect(
            rect(cx - 6.5, cy - 6.5, 13., 13.),
            3,
            Color32::from_gray(249),
            Stroke::new(1.0_f32, Color32::from_gray(171)),
            egui::StrokeKind::Inside,
        );
    }

    fn place(&mut self, ui: &mut Ui, r: Rect, grid: &Grid) {
        let scale = 2f32.powf((self.zoom - 250) as f32 / 50.);
        let font = widgets::controls(ui);
        let [nx, ny] = grid.config.dims;
        let size = vec2(
            (nx * grid.config.block) as f32,
            (ny * grid.config.block) as f32,
        );
        let mut x = 0.;
        let mut right = 150f32;
        let mut items = Vec::with_capacity(grid.regions.len() + grid.highlights.len() + 1);
        let mut bounds = Rect::NOTHING;
        for (is_right, areas) in [(false, &grid.regions), (true, &grid.highlights)] {
            let mut y = 0.;
            for (i, a) in areas.iter().enumerate().filter(|(_, a)| a.on) {
                let kind = if is_right {
                    Item::Highlight(i)
                } else {
                    Item::Region(i)
                };
                let w = 30. + widgets::text_width(ui, &a.name, &font);
                let r = rect(x, y, w, 15.);
                bounds = bounds.union(r);
                items.push(Placed { kind, bounds: r });
                right = right.max(w);
                y += 20.;
            }
            if !is_right {
                let r = Rect::from_min_size(pos2(right + 5., 0.), size);
                bounds = bounds.union(r);
                x = r.right() + 5.;
                items.insert(
                    0,
                    Placed {
                        kind: Item::Picture,
                        bounds: r,
                    },
                );
            }
        }
        let canvas = bounds.size() * scale;
        let mut viewport = r;
        let vertical =
            canvas.y > r.height() || (canvas.x > r.width() && canvas.y > r.height() - 14.);
        if vertical {
            viewport.max.x -= 14.;
        }
        let horizontal = canvas.x > viewport.width();
        if horizontal {
            viewport.max.y -= 14.;
        }
        if ui.rect_contains_pointer(viewport) {
            let wheel = ui.input(|i| i.raw_scroll_delta);
            let dir = if vertical && wheel.x.abs() < wheel.y.abs() {
                1
            } else {
                0
            };
            let delta = if wheel.x.abs() > wheel.y.abs() {
                wheel.x
            } else {
                wheel.y
            };
            self.scroll[dir] = (self.scroll[dir] as f32 - delta).max(0.) as usize;
        }
        let old = self.scroll;
        for i in 0..2 {
            let (on, bar, total, page) = if i == 0 {
                (
                    horizontal,
                    rect(r.left(), viewport.bottom(), viewport.width(), 14.),
                    canvas.x,
                    viewport.width(),
                )
            } else {
                (
                    vertical,
                    rect(viewport.right(), r.top(), 14., viewport.height()),
                    canvas.y,
                    viewport.height(),
                )
            };
            self.scroll[i] = self.scroll[i].min((total - page).max(0.) as usize);
            if on {
                crate::app::strings::surface::scrollbar(
                    ui,
                    bar,
                    i == 1,
                    &mut self.scroll[i],
                    total.ceil() as usize,
                    page as usize,
                    &mut self.drag,
                );
            }
        }
        if old != self.scroll {
            self.revision = self.revision.wrapping_add(1);
        }
        let start = viewport.min
            + vec2(
                ((viewport.width() - canvas.x) * 0.5).max(0.).floor(),
                ((viewport.height() - canvas.y) * 0.5).max(0.).floor(),
            )
            - vec2(self.scroll[0] as f32, self.scroll[1] as f32);
        for item in &mut items {
            let offset = self.offsets.get(&item.kind).copied().unwrap_or_default();
            item.bounds = Rect::from_min_size(
                start + (item.bounds.min - bounds.min + offset) * scale,
                item.bounds.size() * scale,
            );
        }
        self.viewport = viewport;
        self.items = items;
    }

    pub fn diagram(&mut self, ui: &mut Ui, area: Rect, grid: &Grid, texture: &egui::TextureHandle) {
        let view = Rect::from_min_max(area.min + vec2(1., 1.), area.max - vec2(1., 22.));
        if !view.is_positive() {
            return;
        }
        ui.painter().rect(
            view.expand(1.),
            0,
            Color32::WHITE,
            Stroke::new(1.0_f32, Color32::from_gray(185)),
            egui::StrokeKind::Inside,
        );
        ui.painter().rect_filled(
            Rect::from_min_max(pos2(area.left(), view.bottom() + 1.), area.max),
            0,
            Color32::from_gray(252),
        );
        self.slider(
            ui,
            rect(view.left(), area.bottom() - 17., view.width(), 16.),
        );
        self.place(ui, view, grid);
        let scale = 2f32.powf((self.zoom - 250) as f32 / 50.);
        widgets::inside(ui, self.viewport, "viz-canvas", |ui| {
            let hit = ui.interact(
                self.viewport,
                ui.make_persistent_id("viz-background"),
                Sense::click_and_drag(),
            );
            if hit.clicked() {
                self.selected_items.clear();
                self.revision = self.revision.wrapping_add(1);
            }
            if hit.drag_started() {
                self.rubber = ui.input(|i| i.pointer.press_origin());
            }
            let mut moved = Vec2::ZERO;
            for item in &self.items {
                let Some(bounds) = item
                    .bounds
                    .intersect(self.viewport)
                    .is_positive()
                    .then_some(item.bounds)
                else {
                    continue;
                };
                let response = ui.interact(
                    bounds,
                    ui.make_persistent_id(("viz-item", item.kind)),
                    Sense::click_and_drag(),
                );
                if response.clicked() || response.drag_started() {
                    let multi = ui.input(|i| i.modifiers.ctrl || i.modifiers.shift);
                    if !self.selected_items.contains(&item.kind) {
                        if !multi {
                            self.selected_items.clear();
                        }
                        self.selected_items.push(item.kind);
                    } else if multi && response.clicked() {
                        self.selected_items.retain(|i| i != &item.kind);
                    }
                    self.revision = self.revision.wrapping_add(1);
                }
                if response.dragged() {
                    moved = response.drag_delta() / scale;
                }
                let selected = self.selected_items.contains(&item.kind);
                if let Some(a) = item.kind.area(grid) {
                    let color = if selected {
                        model::darker(a.color, 150)
                    } else if response.hovered() {
                        model::darker(a.color, 80)
                    } else {
                        a.color
                    };
                    ui.painter().rect_filled(
                        Rect::from_min_size(bounds.min, Vec2::splat(15. * scale)),
                        0,
                        color,
                    );
                    let mut font = widgets::controls(ui);
                    font.size = (font.size * scale).clamp(1., 180.);
                    widgets::text(
                        ui.painter(),
                        bounds.left_center() + vec2(30. * scale, 0.),
                        Align2::LEFT_CENTER,
                        &a.name,
                        font,
                        widgets::TEXT,
                        Color32::WHITE,
                    );
                } else {
                    draw_texture(ui, texture, bounds, grid.config.block);
                }
                if selected {
                    ui.painter().rect_stroke(
                        bounds,
                        0,
                        Stroke::new(1.0_f32, widgets::EDGE),
                        egui::StrokeKind::Inside,
                    );
                }
            }
            if moved != Vec2::ZERO {
                for &id in &self.selected_items {
                    *self.offsets.entry(id).or_default() += moved;
                }
                self.revision = self.revision.wrapping_add(1);
                ui.ctx().request_repaint();
            }
            if let Some(start) = self.rubber
                && let Some(stop) = hit.interact_pointer_pos()
            {
                let box_ = Rect::from_two_pos(start, stop);
                self.selected_items = self
                    .items
                    .iter()
                    .filter(|p| p.bounds.intersects(box_))
                    .map(|p| p.kind)
                    .collect();
                ui.painter().rect(
                    box_,
                    0,
                    Color32::from_rgba_unmultiplied(0, 120, 215, 35),
                    Stroke::new(1.0_f32, widgets::HIGHLIGHT),
                    egui::StrokeKind::Inside,
                );
            }
            if !ui.input(|i| i.pointer.primary_down()) {
                self.rubber = None;
            }
        });
    }
}

// PNG export is rendered from the model, never a screen capture. The red
// cursor is a transient overlay and is absent from the source pixmap.
impl Scene {
    pub fn export(
        &self,
        grid: &Grid,
        pixels: &[Color32],
        schema: bool,
    ) -> Result<egui::IconData, String> {
        let [nx, ny] = grid.config.dims;
        let block = grid.config.block;
        let (w, h) = if schema {
            (
                self.viewport.width().max(0.).round() as usize,
                self.viewport.height().max(0.).round() as usize,
            )
        } else {
            (nx * block, ny * block)
        };
        if w == 0
            || h == 0
            || w.checked_mul(h).is_none_or(|n| n > 16 * 1024 * 1024)
            || pixels.len() != nx * ny
        {
            return Err(
                "Visualization is unavailable or exceeds the 16 megapixel PNG limit.".into(),
            );
        }
        let mut rgba = vec![255u8; w * h * 4];
        let bounds = rect(0., 0., w as f32, h as f32);
        let full = [Placed {
            kind: Item::Picture,
            bounds,
        }];
        let items = if schema { self.items.as_slice() } else { &full };
        for item in items {
            let r = if schema {
                item.bounds.translate(-self.viewport.min.to_vec2())
            } else {
                item.bounds
            };
            let visible = r.intersect(bounds);
            if !visible.is_positive() {
                continue;
            }
            if let Some(area) = item.kind.area(grid) {
                let color = if self.selected_items.contains(&item.kind) {
                    model::darker(area.color, 150)
                } else {
                    area.color
                };
                let scale = r.height() / 15.;
                for y in visible.top().round() as usize..visible.bottom().round() as usize {
                    for x in visible.left().round() as usize
                        ..(r.left() + r.height()).min(visible.right()).round() as usize
                    {
                        let dst = (y * w + x) * 4;
                        rgba[dst..dst + 4].copy_from_slice(&color.to_array());
                    }
                }
                #[cfg(windows)]
                if let Some(glyphs) = strata_winui::text::render(
                    &area.name,
                    strata_winui::text::Face::Segoe,
                    (12. * scale).round().clamp(1., 160.) as i32,
                    [0; 3],
                    [255; 3],
                ) {
                    let x = (r.left() + 30. * scale).round() as i32;
                    let y = (r.center().y - glyphs.height as f32 * 0.5).round() as i32;
                    let skip = (-x).max(0) as usize;
                    if skip >= glyphs.width || x >= w as i32 {
                        continue;
                    }
                    let width = (glyphs.width - skip).min(w - x.max(0) as usize);
                    for row in 0..glyphs.height {
                        let out_y = y + row as i32;
                        if !(0..h as i32).contains(&out_y) {
                            continue;
                        }
                        let dst = (out_y as usize * w + x.max(0) as usize) * 4;
                        let src = (row * glyphs.width + skip) * 4;
                        rgba[dst..dst + 4 * width]
                            .copy_from_slice(&glyphs.rgba[src..src + 4 * width]);
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = scale;
                    return Err("Labeled schema PNGs require the Windows text renderer.".into());
                }
            } else {
                for y in visible.top().round() as usize..visible.bottom().round() as usize {
                    let sy = (((y as f32 + 0.5 - r.top()) * ny as f32 / r.height()) as usize)
                        .min(ny - 1);
                    for x in visible.left().round() as usize..visible.right().round() as usize {
                        let sx = (((x as f32 + 0.5 - r.left()) * nx as f32 / r.width()) as usize)
                            .min(nx - 1);
                        let dst = (y * w + x) * 4;
                        rgba[dst..dst + 4].copy_from_slice(&pixels[sy * nx + sx].to_array());
                    }
                }
            }
        }
        Ok(egui::IconData {
            width: w as u32,
            height: h as u32,
            rgba,
        })
    }
}
