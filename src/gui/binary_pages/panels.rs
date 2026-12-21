use super::*;
use eframe::icon_data::IconDataExt;

pub(super) fn tab(ui: &mut Ui, mut rect: Rect, label: &str, active: bool) -> bool {
    if !active {
        rect.min.y += 2.;
    }
    let hit = ui.interact(
        rect,
        ui.make_persistent_id(("bp-tab", label)),
        Sense::click(),
    );
    let bg = if active {
        Color32::WHITE
    } else if hit.hovered() {
        Color32::from_gray(238)
    } else {
        Color32::from_gray(232)
    };
    let p = ui.painter();
    p.rect(
        rect,
        egui::CornerRadius {
            nw: 3,
            ne: 3,
            sw: 0,
            se: 0,
        },
        bg,
        Stroke::new(1.0_f32, widgets::EDGE),
        egui::StrokeKind::Inside,
    );
    if active {
        p.hline(
            rect.left() + 1.0..=rect.right() - 1.,
            rect.bottom() - 0.5,
            Stroke::new(1.0_f32, bg),
        );
    }
    widgets::text(
        p,
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        widgets::controls(ui),
        widgets::TEXT,
        bg,
    );
    hit.clicked()
}

#[path = "visual_model.rs"]
mod model;
#[path = "visual_scene.rs"]
mod scene;
use self::model::{Area, Config, Grid, METHODS};
use scene::Scene;
use widgets::rect;

#[derive(Default)]
pub(super) struct Visualization {
    proposed: Config,
    edits: [String; 3],
    method: usize,
    schema: bool,
    pending: Option<Pending<Grid>>,
    queued: Option<Config>,
    initialized: bool,
    loaded: Option<Grid>,
    texture: Option<egui::TextureHandle>,
    pixels: Vec<Color32>,
    scene: Scene,
    lists: [AreaList; 2],
    revision: usize,
    mode_idx: usize,
}
#[derive(Default)]
struct AreaList {
    selected: Option<usize>,
    scroll: usize,
    drag: Option<(bool, f32)>,
}
impl AreaList {
    fn draw(&mut self, ui: &mut Ui, r: Rect, id: &str, areas: &mut [Area]) -> bool {
        if !r.is_positive() {
            return false;
        }
        ui.painter().rect(
            r,
            0,
            Color32::WHITE,
            Stroke::new(1.0_f32, Color32::from_gray(185)),
            egui::StrokeKind::Inside,
        );
        let mut changed = false;
        widgets::inside(ui, r.shrink(1.), id, |ui| {
            let mut viewport = ui.max_rect();
            let visible = (viewport.height() / 15.).floor().max(1.) as usize;
            if areas.len() > visible {
                viewport.max.x -= 14.;
                let bar = Rect::from_min_max(viewport.right_top(), ui.max_rect().max);
                crate::app::strings::surface::scrollbar(
                    ui,
                    bar,
                    true,
                    &mut self.scroll,
                    areas.len(),
                    visible,
                    &mut self.drag,
                );
                if ui.rect_contains_pointer(viewport) {
                    let delta = ui.input(|i| i.raw_scroll_delta.y);
                    if delta.abs() > 0.1 {
                        self.scroll = (self.scroll as isize - if delta > 0. { 3 } else { -3 })
                            .max(0) as usize;
                    }
                }
            }
            self.scroll = self.scroll.min(areas.len().saturating_sub(visible));
            let font = widgets::controls(ui);
            let mut focus = None;
            for (j, (i, area)) in areas
                .iter_mut()
                .enumerate()
                .skip(self.scroll)
                .take(visible + 1)
                .enumerate()
            {
                let row = rect(
                    viewport.left(),
                    viewport.top() + 15. * j as f32,
                    viewport.width(),
                    15.,
                );
                let label = Rect::from_min_max(row.min + vec2(20., 0.), row.max);
                let hit = ui.interact(
                    label,
                    ui.make_persistent_id(("viz-area", i)),
                    Sense::click(),
                );
                if hit.clicked() {
                    hit.request_focus();
                    self.selected = Some(i);
                    changed = true;
                }
                if hit.has_focus() {
                    let step = ui.input(|i| {
                        i32::from(i.key_pressed(egui::Key::ArrowDown))
                            - i32::from(i.key_pressed(egui::Key::ArrowUp))
                    });
                    if step != 0 {
                        focus = Some((i as i32 + step).max(0) as usize);
                    }
                    if ui.input(|i| i.key_pressed(egui::Key::Space)) {
                        area.on = !area.on;
                        changed = true;
                    }
                }
                let bg = if self.selected == Some(i) {
                    Color32::from_rgb(0, 120, 215)
                } else if hit.hovered() {
                    Color32::from_rgb(229, 243, 255)
                } else {
                    Color32::WHITE
                };
                if bg != Color32::WHITE {
                    ui.painter().rect_filled(row, 0, bg);
                }
                let check = rect(row.left() + 3., row.top(), 15., 15.);
                let tick = widgets::checkbox(ui, check, "", &mut area.on);
                if tick.changed() {
                    changed = true;
                }
                let value = widgets::elide(ui, &area.name, &font, (label.width() - 3.).max(0.));
                widgets::text(
                    ui.painter(),
                    label.left_center() + vec2(3., 0.),
                    Align2::LEFT_CENTER,
                    &value,
                    font.clone(),
                    if self.selected == Some(i) {
                        Color32::WHITE
                    } else {
                        widgets::TEXT
                    },
                    bg,
                );
                if value != area.name {
                    hit.on_hover_text(&area.name);
                }
            }
            if let Some(i) = focus {
                let i = i.min(areas.len().saturating_sub(1));
                self.selected = Some(i);
                self.scroll = self.scroll.min(i).max((i + 1).saturating_sub(visible));
                ui.memory_mut(|m| m.request_focus(ui.make_persistent_id(("viz-area", i))));
                changed = true;
            }
        });
        changed
    }
}
fn selector(ui: &mut Ui, r: Rect, id: &str, options: &[&str], index: &mut usize) -> bool {
    *index = (*index).min(options.len() - 1);
    let old = *index;
    widgets::combo(ui, r, id, options[old], |ui| {
        for (i, &item) in options.iter().enumerate() {
            if ui.selectable_label(*index == i, item).clicked() {
                *index = i;
                ui.close_menu();
            }
        }
    });
    old != *index
}

fn spin(
    ui: &mut Ui,
    r: Rect,
    id: &str,
    value: &mut usize,
    text: &mut String,
    min: usize,
    max: usize,
) {
    if r.width() < 23. {
        return;
    }
    let area = r.shrink2(vec2(0., 1.));
    let entry = rect(area.left(), area.top(), area.width() - 14., area.height());
    if text.is_empty() {
        *text = value.to_string();
    }
    let response = crate::app::strings::surface::edit(
        ui,
        entry,
        id,
        text,
        "",
        true,
        widgets::controls(ui),
        4,
        false,
    );
    if response.changed() {
        text.retain(|c| c.is_ascii_digit());
        if let Ok(n) = text.parse::<usize>() {
            *value = n.clamp(min, max);
        }
    }
    if response.lost_focus() {
        *text = value.to_string();
    }
    let mut step = 0;
    if response.has_focus() {
        step = ui.input(|i| {
            i32::from(i.key_pressed(egui::Key::ArrowUp))
                - i32::from(i.key_pressed(egui::Key::ArrowDown))
        });
    }
    response.on_hover_text(id);
    if ui.rect_contains_pointer(r) {
        let d = ui.input(|i| i.raw_scroll_delta.y);
        if d.abs() > 0.1 {
            step = if d > 0. { 1 } else { -1 };
        }
    }
    let bar = rect(entry.right() - 1., area.top(), 15., area.height());
    for (i, d) in [1, -1].into_iter().enumerate() {
        let cell = rect(bar.left(), bar.top() + 11. * i as f32, 15., 11.);
        let hit = ui
            .interact(
                cell,
                ui.make_persistent_id(("viz-step", id, i)),
                Sense::click(),
            )
            .on_hover_text(id);
        ui.painter().rect_filled(
            cell,
            0,
            Color32::from_gray(if hit.is_pointer_button_down_on() {
                220
            } else if hit.hovered() {
                232
            } else if i == 0 {
                250
            } else {
                243
            }),
        );
        let center = cell.center() + vec2(0., d as f32 * 1.5);
        let y = 2. * d as f32;
        ui.painter().add(egui::Shape::convex_polygon(
            vec![
                center + vec2(-4., y),
                center + vec2(4., y),
                center - vec2(0., y),
            ],
            Color32::from_gray(90),
            Stroke::NONE,
        ));
        if hit.clicked() {
            step = d;
        }
    }
    ui.painter().rect_stroke(
        bar,
        1,
        Stroke::new(1.0_f32, widgets::EDGE),
        egui::StrokeKind::Inside,
    );
    if step != 0 {
        *value = ((*value) as i32 + step).clamp(min as i32, max as i32) as usize;
        *text = value.to_string();
    }
}

impl Visualization {
    fn request(&mut self, ui: &Ui, r: &Report, error: &mut Option<String>) {
        self.initialized = true;
        self.queued = Some(self.proposed);
        self.worker(ui, r, error);
    }
    fn worker(&mut self, ui: &Ui, r: &Report, error: &mut Option<String>) {
        if let Some(result) = self
            .pending
            .as_ref()
            .and_then(|pending| pending.poll(ui.ctx()))
        {
            self.pending = None;
            if self.queued.is_none() {
                match result {
                    Ok(grid) => {
                        self.method = grid.config.first_method();
                        self.lists = Default::default();
                        self.loaded = Some(grid);
                        self.refresh(ui);
                    }
                    Err(e) => *error = Some(e),
                }
            }
        }
        if self.pending.is_none()
            && let Some(config) = self.queued.take()
        {
            match Pending::start(ui.ctx(), r, move |bytes| Ok(Grid::compute(bytes, config))) {
                Ok(pending) => self.pending = Some(pending),
                Err(e) => *error = Some(e),
            }
        }
    }
    fn refresh(&mut self, ui: &Ui) {
        let Some(grid) = &self.loaded else { return };
        self.pixels = grid.pixels(self.method);
        self.texture = Some(ui.ctx().load_texture(
            "visualization",
            egui::ColorImage {
                size: grid.config.dims,
                pixels: self.pixels.clone(),
            },
            egui::TextureOptions::NEAREST,
        ));
        self.scene.reset();
        self.revision = self.revision.wrapping_add(1);
    }
    fn toolbar(
        &mut self,
        ui: &mut Ui,
        p: BpRect,
        r: &Report,
        icons: &Icons,
        error: &mut Option<String>,
    ) {
        let pe =
            r.value["format"]["format"] == "PE" || matches!(r.raw_label.as_str(), "PE32" | "PE64");
        if !self.initialized {
            self.proposed.dims = model::initial_extent(r.stamp.len);
            self.proposed.pe = pe;
            self.request(ui, r, error);
        }
        self.worker(ui, r, error);
        let row = p.toolbar(
            0.,
            [120., 120., 120., 120., 150., 58., 70.],
            &[0, 1, 2, 3, 4],
            5,
        );
        let native = if r.raw_label.is_empty() {
            "Binary"
        } else {
            r.raw_label.as_str()
        };
        let mut modes = vec![native];
        if pe {
            modes.push("MSDOS");
        }
        if native != "Binary" {
            modes.push("Binary");
        }
        // Store Native as zero; the drop-down uses the reference ordering.
        let mut index = modes.len() - 1 - self.proposed.mode.min(modes.len() - 1);
        modes.reverse();
        let kind_changed = selector(ui, row[0], "viz-type", &modes, &mut index);
        self.proposed.mode = modes.len() - 1 - index;
        let name = modes[index];
        let choices = if name == "Binary" {
            &["Regions"][..]
        } else if name == "MSDOS" {
            &["Segments"][..]
        } else if pe {
            &["Sections"][..]
        } else if name.starts_with("ELF") || name.starts_with("MACH") {
            &["Segments", "Sections"][..]
        } else {
            &["Regions"][..]
        };
        if kind_changed {
            self.mode_idx = 0;
        }
        let map_changed = selector(ui, row[1], "viz-map", choices, &mut self.mode_idx);
        spin(
            ui,
            row[2],
            "Width",
            &mut self.proposed.dims[0],
            &mut self.edits[0],
            10,
            1000,
        );
        spin(
            ui,
            row[3],
            "Height",
            &mut self.proposed.dims[1],
            &mut self.edits[1],
            10,
            1000,
        );
        widgets::combo(ui, row[4], "viz-flags", "Methods", |ui| {
            ui.spacing_mut().item_spacing.y = 0.;
            for (i, &name) in METHODS.iter().enumerate() {
                ui.add_enabled_ui(i != 0, |ui| {
                    let (_, r) = ui.allocate_space(vec2(ui.available_width().max(110.), 17.));
                    widgets::checkbox(ui, r, name, &mut self.proposed.flags[i]);
                });
            }
        });
        if icons
            .button(
                ui,
                row[5],
                "Save",
                "Save",
                self.loaded.is_some() && self.pending.is_none(),
            )
            .clicked()
        {
            *error = self.save(r).err();
        }
        let reload = icons
            .button(ui, row[6], "Refresh", "Reload", self.pending.is_none())
            .clicked();
        let old = self.proposed.block;
        spin(
            ui,
            p.end(140., 37., 120., 23.),
            "Block size",
            &mut self.proposed.block,
            &mut self.edits[2],
            1,
            10,
        );
        if reload || kind_changed || map_changed || old != self.proposed.block {
            self.request(ui, r, error);
        }
    }
    fn save(&self, r: &Report) -> Result<(), String> {
        let grid = self
            .loaded
            .as_ref()
            .ok_or("Visualization is unavailable.")?;
        let image = self.scene.export(grid, &self.pixels, self.schema)?;
        let bytes = image.to_png_bytes().map_err(|e| e.to_string())?;
        save_new(r, "Visualization", "png", &bytes)
    }
    pub(super) fn draw(
        &mut self,
        ui: &mut Ui,
        p: BpRect,
        r: &Report,
        icons: &Icons,
        error: &mut Option<String>,
    ) -> Option<Action> {
        let panel = p.span(1., 34., 0., 0.);
        ui.painter().rect(
            panel,
            2,
            Color32::from_gray(237),
            Stroke::new(1.0_f32, Color32::from_gray(216)),
            egui::StrokeKind::Inside,
        );
        ui.painter().rect_stroke(
            panel.shrink(1.),
            1,
            Stroke::new(1.0_f32, Color32::from_gray(233)),
            egui::StrokeKind::Inside,
        );
        self.toolbar(ui, p, r, icons, error);
        let canvas = p.span(6., 64., 266., 6.);
        if !canvas.is_positive() {
            return None;
        }
        let mut frame = canvas.expand(2.);
        frame.max.y -= 1.;
        ui.painter().rect_filled(
            Rect::from_min_size(frame.left_bottom(), vec2(frame.width(), 1.)),
            0,
            Color32::from_gray(223),
        );
        ui.painter().rect(
            frame,
            0,
            Color32::from_gray(252),
            Stroke::new(1.0_f32, Color32::from_gray(171)),
            egui::StrokeKind::Inside,
        );
        if tab(ui, p.at(4., 37., 58., 26.), "Image", !self.schema) {
            self.schema = false;
        }
        if tab(ui, p.at(61., 37., 66., 26.), "Schema", self.schema) {
            self.schema = true;
        }
        let flags = self
            .loaded
            .as_ref()
            .map_or(model::FLAGS, |g| g.config.flags);
        let old = self.method;
        widgets::combo(
            ui,
            p.end(4., 37., 130., 23.),
            "viz-method",
            METHODS[old],
            |ui| {
                for (i, &name) in METHODS.iter().enumerate() {
                    if flags[i] && ui.selectable_label(i == self.method, name).clicked() {
                        self.method = i;
                        ui.close_menu();
                    }
                }
            },
        );
        let lists = p.span(p.0.width() - 260., 67., 4., 4.);
        let mid = lists.center().y.floor();
        let top = Rect::from_min_max(lists.min, pos2(lists.right(), mid - 3.));
        let bottom = Rect::from_min_max(pos2(lists.left(), mid + 3.), lists.max);
        if let Some(grid) = &mut self.loaded {
            let change = self.lists[0].draw(ui, top, "viz-regions", &mut grid.regions)
                | self.lists[1].draw(ui, bottom, "viz-highlights", &mut grid.highlights);
            if change || old != self.method {
                self.refresh(ui);
            }
        } else {
            self.lists[0].draw(ui, top, "viz-regions", &mut []);
            self.lists[1].draw(ui, bottom, "viz-highlights", &mut []);
        }
        if let (Some(grid), Some(texture)) = (&self.loaded, &self.texture) {
            if self.schema {
                self.scene.diagram(ui, canvas, grid, texture);
            } else {
                self.scene.image(ui, canvas, grid, texture);
            }
        }
        None
    }
}

#[cfg(any(debug_assertions, feature = "gui-capture"))]
impl OriginalDialogs {
    pub(crate) fn visualization_capture_state(&self) -> (bool, usize) {
        use std::hash::{Hash, Hasher};
        let viz = &self.binary.viz;
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (
            viz.proposed,
            viz.method,
            viz.mode_idx,
            viz.schema,
            viz.scene.zoom,
            viz.scene.selected,
            viz.revision,
            viz.scene.revision,
        )
            .hash(&mut h);
        (
            viz.pending.is_some() || !viz.initialized || viz.queued.is_some(),
            h.finish() as usize,
        )
    }
}

#[cfg(test)]
#[path = "visual_checks.rs"]
mod checks;
