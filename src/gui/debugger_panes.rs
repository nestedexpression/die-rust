use super::*;
const BLUE: Color32 = Color32::from_rgb(0, 100, 150);
fn header(ui: &mut Ui, labels: &[(&str, f32)]) {
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 19.), egui::Sense::hover());
    ui.painter().rect_filled(r, 0., LIGHT);
    let mut x = r.left();
    for &(name, ratio) in labels {
        ui.painter().text(
            egui::pos2(x + 4., r.center().y),
            egui::Align2::LEFT_CENTER,
            name,
            egui::FontId::proportional(FONT),
            BLACK,
        );
        x += ratio * r.width();
        ui.painter().vline(x, r.y_range(), Stroke::new(1_f32, EDGE));
    }
}
fn line_row(ui: &mut Ui, sel: bool, labels: &[(&str, f32)]) -> egui::Response {
    let (r, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), 16.), egui::Sense::click());
    if sel || response.hovered() {
        ui.painter().rect_filled(
            r,
            0.,
            if sel {
                Color32::from_rgb(204, 228, 247)
            } else {
                LIGHT
            },
        );
    }
    let mut x = r.left();
    for &(label, size) in labels {
        let rect = egui::Rect::from_min_size(egui::pos2(x, r.top()), vec2(r.width() * size, 16.));
        ui.painter_at(rect.intersect(ui.clip_rect())).text(
            rect.left_center() + vec2(4., 0.),
            egui::Align2::LEFT_CENTER,
            label.chars().take(128).collect::<String>(),
            egui::FontId::proportional(FONT),
            BLACK,
        );
        x += rect.width();
    }
    response
}
pub(super) fn title(ui: &mut Ui, index: usize) -> bool {
    let mut close = false;
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), 20.),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.add_space(2.);
            ui.label(TITLES[index]);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(egui::Button::new("x").frame(false).small())
                    .on_hover_text("Close pane")
                    .clicked()
                {
                    close = true
                }
            });
        },
    );
    close
}
fn nested(ui: &mut Ui, l: &Local, path: &str, chosen: &mut Option<String>) {
    if l.children.is_empty() {
        let r = line_row(ui, false, &[(&l.name, 0.4), (&l.value, 0.6)])
            .on_hover_text(format!("{path} = {}", l.value));
        if r.clicked() {
            *chosen = Some(path.to_owned())
        }
        if r.double_clicked() {
            ui.ctx().copy_text(l.value.clone())
        }
    } else {
        egui::CollapsingHeader::new(format!("{}    {}", l.name, l.value))
            .id_salt(("dbg-field", path))
            .show(ui, |ui| {
                for child in &l.children {
                    let key = serde_json::to_string(&child.name).unwrap_or_default();
                    nested(ui, child, &format!("{path}[{key}]"), chosen)
                }
            });
    }
}
impl Panel {
    pub(super) fn side(&mut self, ui: &mut Ui, first: usize, height: f32) {
        let both = self.visible[first] && self.visible[first + 1];
        let first_h = if both {
            height * if first == 0 { 0.45 } else { 0.49 }
        } else {
            height
        };
        for id in first..=first + 1 {
            if !self.visible[id] {
                continue;
            }
            let h = if both && id > first {
                ui.add_space(4.);
                height - first_h - 4.
            } else {
                first_h
            };
            cell(ui, ui.available_width(), h, |ui| {
                if title(ui, id) {
                    self.visible[id] = false
                }
                if id == 1 {
                    self.bp_toolbar(ui)
                }
                egui::Frame::new()
                    .fill(WHITE)
                    .stroke(Stroke::new(1_f32, EDGE))
                    .show(ui, |ui| {
                        ui.set_min_size(ui.available_size());
                        match id {
                            0 => self.scripts(ui),
                            1 => self.breakpoints(ui),
                            2 => self.stack(ui),
                            3 => self.local_values(ui),
                            _ => {}
                        }
                    });
            });
        }
    }
    fn scripts(&mut self, ui: &mut Ui) {
        ScrollArea::vertical()
            .id_salt("debug-scripts")
            .show(ui, |ui| {
                for file in 0..self.documents.len() {
                    let name = &self.documents[file].title;
                    let label = format!("     {name}");
                    if line_row(ui, file == self.file, &[(&label, 1.)])
                        .on_hover_text(name)
                        .clicked()
                    {
                        let line = self
                            .frames
                            .iter()
                            .find(|f| f.file == file)
                            .map(|f| f.line)
                            .unwrap_or(1);
                        self.select(file, line)
                    }
                }
            });
    }
    fn bp_toolbar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.add_space(2.);
            if ui
                .add_enabled(
                    !self.documents.is_empty(),
                    egui::Button::new("+").min_size(vec2(29., 26.)),
                )
                .on_hover_text("New breakpoint at cursor")
                .clicked()
                && let Some(line) = self.resolve(self.file, self.line)
            {
                if let Some(id) = self
                    .bps
                    .iter()
                    .position(|b| b.file == self.file && b.line == line)
                {
                    self.selected = Some(id)
                } else {
                    self.toggle(self.file, line)
                }
                self.edit_bp()
            }
            if ui
                .add_enabled(
                    self.selected.is_some(),
                    egui::Button::new("x").min_size(vec2(29., 26.)),
                )
                .on_hover_text("Remove breakpoint")
                .clicked()
                && let Some(id) = self.selected.take().filter(|&i| i < self.bps.len())
            {
                self.bps.remove(id);
                self.editing = false;
                self.sync_bp();
            }
            if self.selected.is_some() && ui.small_button("Condition.").clicked() {
                self.edit_bp()
            }
        });
        if self.editing {
            ui.horizontal(|ui| {
                let r = ui.add(
                    TextEdit::singleline(&mut self.condition)
                        .hint_text("Expression")
                        .char_limit(2048)
                        .desired_width((ui.available_width() - 42.).max(40.)),
                );
                if (r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)))
                    || ui.small_button("OK").clicked()
                {
                    if let Some(bp) = self.selected.and_then(|i| self.bps.get_mut(i)) {
                        bp.condition = self.condition.clone();
                        self.sync_bp()
                    }
                    self.editing = false
                }
            });
        }
        ui.add_space(3.);
    }
    fn edit_bp(&mut self) {
        if let Some(bp) = self.selected.and_then(|i| self.bps.get(i)) {
            self.condition = bp.condition.clone();
            self.editing = true
        }
    }
    fn breakpoints(&mut self, ui: &mut Ui) {
        header(ui, &[("ID", 0.20), ("Location", 0.41), ("Condition", 0.39)]);
        ScrollArea::vertical().id_salt("debug-bps").show(ui, |ui| {
            for id in 0..self.bps.len() {
                let bp = &self.bps[id];
                let (file, line) = (bp.file, bp.line);
                let name = &self.documents[file].title;
                let label = format!("{} {}", if bp.enabled { "?" } else { "	" }, id + 1);
                let location = format!("{line}: {name}");
                let r = line_row(
                    ui,
                    self.selected == Some(id),
                    &[(&label, 0.2), (&location, 0.41), (&bp.condition, 0.39)],
                )
                .on_hover_text(format!(
                    "{name}:{line}\n{}  Ignore: {}{}",
                    bp.condition,
                    bp.ignore,
                    if bp.once { " (temporary)" } else { "" }
                ));
                if r.clicked() {
                    self.selected = Some(id);
                    self.select(file, line);
                    self.editing = false;
                    if r.interact_pointer_pos()
                        .is_some_and(|p| p.x < r.rect.left() + r.rect.width() * 0.2)
                    {
                        self.bps[id].enabled = !self.bps[id].enabled;
                        self.sync_bp()
                    }
                }
                if r.double_clicked() {
                    self.selected = Some(id);
                    self.edit_bp()
                }
            }
        });
    }
    fn stack(&mut self, ui: &mut Ui) {
        header(ui, &[("Level", 0.20), ("Name", 0.4), ("Location", 0.4)]);
        ScrollArea::vertical()
            .id_salt("debug-stack")
            .show(ui, |ui| {
                for level in 0..self.frames.len() {
                    let f = &self.frames[level];
                    let loc = format!("{}:{}:{}", self.documents[f.file].title, f.line, f.column);
                    if line_row(
                        ui,
                        level == self.level,
                        &[(&level.to_string(), 0.20), (&f.function, 0.4), (&loc, 0.4)],
                    )
                    .on_hover_text(&loc)
                    .clicked()
                    {
                        self.frame(level)
                    }
                }
            });
    }
    fn local_values(&mut self, ui: &mut Ui) {
        header(ui, &[("Name", 0.40), ("Value", 0.60)]);
        ScrollArea::vertical()
            .id_salt("debug-locals")
            .show(ui, |ui| {
                let scopes = self.locals.iter().map(|l| l.scope).collect::<BTreeSet<_>>();
                for scope in scopes.into_iter().rev() {
                    let name = if scope == 0 {
                        "Scope".to_owned()
                    } else {
                        format!("Scope ({scope})")
                    };
                    egui::CollapsingHeader::new(name)
                        .id_salt(("dbg-scope", scope))
                        .default_open(scope != 0)
                        .show(ui, |ui| {
                            for l in self.locals.iter().filter(|l| l.scope == scope) {
                                let mut chosen = None;
                                nested(ui, l, &l.name, &mut chosen);
                                if let Some(value) = chosen {
                                    self.input = value;
                                    self.tab = 6;
                                    self.visible[6] = true
                                }
                            }
                        });
                }
            });
    }
    fn searchbar(&mut self, ui: &mut Ui) {
        if !self.search {
            return;
        }
        ui.horizontal(|ui| {
            let field = if self.goto {
                &mut self.goto_text
            } else {
                &mut self.filter
            };
            let r = ui.add(
                TextEdit::singleline(field)
                    .hint_text(if self.goto {
                        "Go to line"
                    } else {
                        "Find in Script"
                    })
                    .char_limit(256)
                    .desired_width((ui.available_width() - 69.).max(40.)),
            );
            if self.focus_search {
                r.request_focus();
                self.focus_search = false
            }
            if (r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)))
                || ui
                    .small_button(if self.goto { "Go" } else { "Find" })
                    .clicked()
            {
                if self.goto {
                    if let Ok(n) = self.goto_text.parse::<usize>() {
                        self.select(self.file, n);
                        self.search = false
                    }
                } else {
                    self.find(false)
                }
            }
            if ui.small_button("x").clicked() {
                self.search = false;
                self.highlight.clear()
            }
        });
    }
    pub(super) fn code(&mut self, ui: &mut Ui) {
        self.searchbar(ui);
        let Some(doc) = self.documents.get(self.file) else {
            ui.centered_and_justified(|ui| ui.label(&self.reason));
            return;
        };
        let cols = ((ui.available_width() - 65.) / 6.6).floor().max(8.) as usize;
        if self.cols != cols {
            self.cols = cols;
            self.rows = wrap(&doc.source, cols);
            self.focus = true
        }
        let current = self
            .frames
            .get(self.level)
            .filter(|f| f.file == self.file)
            .map(|f| f.line);
        let h = ui.available_height();
        let mut area = ScrollArea::vertical()
            .id_salt(("debug-source", self.file))
            .auto_shrink([false, false]);
        if self.focus {
            let at = self.rows.partition_point(|(n, _, _)| *n < self.line);
            self.focus = false;
            area = area.vertical_scroll_offset((at as f32 * ROW - h / 2.).max(0.));
        }
        let mut toggle = None;
        ui.painter().rect_filled(ui.max_rect(), 0., WHITE);
        area.show_rows(ui, ROW, self.rows.len(), |ui, range| {
            ui.spacing_mut().item_spacing.y = 0.;
            for index in range {
                let (line, bytes, first) = &self.rows[index];
                let value = &doc.source[bytes.clone()];
                let (r, response) =
                    ui.allocate_exact_size(vec2(ui.available_width(), ROW), egui::Sense::click());
                let x = r.left() + 49.;
                let p = ui.painter();
                let center = r.center().y;
                let shade = if current == Some(*line) {
                    Some(Color32::from_rgb(155, 255, 158))
                } else if self.line == *line {
                    Some(Color32::from_rgb(206, 231, 252))
                } else if !self.highlight.is_empty()
                    && value
                        .to_lowercase()
                        .contains(&self.highlight.to_lowercase())
                {
                    Some(Color32::from_rgb(255, 244, 153))
                } else {
                    None
                };
                if let Some(color) = shade {
                    p.rect_filled(r, 0., color);
                }
                p.rect_filled(
                    egui::Rect::from_min_max(r.min, egui::pos2(x - 3., r.bottom())),
                    0.,
                    Color32::from_gray(247),
                );
                if *first {
                    p.text(
                        egui::pos2(x - 5., center),
                        egui::Align2::RIGHT_CENTER,
                        line.to_string(),
                        egui::FontId::monospace(11.),
                        if doc.executable.contains(line) {
                            BLUE
                        } else {
                            Color32::from_rgb(88, 142, 163)
                        },
                    );
                    if let Some(bp) = self
                        .bps
                        .iter()
                        .find(|b| b.file == self.file && b.line == *line)
                    {
                        p.circle_filled(
                            egui::pos2(r.left() + 6., center),
                            5.,
                            if bp.enabled {
                                Color32::RED
                            } else {
                                Color32::GRAY
                            },
                        );
                    }
                    if current == Some(*line) {
                        let a = egui::pos2(r.left() + 3., center);
                        p.add(egui::Shape::convex_polygon(
                            vec![a + vec2(0., -5.), a + vec2(10., 0.), a + vec2(0., 5.)],
                            Color32::YELLOW,
                            Stroke::new(1_f32, Color32::from_rgb(147, 114, 0)),
                        ));
                    }
                }
                paint_js(p, egui::pos2(x, center), value);
                if response.clicked() {
                    self.line = *line;
                    if response.interact_pointer_pos().is_some_and(|at| at.x < x) {
                        toggle = Some(*line)
                    }
                }
                if response.double_clicked() {
                    toggle = Some(*line)
                }
            }
        });
        if let Some(line) = toggle {
            self.toggle(self.file, line)
        }
    }
}
// Keep repainting independent of source length: only lay out visible rows.
// Every visual fragment still resolves to its exact 1-based original line.
fn wrap(text: &str, cols: usize) -> Vec<(usize, Range<usize>, bool)> {
    let mut rows = vec![];
    let mut pos = 0;
    for (n, raw) in text.split_inclusive('\n').enumerate() {
        let line = raw.trim_end_matches(['\n', '\r']);
        let mut start = 0;
        for (i, (byte, _)) in line.char_indices().enumerate() {
            if i > 0 && i % cols == 0 {
                rows.push((n + 1, pos + start..pos + byte, start == 0));
                start = byte
            }
        }
        rows.push((n + 1, pos + start..pos + line.len(), start == 0));
        pos += raw.len();
    }
    rows
}
fn paint_js(p: &egui::Painter, at: egui::Pos2, text: &str) {
    let mut job = egui::text::LayoutJob::default();
    let mut rest = text;
    let green = Color32::from_rgb(0, 125, 34);
    while !rest.is_empty() {
        let mut end = rest.chars().next().unwrap().len_utf8();
        let color = if rest.starts_with("//") || rest.starts_with("/*") || rest.starts_with("*/") {
            end = rest.len();
            green
        } else if rest.starts_with(['\'', '"', '\u{60}']) {
            let quote = rest.as_bytes()[0] as char;
            end = rest[1..].find(quote).map(|i| i + 2).unwrap_or(rest.len());
            green
        } else if rest.as_bytes()[0].is_ascii_alphanumeric() || rest.starts_with('_') {
            end = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            match &rest[..end] {
                "function" | "if" | "else" | "while" | "for" | "var" | "let" | "const"
                | "return" | "true" | "false" | "null" | "undefined" | "debugger" => {
                    Color32::from_rgb(153, 101, 0)
                }
                _ => BLACK,
            }
        } else {
            Color32::from_rgb(18, 34, 144)
        };
        job.append(
            &rest[..end],
            0.,
            egui::TextFormat {
                font_id: egui::FontId::monospace(11.),
                color,
                ..Default::default()
            },
        );
        rest = &rest[end..]
    }
    let galley = p.layout_job(job);
    p.galley(at - vec2(0., galley.size().y / 2.), galley, BLACK);
}

#[cfg(test)]
mod tests {
    #[test]
    fn line_wrapping_keeps_real_locations() {
        let text = "????????�\r\n\nlet a=3;";
        let rows = super::wrap(text, 4);
        assert_eq!(
            rows.iter().filter(|r| r.2).map(|r| r.0).collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert_eq!(
            rows.iter().map(|r| &text[r.1.clone()]).collect::<String>(),
            "????????�let a=3;"
        )
    }
}
