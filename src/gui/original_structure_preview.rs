// Header-table filters retain their content width in narrow windows; only
// the visible subset of data rows is materialized by the shared DataGrid.
fn structure_grid(
    ui: &mut Ui,
    r: Rect,
    id: &str,
    table: &mut DataGrid,
    columns: &[(&str, f32)],
    rows: &[TableRow],
) -> Option<Action> {
    let mut action = None;
    let min = columns.iter().map(|(_, w)| w.abs()).sum::<f32>()
        + if columns.iter().any(|c| c.1 == 0.) {
            144.
        } else {
            90.
        };
    widgets::inside(ui, r, id, |ui| {
        ui.set_clip_rect(r.intersect(ui.clip_rect()));
        ui.spacing_mut().item_spacing = vec2(0., 0.);
        ScrollArea::horizontal()
            .id_salt("table-scroll-x")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let bounds = Rect::from_min_size(
                    ui.min_rect().min,
                    vec2(
                        min.max(r.width()),
                        (r.height() - if min > r.width() { 14. } else { 0. }).max(40.),
                    ),
                );
                ui.set_min_size(bounds.size());
                action = table.draw(ui, bounds, "bounded-table", columns, rows);
            });
    });
    action
}
impl StructurePreview {
    fn select(&mut self, span: Extent) {
        self.focus = Some(span);
        self.jump = true;
    }
    fn buffer(&mut self, report: &Report, at: usize, len: usize) -> bool {
        if len == 0 || at.saturating_add(len) as u64 > report.stamp.len {
            return false;
        }
        if self
            .page
            .as_ref()
            .is_some_and(|p| p.contains(at as u64, (at + len) as u64))
        {
            return true;
        }
        if self.error.is_some() {
            return false;
        }
        let start = at.saturating_sub(16384);
        match HexBytes::load(
            &report.path,
            report.stamp,
            start as u64,
            HEX_BUFFER.max((at + len - start) as u64),
        ) {
            Ok(data) => {
                self.page = Some(data);
                true
            }
            Err(e) => {
                self.error = Some(e);
                false
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn draw(
        &mut self,
        ui: &mut Ui,
        area: Rect,
        r: &Report,
        span: Extent,
        base: Option<u64>,
        icons: &Icons,
        colons: bool,
        tabs: bool,
    ) -> Option<Action> {
        if area.width() < 20. || area.height() < 40. {
            return None;
        }
        if self.active != Some(span) {
            self.active = Some(span);
            self.focus = Some(Extent {
                at: span.at,
                len: usize::from(span.len > 0),
            });
            self.jump = true;
            self.error = None;
            self.search = strings::Strings::default();
        }
        let mut action = None;
        let mut inner = area;
        if tabs {
            let mut x = area.left();
            for (show, label, width) in [(false, "Hex", 44.), (true, "Strings", 60.)] {
                let active = self.strings == show;
                let top = area.top() + if active { 0. } else { 2. };
                let tab = Rect::from_min_max(pos2(x, top), pos2(x + width, area.top() + 26.));
                let resp = ui.interact(tab, ui.id().with(("bounded-tab", show)), Sense::click());
                let bg = if active {
                    Color32::WHITE
                } else if resp.hovered() {
                    Color32::from_rgb(225, 240, 255)
                } else {
                    Color32::from_gray(234)
                };
                ui.painter().rect(
                    tab,
                    2,
                    bg,
                    Stroke::new(1.0_f32, widgets::EDGE),
                    egui::StrokeKind::Inside,
                );
                widgets::text(
                    ui.painter(),
                    tab.center(),
                    Align2::CENTER_CENTER,
                    label,
                    widgets::controls(ui),
                    widgets::TEXT,
                    bg,
                );
                if resp.clicked() {
                    self.strings = show;
                }
                x += width;
            }
            inner.min.y += 26.;
        }
        if inner.height() < 15. {
            return None;
        }
        if self.strings && tabs {
            return widgets::inside(ui, inner, "bounded-strings", |ui| {
                ui.set_clip_rect(inner.intersect(ui.clip_rect()));
                ui.spacing_mut().item_spacing = vec2(6., 5.);
                self.search
                    .draw_region(ui, r, icons, span.at, span.len, base)
            });
        }
        body(ui, inner, "bounded-preview", |ui| {
            if let Some(e) = &self.error {
                ui.colored_label(Color32::DARK_RED, e);
                return;
            }
            if span.len == 0 {
                return;
            }
            ScrollArea::horizontal()
                .id_salt("range-x")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_min_width(660.);
                    let (head, _) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 20.), Sense::hover());
                    let mut x = head.left();
                    for (title, w) in [
                        (if tabs { "Address" } else { "Offset" }, 92.),
                        (" 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f", 388.),
                        ("Symbols", 180.),
                    ] {
                        let cell = Rect::from_min_size(pos2(x, head.top()), vec2(w, 20.));
                        let bg = Color32::from_gray(244);
                        ui.painter().rect(
                            cell,
                            2,
                            bg,
                            Stroke::new(1.0_f32, Color32::from_gray(168)),
                            egui::StrokeKind::Inside,
                        );
                        inspect_text(ui, cell, title, Align2::LEFT_CENTER, bg, widgets::TEXT);
                        x += w;
                    }
                    let mut scroll = ScrollArea::vertical()
                        .id_salt(("range-y", span.at, span.len))
                        .auto_shrink([false, false]);
                    if self.jump {
                        self.jump = false;
                        if let Some(f) = self.focus {
                            let y = (f.at.saturating_sub(span.at) / 16) as f32 * 16.;
                            scroll = scroll.vertical_scroll_offset((y - 32.).max(0.));
                        }
                    }
                    scroll.show_rows(ui, 16., span.len.div_ceil(16), |ui, range| {
                        let first = span.at + range.start * 16;
                        let needed = (range.len() * 16).min(span.end().saturating_sub(first));
                        if !self.buffer(r, first, needed) {
                            return;
                        }
                        for i in range {
                            let at = span.at + i * 16;
                            let n = 16.min(span.end().saturating_sub(at));
                            let Some(bytes) = self.page.as_ref().and_then(|b| b.get(at as u64, n))
                            else {
                                continue;
                            };
                            let (line, resp) = ui.allocate_exact_size(
                                vec2(ui.available_width(), 16.),
                                Sense::click(),
                            );
                            let label = if colons {
                                format!("{:04x}:{:04x}", at >> 16, at & 65535)
                            } else {
                                format!("{at:08x}")
                            };
                            let part =
                                |x, w| Rect::from_min_size(line.min + vec2(x, 0.), vec2(w, 16.));
                            inspect_text(
                                ui,
                                part(0., 92.),
                                &label,
                                Align2::CENTER_CENTER,
                                Color32::WHITE,
                                Color32::from_gray(55),
                            );
                            for (j, &b) in bytes.iter().enumerate() {
                                let selected = self
                                    .focus
                                    .is_some_and(|s| (s.at..s.end()).contains(&(at + j)));
                                let shade = if selected {
                                    Color32::from_gray(225)
                                } else {
                                    Color32::WHITE
                                };
                                let byte = part(102. + j as f32 * 24., 21.);
                                let chr = part(490. + j as f32 * 10., 10.);
                                if selected {
                                    for rect in [byte, chr] {
                                        ui.painter().rect(
                                            rect,
                                            0,
                                            shade,
                                            Stroke::new(1.0_f32, Color32::from_gray(60)),
                                            egui::StrokeKind::Inside,
                                        );
                                    }
                                }
                                let symbol = if (32..=126).contains(&b) || b >= 160 {
                                    char::from(b)
                                } else {
                                    '.'
                                };
                                inspect_text(
                                    ui,
                                    byte,
                                    &format!("{b:02x}"),
                                    Align2::CENTER_CENTER,
                                    shade,
                                    widgets::TEXT,
                                );
                                inspect_text(
                                    ui,
                                    chr,
                                    &symbol.to_string(),
                                    Align2::CENTER_CENTER,
                                    shade,
                                    widgets::TEXT,
                                );
                            }
                            if (resp.clicked() || resp.double_clicked())
                                && let Some(p) = resp.interact_pointer_pos()
                            {
                                let x = p.x - line.left();
                                let pos = if x >= 490. {
                                    ((x - 490.) / 10.) as usize
                                } else {
                                    ((x - 102.).max(0.) / 24.) as usize
                                };
                                let offset = at + pos.min(n.saturating_sub(1));
                                self.focus = Some(Extent { at: offset, len: 1 });
                                if resp.double_clicked() {
                                    action = Some(Action::OpenHex(offset as u64));
                                }
                            }
                            resp.context_menu(|ui| {
                                if structure_menu_item(ui, "Copy", "Copy row", true).clicked() {
                                    ui.ctx().copy_text(
                                        bytes
                                            .iter()
                                            .map(|b| format!("{b:02x}"))
                                            .collect::<Vec<_>>()
                                            .join(" "),
                                    );
                                    ui.close_menu();
                                }
                                if structure_menu_item(ui, "Binary", "Hex", true).clicked() {
                                    action = Some(Action::OpenHex(at as u64));
                                    ui.close_menu();
                                }
                            });
                        }
                    });
                });
        });
        action
    }
}
