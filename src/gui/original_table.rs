// Filter row, per-column sort, virtual scrolling and export shared by the Qt
// style Hash, Strings and Entropy tables. Display text is independent of the
// optional source offset; import checksums have no corresponding file range.
pub(crate) struct TableRow {
    pub(crate) cells: Vec<String>,
    pub(crate) offset: Option<usize>,
    pub(crate) size: usize,
}
#[derive(Default)]
pub(crate) struct DataGrid {
    order: Vec<usize>,
    pub(crate) filters: Vec<String>,
    pub(crate) sort: Option<(usize, bool)>,
    pub(crate) dirty: bool,
    pub(crate) selected: Option<usize>,
}
impl DataGrid {
    pub(crate) fn reset(&mut self) {
        self.selected = None;
        self.order.clear();
        self.dirty = true;
    }
    fn filter(&mut self, rows: &[TableRow]) {
        self.order.clear();
        let lower: Vec<_> = self.filters.iter().map(|s| s.to_lowercase()).collect();
        for (i, r) in rows.iter().enumerate() {
            if lower
                .iter()
                .zip(&r.cells)
                .all(|(f, v)| f.is_empty() || v.to_lowercase().contains(f))
            {
                self.order.push(i);
            }
        }
        if let Some((col, rev)) = self.sort {
            self.order.sort_by(|&a, &b| {
                let a = rows[a].cells[col].as_str();
                let b = rows[b].cells[col].as_str();
                let cmp = match (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) {
                    (Ok(va), Ok(vb)) => va.cmp(&vb),
                    _ => a.cmp(b),
                };
                if rev { cmp.reverse() } else { cmp }
            });
        }
        self.dirty = false;
    }
    pub(crate) fn export(&self, cols: &[(&str, f32)], rows: &[TableRow]) -> String {
        let mut text = cols.iter().map(|c| c.0).collect::<Vec<_>>().join("\t");
        text.push_str("\r\n");
        for i in &self.order {
            if let Some(row) = rows.get(*i) {
                text.push_str(&row.cells.join("\t"));
                text.push_str("\r\n");
            }
        }
        text
    }
    /// Shared controls for regular rows and the lazily materialized strings index.
    pub(crate) fn headers(&mut self, ui: &mut Ui, r: Rect, cols: &[(&str, f32)]) -> Vec<f32> {
        if self.filters.len() != cols.len() {
            self.filters = vec![String::new(); cols.len()];
            self.reset();
            self.sort = None;
        }
        let width = ui.available_width();
        let fixed = cols.iter().map(|c| c.1.abs()).sum::<f32>();
        let fluid = cols.iter().filter(|c| c.1 == 0.).count().max(1) as f32;
        let scale = if fixed > 0. {
            ((width - 90.) / fixed).clamp(0.35, 1.)
        } else {
            1.
        };
        let widths = cols
            .iter()
            .map(|p| {
                if p.1 == 0. {
                    ((width - fixed * scale) / fluid).max(10.)
                } else {
                    p.1 * scale
                }
            })
            .collect::<Vec<_>>();
        let mut x = r.left() + 1.;
        let head = ui.allocate_exact_size(vec2(width, 21.), Sense::hover()).0;
        let filter = ui.allocate_exact_size(vec2(width, 26.), Sense::hover()).0;
        for (i, (&(name, _), &w)) in cols.iter().zip(&widths).enumerate() {
            let cell = Rect::from_min_size(pos2(x, head.top()), vec2(w.abs(), 21.));
            ui.painter().rect(
                cell,
                0,
                Color32::from_gray(241),
                Stroke::new(1.0_f32, Color32::from_gray(190)),
                egui::StrokeKind::Inside,
            );
            let right = w < 0.;
            let p = if right {
                cell.right_center() - vec2(4., 0.)
            } else {
                cell.left_center() + vec2(3., 0.)
            };
            ui.painter().with_clip_rect(cell).text(
                p,
                if right {
                    Align2::RIGHT_CENTER
                } else {
                    Align2::LEFT_CENTER
                },
                name,
                FontId::monospace(12.),
                widgets::TEXT,
            );
            if self.sort.map_or(i == 0, |(s, _)| i == s) {
                let pos = if right {
                    cell.left_center() + vec2(6., 0.)
                } else {
                    cell.right_center() - vec2(7., 0.)
                };
                let direction = if self.sort.is_some_and(|(_, rev)| rev) {
                    -1.
                } else {
                    1.
                };
                ui.painter().add(egui::Shape::convex_polygon(
                    vec![
                        pos + vec2(-4., -2. * direction),
                        pos + vec2(4., -2. * direction),
                        pos + vec2(0., 2. * direction),
                    ],
                    Color32::DARK_GRAY,
                    Stroke::NONE,
                ));
            }
            if ui
                .interact(cell, ui.id().with(("head", i)), Sense::click())
                .clicked()
            {
                self.sort = Some((i, self.sort == Some((i, false))));
                self.dirty = true;
            }
            let rect = Rect::from_min_size(
                pos2(x + 1., filter.top() + 1.),
                vec2((w.abs() - 2.).max(5.), 23.),
            );
            widgets::inside(ui, rect, &format!("filter-{i}"), |ui| {
                self.dirty |= ui
                    .add_sized(
                        rect.size(),
                        egui::TextEdit::singleline(&mut self.filters[i])
                            .hint_text(format!("Filter {name}"))
                            .font(egui::TextStyle::Monospace)
                            .desired_width(rect.width())
                            .char_limit(512),
                    )
                    .on_hover_text(format!("Filter {name}"))
                    .changed();
            });
            x += w.abs();
        }
        widths
    }
    pub(crate) fn draw(
        &mut self,
        ui: &mut Ui,
        r: Rect,
        id: &str,
        cols: &[(&str, f32)],
        rows: &[TableRow],
    ) -> Option<Action> {
        let mut action = None;
        if self.filters.len() != cols.len() {
            self.filters = vec![String::new(); cols.len()];
            self.reset();
            self.sort = None;
        }
        body(ui, r, id, |ui| {
            let widths = self.headers(ui, r, cols);
            if self.dirty {
                self.filter(rows);
            }
            ScrollArea::vertical()
                .id_salt("records")
                .auto_shrink([false, false])
                .show_rows(ui, 19., self.order.len(), |ui, range| {
                    for at in range {
                        let i = self.order[at];
                        let Some(record) = rows.get(i) else {
                            continue;
                        };
                        let cells: Vec<_> = record
                            .cells
                            .iter()
                            .zip(&widths)
                            .map(|(s, w)| (s.as_str(), *w))
                            .collect();
                        let resp = table_row(ui, &cells, self.selected == Some(i), at % 2 == 1);
                        if resp.clicked() {
                            self.selected = Some(i);
                        }
                        if resp.double_clicked()
                            && let Some(n) = record.offset
                        {
                            action = Some(Action::OpenHex(n as u64));
                        }
                    }
                });
        });
        action
    }
}

pub(crate) fn table_row(
    ui: &mut Ui,
    cells: &[(&str, f32)],
    selected: bool,
    odd: bool,
) -> egui::Response {
    let (r, response) = ui.allocate_exact_size(vec2(ui.available_width(), 19.), Sense::click());
    let bg = if selected {
        widgets::HIGHLIGHT
    } else if response.hovered() {
        Color32::from_rgb(225, 240, 255)
    } else if odd {
        Color32::from_rgb(233, 231, 228)
    } else {
        Color32::WHITE
    };
    let fg = if selected {
        Color32::WHITE
    } else {
        widgets::TEXT
    };
    ui.painter().rect_filled(r, 0, bg);
    let mut x = r.left();
    let mut hovered = None;
    for &(text, width) in cells {
        let cell = Rect::from_min_size(pos2(x, r.top()), vec2(width.abs(), 19.));
        let p = if width < 0. {
            cell.right_center() - vec2(4., 0.)
        } else {
            cell.left_center() + vec2(3., 0.)
        };
        let align = if width < 0. {
            Align2::RIGHT_CENTER
        } else {
            Align2::LEFT_CENTER
        };
        if ui.rect_contains_pointer(cell) {
            hovered = Some(text);
        }
        ui.painter().with_clip_rect(cell.shrink(1.)).text(
            p,
            align,
            text,
            FontId::monospace(12.5),
            fg,
        );
        x += width.abs();
        ui.painter().vline(
            x - 0.5,
            r.y_range(),
            Stroke::new(1.0_f32, Color32::from_gray(200)),
        );
    }
    ui.painter().hline(
        r.x_range(),
        r.bottom() - 0.5,
        Stroke::new(1.0_f32, Color32::from_gray(200)),
    );
    let key = ui.id().with("table-cell");
    if response.secondary_clicked()
        && let Some(text) = hovered
    {
        ui.data_mut(|d| d.insert_temp(key, text.to_string()));
    }
    response.context_menu(|ui| {
        if ui.button("Copy").clicked() {
            if let Some(text) = ui.data(|d| d.get_temp::<String>(key)) {
                ui.ctx().copy_text(text);
            }
            ui.close_menu();
        }
        if ui.button("Copy row").clicked() {
            ui.ctx()
                .copy_text(cells.iter().map(|x| x.0).collect::<Vec<_>>().join("\t"));
            ui.close_menu();
        }
    });
    response.on_hover_text(hovered.unwrap_or_default())
}
