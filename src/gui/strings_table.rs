impl Strings {
    fn navigate(&mut self, ui: &mut Ui, grid: &Grid, total: usize) -> bool {
        if total == 0 || ui.memory(|m| m.focused().is_some() || m.any_popup_open()) {
            return false;
        }
        let old = self.surface.selected_row;
        let mut selected = old.unwrap_or(self.surface.top).min(total - 1);
        let mut moved = true;
        let mut follow = false;
        ui.input(|i| {
            if i.key_pressed(Key::ArrowDown) {
                if old.is_some() {
                    selected = selected.saturating_add(1);
                }
            } else if i.key_pressed(Key::ArrowUp) {
                selected = selected.saturating_sub(1);
            } else if i.key_pressed(Key::PageDown) {
                selected = selected.saturating_add(grid.page);
            } else if i.key_pressed(Key::PageUp) {
                selected = selected.saturating_sub(grid.page);
            } else if i.key_pressed(Key::Home) {
                selected = 0;
            } else if i.key_pressed(Key::End) {
                selected = total - 1;
            } else if i.key_pressed(Key::Enter) && old.is_some() {
                follow = true;
            } else {
                moved = false;
            }
        });
        if moved {
            selected = selected.min(total - 1);
            self.surface.selected_row = Some(selected);
            self.table.selected = Some(self.order.at(selected));
            self.surface.top = self
                .surface
                .top
                .min(selected)
                .max((selected + 1).saturating_sub(grid.page));
        }
        follow
    }
    fn table_head(&mut self, ui: &mut Ui, g: &Grid, x: f32, font: &FontId) {
        let top = g.viewport.top();
        let mut x = x;
        let mut next = None;
        let mut reset = None;
        let sorted = self.table.sort;
        for (c, &width) in g.widths.iter().enumerate() {
            let rect_header = rect(x, top, width, 20.);
            if rect_header.intersects(ui.clip_rect()) {
                let order = match sorted {
                    Some((col, rev)) if c == col => Some(!rev),
                    None if c == 0 => Some(false),
                    _ => None,
                };
                if header(ui, rect_header, c, order, font).clicked() {
                    next = Some((c, sorted.is_some_and(|(col, rev)| col == c && !rev)));
                }
                let gutter = rect(x + width - 3., top, 6., 20.).intersect(ui.clip_rect());
                if gutter.is_positive() {
                    let resp = ui
                        .interact(
                            gutter,
                            ui.make_persistent_id(("string-col-width", c)),
                            Sense::click_and_drag(),
                        )
                        .on_hover_cursor(CursorIcon::ResizeHorizontal);
                    if resp.double_clicked() {
                        reset = Some(c);
                    } else if resp.dragged() {
                        self.surface.widths[c] =
                            Some((width + resp.drag_delta().x).round().clamp(25., 4096.));
                    }
                }
                let area = rect(x, top + 22., width - 2., 24.);
                let changed = edit(
                    ui,
                    area,
                    FILTERS[c],
                    &mut self.table.filters[c],
                    FILTERS[c],
                    true,
                    font.clone(),
                    4096,
                    false,
                )
                .changed();
                self.table.dirty |= changed;
            }
            x += width;
        }
        if let Some(col) = reset {
            self.surface.widths[col] = None;
        }
        if let Some(order) = next {
            self.table.sort = Some(order);
            self.table.dirty = true;
        }
    }
    fn visible_table(&mut self, ui: &mut Ui, grid: Rect, r: &Report) -> Option<Action> {
        if self.table.filters.len() != 7 {
            self.table.filters = vec![String::new(); 7];
        }
        let index = self.index.clone();
        let total = index.as_deref().map_or(0, |idx| self.order.len(idx));
        let p = ui.painter().clone();
        p.rect(
            grid,
            0,
            WHITE,
            Stroke::new(1.0_f32, EDGE),
            StrokeKind::Inside,
        );
        let widths = std::array::from_fn(|i| {
            self.surface.widths[i].unwrap_or(self.surface.auto[i].max(BASE_WIDTHS[i]))
        });
        let layout = Grid::layout(grid, widths, total);
        let g = &layout;
        if !g.body.is_positive() {
            return None;
        }
        if self.reset_scroll {
            self.surface.top = 0;
            self.surface.left = 0;
            self.reset_scroll = false;
        }
        let max_top = total.saturating_sub(g.page);
        let max_left = 7 - g.cols;
        self.surface.top = self.surface.top.min(max_top);
        self.surface.left = self.surface.left.min(max_left);
        if ui.rect_contains_pointer(g.viewport) && !ui.memory(|m| m.any_popup_open()) {
            let delta = ui.input(|i| i.raw_scroll_delta);
            let steps = |v: f32| ((v.abs() / 40.).round().max(1.) * 3.) as usize;
            if delta.y.abs() >= 0.1 {
                if delta.y > 0. {
                    self.surface.top = self.surface.top.saturating_sub(steps(delta.y));
                } else {
                    self.surface.top = self.surface.top.saturating_add(steps(delta.y)).min(max_top);
                }
            }
            if delta.x.abs() >= 0.1 {
                if delta.x > 0. {
                    self.surface.left = self.surface.left.saturating_sub(1);
                } else {
                    self.surface.left = self.surface.left.saturating_add(1).min(max_left);
                }
            }
        }
        if let Some(bar) = g.horizontal {
            scrollbar(
                ui,
                bar,
                false,
                &mut self.surface.left,
                7,
                g.cols,
                &mut self.surface.dragging,
            );
        }
        if let Some(bar) = g.vertical {
            scrollbar(
                ui,
                bar,
                true,
                &mut self.surface.top,
                total,
                g.page,
                &mut self.surface.dragging,
            );
        }
        if g.horizontal.is_some() && g.vertical.is_some() {
            p.rect_filled(
                rect(g.viewport.right(), g.viewport.bottom(), BAR, BAR),
                0,
                WINDOW,
            );
        }
        let follow = self.navigate(ui, g, total);
        let origin = g.left(self.surface.left);
        let font = FontId::monospace(13.);
        let head = rect(
            g.viewport.left(),
            g.viewport.top(),
            g.viewport.width(),
            HEADER,
        );
        p.rect_filled(head, 0, WINDOW);
        inside(ui, head, "strings-headers", |ui| {
            self.table_head(ui, g, origin, &font)
        });
        let idx = index?;
        let mut open = if follow { self.table.selected } else { None };
        let mut disasm = None;
        let mut demangle = None;
        let clip = g.body.intersect(ui.clip_rect());
        let paint = p.with_clip_rect(clip);
        let end = total.min(self.surface.top.saturating_add(g.page + 1));
        for n in self.surface.top..end {
            let at = self.order.at(n);
            let y = g.body.top() + ROW * (n - self.surface.top) as f32;
            let row = rect(g.body.left(), y, g.body.width(), ROW);
            let hit = row.intersect(clip);
            if !hit.is_positive() {
                break;
            }
            let response = ui.interact(
                hit,
                ui.make_persistent_id(("strings-row", at)),
                Sense::click(),
            );
            if response.clicked() || response.secondary_clicked() {
                self.table.selected = Some(at);
                self.surface.selected_row = Some(n);
                response.surrender_focus();
            }
            let cells = idx.cells(at);
            let active = self.table.selected == Some(at);
            if active {
                paint.rect_filled(row, 0, HIGHLIGHT);
            }
            response.context_menu(|ui| {
                ui.set_min_width(105.);
                ui.menu_button("Copy", |ui| {
                    for (i, cell) in cells.iter().enumerate() {
                        if ui
                            .button(format!(
                                "{}: {}",
                                NAMES[i],
                                cell.chars().take(42).collect::<String>()
                            ))
                            .clicked()
                        {
                            ui.ctx().copy_text(cell.clone());
                            ui.close_menu();
                        }
                    }
                    ui.separator();
                    if ui.button("Row").clicked() {
                        ui.ctx().copy_text(cells.join("\t"));
                        ui.close_menu();
                    }
                });
                ui.menu_button("Follow in", |ui| {
                    if ui.button("Hex").clicked() {
                        open = Some(at);
                        ui.close_menu();
                    }
                    if ui.button("Disasm").clicked() {
                        disasm = Some(at);
                        ui.close_menu();
                    }
                });
                if ui.button("Demangle").clicked() {
                    demangle = Some(cells[6].clone());
                    ui.close_menu();
                }
            });
            if active
                && !ui.ctx().wants_keyboard_input()
                && ui.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy)))
            {
                ui.ctx().copy_text(cells.join("\t"));
            }
            let (ink, bg) = if active {
                (WHITE, HIGHLIGHT)
            } else {
                (TEXT, WHITE)
            };
            let mut x = origin;
            for (i, cell) in cells.iter().enumerate() {
                let width = g.widths[i];
                let region = rect(x, y, width - 1., ROW - 1.);
                if region.intersects(clip) {
                    let rect = region.intersect(clip);
                    let painter = p.with_clip_rect(rect);
                    let (at, align) = if matches!(i, 0 | 1 | 2 | 4) {
                        (region.right_center() - vec2(3., 0.), Align2::RIGHT_CENTER)
                    } else {
                        (region.left_center() + vec2(3., 0.), Align2::LEFT_CENTER)
                    };
                    let rendered = if i == 6 || i == 3 {
                        widgets::elide(ui, cell, &font, width - 7.)
                    } else {
                        cell.clone()
                    };
                    text(&painter, at, align, &rendered, font.clone(), ink, bg);
                    if rendered != *cell {
                        response.clone().on_hover_text(cell);
                    }
                }
                paint.rect_filled(rect(x + width - 1., y, 1., ROW), 0, GRID);
                x += width;
            }
            paint.rect_filled(
                rect(row.left(), row.bottom() - 1., row.width(), 1.),
                0,
                GRID,
            );
        }
        if let Some(value) = demangle {
            self.surface.demangle = Some(value);
        }
        let start = self.scope.as_ref().map_or(0, |s| s.start);
        let offset = |i: usize| {
            start
                .checked_add(idx.spans[i].offset as u64)
                .filter(|&off| off < r.stamp.len)
        };
        if let Some(i) = disasm {
            self.disasm_at = offset(i);
        }
        if let Some(i) = open {
            self.follow = Some(idx.spans[i]);
            return offset(i).map(Action::OpenHex);
        }
        None
    }
    pub(super) fn pane(&mut self, ui: &mut Ui, r: &Report) -> Option<Action> {
        self.poll(ui.ctx());
        if !self.started {
            self.search(ui.ctx(), r);
        }
        let area = ui.available_rect_before_wrap();
        if area.width() < 80. || area.height() < 91. {
            return None;
        }
        let busy = self.worker.is_some();
        let before = (
            self.query.clone(),
            self.regex,
            self.surface.top,
            self.surface.left,
            self.table.selected,
            self.table.sort,
        );
        let (save, search) = inside(
            ui,
            rect(area.left(), area.top(), area.width(), 24.),
            "strings-toolbar",
            |ui| {
                if busy {
                    ui.disable();
                }
                self.toolbar(ui, r, area)
            },
        );
        if search && !busy {
            self.search(ui.ctx(), r);
        }
        if save
            && !busy
            && let Some(index) = self.index.clone()
        {
            match choose_new(r, "Strings", "txt") {
                Err(e) => self.error = Some(e),
                Ok(Some(file)) => {
                    let order = self.order.clone();
                    self.spawn(ui.ctx(), "Saving...", move |_| {
                        order.export(&index, file).map(|_| Reply::Saved)
                    });
                }
                Ok(None) => {}
            }
        }
        let table = rect(
            area.left(),
            area.top() + 30.,
            area.width(),
            area.height() - 52.,
        );
        let result = inside(ui, table, "strings-index", |ui| {
            self.visible_table(ui, table, r)
        });
        self.apply_filters(ui.ctx());
        let bar = rect(area.left(), area.bottom() - 16., area.width(), 16.);
        let (caption, percent) = if let Some(worker) = &self.worker {
            (worker.label.to_string(), 0)
        } else if let Some(error) = self.error.as_ref() {
            let s = widgets::elide(ui, error, &widgets::controls(ui), bar.width() - 8.);
            if ui
                .interact(bar, ui.id().with("error"), Sense::click())
                .on_hover_text(error)
                .clicked()
            {
                self.error = None;
            }
            (s, 0)
        } else if let Some(index) = self.index.as_deref() {
            let n = self.order.len(index);
            let count = index.spans.len();
            let percent = if n == count {
                if self.surface.fresh || self.table.sort.is_some() {
                    100
                } else {
                    0
                }
            } else {
                100 * n / count.max(1)
            };
            (self.order.status(index), percent)
        } else {
            (String::new(), 0)
        };
        status(ui, bar, &caption, percent);
        if let Some(input) = self.surface.demangle.as_deref() {
            let mut close = false;
            let mut result = dialogs::demangle(input, 0);
            let response =
                egui::Modal::new(ui.id().with("strings-demangle")).show(ui.ctx(), |ui| {
                    ui.set_min_width(385.);
                    ui.heading("Demangle");
                    ui.monospace(input);
                    ui.add(
                        egui::TextEdit::multiline(&mut result)
                            .font(egui::TextStyle::Monospace)
                            .desired_rows(3),
                    );
                    close = ui.button("Close").clicked();
                });
            if close || response.should_close() {
                self.surface.demangle = None;
            }
        }
        if before
            != (
                self.query.clone(),
                self.regex,
                self.surface.top,
                self.surface.left,
                self.table.selected,
                self.table.sort,
            )
        {
            self.stage = self.stage.saturating_add(1);
            ui.ctx().request_repaint();
        }
        ui.advance_cursor_after_rect(area);
        result
    }
}
