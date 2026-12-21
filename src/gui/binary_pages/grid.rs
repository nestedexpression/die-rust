//! SearchValuesWidget and Strings both use XModel_MSRecord. Share XTableView's
//! measured geometry, header, filter editor and whole-item Fusion scrollbars.
use super::*;
use crate::app::strings::surface::{Grid, edit, scrollbar, table_header};

#[derive(Default)]
pub(super) struct View {
    left: usize,
    top: usize,
    drag: Option<(bool, f32)>,
    widths: [Option<f32>; 7],
    auto: [f32; 7],
}

impl View {
    fn refilter(&mut self, grid: &mut DataGrid, rows: &[TableRow]) {
        if grid.dirty {
            grid.filter(rows);
            self.top = 0;
            if grid.selected.is_some_and(|i| !grid.order.contains(&i)) {
                grid.selected = None;
            }
        }
    }

    fn widths(&mut self, cols: &[(&str, f32); 7], rows: &[TableRow]) -> [f32; 7] {
        if self.auto[0] == 0. {
            self.auto = std::array::from_fn(|i| cols[i].1.abs());
            self.auto[0] = self.auto[0].max(26. + 8. * rows.len().to_string().len() as f32);
            // Address and region names can be wider than ordinary Binary on PE/ELF.
            for row in rows {
                for col in [1, 2, 3] {
                    let chars = row.cells[col].chars().take(50).count();
                    self.auto[col] = self.auto[col].max(9. + 8. * chars as f32);
                }
            }
        }
        std::array::from_fn(|i| self.widths[i].unwrap_or(self.auto[i]))
    }

    fn scroll(&mut self, ui: &mut Ui, layout: &Grid, total: usize) {
        let max_top = total.saturating_sub(layout.page);
        let max_left = 7 - layout.cols;
        self.top = self.top.min(max_top);
        self.left = self.left.min(max_left);
        if ui.rect_contains_pointer(layout.viewport) && !ui.memory(|m| m.any_popup_open()) {
            let wheel = ui.input(|i| i.raw_scroll_delta);
            if wheel.y.abs() >= 0.1 {
                let step = 3 * ((wheel.y.abs() / 40.).round().max(1.) as usize);
                self.top = if wheel.y > 0. {
                    self.top.saturating_sub(step)
                } else {
                    self.top.saturating_add(step).min(max_top)
                };
            }
            if wheel.x.abs() >= 0.1 {
                self.left = if wheel.x > 0. {
                    self.left.saturating_sub(1)
                } else {
                    (self.left + 1).min(max_left)
                };
            }
        }
        if let Some(area) = layout.horizontal {
            scrollbar(
                ui,
                area,
                false,
                &mut self.left,
                7,
                layout.cols,
                &mut self.drag,
            );
        }
        if let Some(area) = layout.vertical {
            scrollbar(
                ui,
                area,
                true,
                &mut self.top,
                total,
                layout.page,
                &mut self.drag,
            );
            if layout.horizontal.is_some() {
                ui.painter().rect_filled(
                    Rect::from_min_size(layout.viewport.max, vec2(14., 14.)),
                    0,
                    widgets::WINDOW,
                );
            }
        }
    }

    fn keys(&mut self, ui: &Ui, grid: &mut DataGrid, page: usize) {
        if grid.order.is_empty() || ui.memory(|m| m.focused().is_some() || m.any_popup_open()) {
            return;
        }
        let delta = ui.input(|i| {
            if i.key_pressed(Key::ArrowDown) {
                Some(1)
            } else if i.key_pressed(Key::ArrowUp) {
                Some(-1)
            } else if i.key_pressed(Key::PageDown) {
                Some(page as isize)
            } else if i.key_pressed(Key::PageUp) {
                Some(-(page as isize))
            } else if i.key_pressed(Key::Home) {
                Some(isize::MIN)
            } else if i.key_pressed(Key::End) {
                Some(isize::MAX)
            } else {
                None
            }
        });
        if let Some(delta) = delta {
            let old = grid
                .selected
                .and_then(|selected| grid.order.iter().position(|&i| i == selected));
            let n = if delta == 1 && old.is_none() {
                self.top
            } else {
                old.unwrap_or(self.top).saturating_add_signed(delta)
            };
            let n = n.min(grid.order.len() - 1);
            grid.selected = Some(grid.order[n]);
            self.top = self.top.min(n).max((n + 1).saturating_sub(page));
        }
    }

    fn header(
        &mut self,
        ui: &mut Ui,
        grid: &mut DataGrid,
        layout: &Grid,
        cols: &[(&str, f32); 7],
        font: &FontId,
    ) {
        let mut x = layout.left(self.left);
        let y = layout.viewport.top();
        let area = widgets::rect(layout.viewport.left(), y, layout.viewport.width(), 48.);
        ui.painter().rect_filled(area, 0, widgets::WINDOW);
        widgets::inside(ui, area, "search-header", |ui| {
            ui.set_clip_rect(area.intersect(ui.clip_rect()));
            for (i, &(title, align)) in cols.iter().enumerate() {
                let w = layout.widths[i];
                let cell = widgets::rect(x, y, w, 20.);
                if cell.intersects(area) {
                    let sort = grid.sort.filter(|(col, _)| *col == i).map(|p| p.1);
                    if table_header(ui, cell, i, title, align < 0., i == 6, sort, font).clicked() {
                        grid.sort = Some((i, grid.sort == Some((i, false))));
                        grid.dirty = true;
                    }
                    let handle = widgets::rect(cell.right() - 3., y, 6., 20.).intersect(area);
                    if handle.is_positive() {
                        let grip = ui
                            .interact(
                                handle,
                                ui.make_persistent_id(("search-width", i)),
                                Sense::click_and_drag(),
                            )
                            .on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
                        if grip.double_clicked() {
                            self.widths[i] = None;
                        } else if grip.dragged() {
                            self.widths[i] =
                                Some((w + grip.drag_delta().x).round().clamp(25., 4096.));
                        }
                    }
                    let field = widgets::rect(x, y + 22., w - 2., 24.);
                    let hint = format!("Filter {title}");
                    if edit(
                        ui,
                        field,
                        &hint,
                        &mut grid.filters[i],
                        &hint,
                        true,
                        font.clone(),
                        512,
                        false,
                    )
                    .changed()
                    {
                        grid.dirty = true;
                    }
                }
                x += w;
            }
        });
    }

    pub(super) fn draw(
        &mut self,
        grid: &mut DataGrid,
        ui: &mut Ui,
        area: Rect,
        cols: &[(&str, f32); 7],
        rows: &[TableRow],
    ) -> (Option<Action>, Option<u64>) {
        if area.width() < 30. || area.height() < 65. {
            return (None, None);
        }
        if grid.filters.len() != 7 {
            grid.filters = vec![String::new(); 7];
            grid.sort = Some((0, false));
            grid.reset();
        }
        let mut action = None;
        let mut disasm = None;
        body(ui, area, "bp-search", |ui| {
            self.refilter(grid, rows);
            let layout = Grid::layout(area, self.widths(cols, rows), grid.order.len());
            if !layout.body.is_positive() {
                return;
            }
            self.scroll(ui, &layout, grid.order.len());
            let font = FontId::monospace(13.);
            self.header(ui, grid, &layout, cols, &font);
            self.refilter(grid, rows);
            self.keys(ui, grid, layout.page);
            let clip = layout.body.intersect(ui.clip_rect());
            let paint = ui.painter().with_clip_rect(clip);
            let line_color = Color32::from_gray(200);
            let end = (self.top + layout.page + 1).min(grid.order.len());
            for n in self.top..end {
                let index = grid.order[n];
                let record = &rows[index];
                let y = layout.body.top() + 19. * (n - self.top) as f32;
                let row = widgets::rect(layout.body.left(), y, layout.body.width(), 19.);
                let hit = row.intersect(clip);
                if !hit.is_positive() {
                    break;
                }
                let response = ui.interact(
                    hit,
                    ui.make_persistent_id(("search-row", index)),
                    Sense::click(),
                );
                if response.clicked() || response.secondary_clicked() {
                    grid.selected = Some(index);
                    response.surrender_focus();
                }
                let selected = grid.selected == Some(index);
                let (fg, bg) = if selected {
                    (Color32::WHITE, widgets::HIGHLIGHT)
                } else {
                    (widgets::TEXT, Color32::WHITE)
                };
                if selected {
                    paint.rect_filled(row, 0, bg);
                }
                let mut x = layout.left(self.left);
                for (i, cell) in record.cells.iter().enumerate() {
                    let width = layout.widths[i];
                    let region = widgets::rect(x, y, width - 1., 18.);
                    if region.intersects(clip) {
                        let (at, align) = if cols[i].1 < 0. {
                            (region.right_center() - vec2(3., 0.), Align2::RIGHT_CENTER)
                        } else {
                            (region.left_center() + vec2(3., 0.), Align2::LEFT_CENTER)
                        };
                        let label = widgets::elide(ui, cell, &font, width - 7.);
                        widgets::text(
                            &paint.with_clip_rect(region.intersect(clip)),
                            at,
                            align,
                            &label,
                            font.clone(),
                            fg,
                            bg,
                        );
                        if label != *cell && ui.rect_contains_pointer(region.intersect(clip)) {
                            response.clone().on_hover_text(cell);
                        }
                    }
                    paint.rect_filled(widgets::rect(x + width - 1., y, 1., 19.), 0, line_color);
                    x += width;
                }
                paint.rect_filled(
                    widgets::rect(row.left(), row.bottom() - 1., row.width(), 1.),
                    0,
                    line_color,
                );
                if selected
                    && !ui.ctx().wants_keyboard_input()
                    && ui.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy)))
                {
                    ui.ctx().copy_text(record.cells.join("\t"));
                }
                response.context_menu(|ui| {
                    bp_map::table_copy_menu(ui, cols, record);
                    if let Some(at) = record.offset {
                        bp_map::submenu(ui, "Follow in", "Follow", |ui| {
                            if bp_map::menu_action(ui, "Binary", "Hex", true) {
                                action = Some(Action::OpenHex(at as u64));
                            }
                            if bp_map::menu_action(ui, "Disasm", "Disasm", true) {
                                disasm = Some(at as u64);
                            }
                        });
                    }
                });
            }
        });
        (action, disasm)
    }
}
