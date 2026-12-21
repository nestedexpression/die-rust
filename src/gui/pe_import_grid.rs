// The two XTableViews and the Import/Info tree share native column, scroll,
// selection and keyboard handling but not filters or selection state.
struct Layout {
    view: Rect,
    body: Rect,
    widths: Vec<f32>,
    rows: usize,
    columns: usize,
    horizontal: Option<Rect>,
    vertical: Option<Rect>,
}
impl Layout {
    fn new(bounds: Rect, widths: &[f32], kind: Kind, count: usize) -> Self {
        let full = bounds.shrink(1.);
        let required = widths.iter().sum::<f32>();
        let (mut h, mut v) = (false, false);
        for _ in 0..2 {
            h = required > full.width() - if v { BAR } else { 0. };
            v = count as f32 * kind.row_height()
                > full.height() - kind.header_height() - if h { BAR } else { 0. };
        }
        let mut view = full;
        if v {
            view.max.x -= BAR;
        }
        if h {
            view.max.y -= BAR;
        }
        let body = below(view, kind.header_height());
        let mut widths = widths.to_vec();
        if let Some(last) = widths.last_mut() {
            *last += (view.width() - required).max(0.);
        }
        let mut room = view.width();
        let columns = widths
            .iter()
            .rev()
            .take_while(|&&w| {
                room -= w;
                room >= 0.
            })
            .count()
            .max(1);
        let rows = (body.height() / kind.row_height()).floor().max(1.) as usize;
        let horizontal = h.then(|| rect(view.left(), view.bottom(), view.width(), BAR));
        let vertical = v.then(|| rect(view.right(), view.top(), BAR, view.height()));
        Self {
            view,
            body,
            widths,
            rows,
            columns,
            horizontal,
            vertical,
        }
    }
    fn origin(&self, first: usize) -> f32 {
        let max = (self.widths.iter().sum::<f32>() - self.view.width()).max(0.);
        let offset = if first >= self.widths.len() - self.columns {
            max
        } else {
            self.widths[..first].iter().sum::<f32>().min(max)
        };
        self.view.left() - offset
    }
    fn at(&self, mut x: f32, origin: f32) -> usize {
        x -= origin;
        self.widths
            .iter()
            .position(|&w| {
                x -= w;
                x < 0.
            })
            .unwrap_or(self.widths.len() - 1)
    }
}
impl Grid {
    fn scroll(&mut self, ui: &mut Ui, g: &Layout) {
        let max_top = self.order.len().saturating_sub(g.rows);
        let max_left = self.widths.len() - g.columns;
        self.top = self.top.min(max_top);
        self.left = self.left.min(max_left);
        if ui.is_enabled() && ui.rect_contains_pointer(g.view) {
            let delta = ui.input(|i| i.raw_scroll_delta);
            let steps = ((delta.y.abs() / 40.).round().max(1.) as usize).saturating_mul(3);
            if delta.y >= 0.1 {
                self.top = self.top.saturating_sub(steps);
            }
            if delta.y <= -0.1 {
                self.top = self.top.saturating_add(steps).min(max_top);
            }
            if delta.x >= 0.1 {
                self.left = self.left.saturating_sub(1);
            }
            if delta.x <= -0.1 {
                self.left = self.left.saturating_add(1).min(max_left);
            }
        }
        if let Some(bar) = g.horizontal {
            scrollbar(
                ui,
                bar,
                false,
                &mut self.left,
                g.widths.len(),
                g.columns,
                &mut self.drag,
            );
        }
        if let Some(bar) = g.vertical {
            scrollbar(
                ui,
                bar,
                true,
                &mut self.top,
                self.order.len(),
                g.rows,
                &mut self.drag,
            );
        }
        if g.horizontal.is_some() && g.vertical.is_some() {
            ui.painter()
                .rect_filled(rect(g.view.right(), g.view.bottom(), BAR, BAR), 0, WINDOW);
        }
    }
    fn keys(
        &mut self,
        ui: &mut Ui,
        g: &Layout,
        source: Source<'_>,
        focus: egui::Id,
    ) -> Option<Command> {
        if self.order.is_empty() || !ui.is_enabled() || !ui.memory(|m| m.has_focus(focus)) {
            return None;
        }
        ui.memory_mut(|m| {
            m.set_focus_lock_filter(
                focus,
                egui::EventFilter {
                    horizontal_arrows: true,
                    vertical_arrows: true,
                    ..Default::default()
                },
            )
        });
        let pressed = ui.input_mut(|i| {
            [
                Key::ArrowUp,
                Key::ArrowDown,
                Key::PageUp,
                Key::PageDown,
                Key::Home,
                Key::End,
                Key::ArrowLeft,
                Key::ArrowRight,
            ]
            .into_iter()
            .find(|&key| i.consume_key(Modifiers::NONE, key))
        });
        if let Some(key) = pressed {
            let prev = self
                .selected
                .and_then(|selected| self.order.iter().position(|&i| i == selected));
            let row = prev.unwrap_or(0);
            let last = self.order.len() - 1;

            let next = match key {
                Key::ArrowUp => row.saturating_sub(1),
                Key::ArrowDown => {
                    if prev.is_none() {
                        0
                    } else {
                        (row + 1).min(last)
                    }
                }
                Key::PageUp => row.saturating_sub(g.rows),
                Key::PageDown => row.saturating_add(g.rows).min(last),
                Key::Home => 0,
                Key::End => last,
                Key::ArrowLeft => {
                    self.column = self.column.saturating_sub(1);
                    row
                }
                Key::ArrowRight => {
                    self.column = (self.column + 1).min(g.widths.len() - 1);
                    row
                }
                _ => row,
            };
            self.selected = Some(self.order[next]);
            self.top = self.top.min(next).max((next + 1).saturating_sub(g.rows));
            self.left = self.left.min(self.column);
            while self.left < g.widths.len() - g.columns
                && g.origin(self.left) + g.widths[..=self.column].iter().sum::<f32>()
                    > g.body.right()
            {
                self.left += 1;
            }
        }
        let copying = ui.input(|i| {
            i.events.iter().any(|e| matches!(e, egui::Event::Copy))
                || i.modifiers.command && i.key_pressed(Key::C)
        });
        let menu = ui.input_mut(|i| i.consume_key(Modifiers::SHIFT, Key::F10));
        if (copying || menu)
            && let Some(row) = self.selected
            && let Some(cells) = source.row(row)
        {
            if copying {
                ui.ctx().copy_text(cells[self.column].clone());
            }
            if menu {
                return Some(Command::Menu(RowMenu::new(
                    source.kind,
                    row,
                    cells,
                    g.body.left_top() + vec2(20., 18.),
                )));
            }
        }
        None
    }
    fn headers(
        &mut self,
        ui: &mut Ui,
        g: &Layout,
        source: Source<'_>,
        font: &FontId,
        focus: egui::Id,
    ) {
        let kind = source.kind;
        let tree = kind == Kind::Info;
        let viewport = rect(
            g.view.left(),
            g.view.top(),
            g.view.width(),
            kind.header_height(),
        );
        ui.painter().rect_filled(viewport, 0, WINDOW);
        let mut x = g.origin(self.left);
        inside(ui, viewport, "import-heading", |ui| {
            for (col, &width) in g.widths.iter().enumerate() {
                let name = kind.labels()[col];
                let cell = rect(x, viewport.top(), width, if tree { 19. } else { 20. });
                if cell.intersects(ui.clip_rect()) {
                    let sorted = if tree {
                        None
                    } else if let Some((index, desc)) = self.sorted {
                        (index == col).then_some(!desc)
                    } else {
                        (col == 0).then_some(true)
                    };
                    let title = widgets::elide(
                        ui,
                        name,
                        font,
                        width - if sorted.is_some() { 19. } else { 4. },
                    );
                    let resp = table_header(
                        ui,
                        cell,
                        col,
                        &title,
                        kind.is_numeric(col),
                        col + 1 == g.widths.len(),
                        sorted,
                        font,
                    );
                    if !tree && resp.clicked() {
                        let descending = self.sorted.is_some_and(|(prev, rev)| prev == col && !rev);
                        self.sorted = Some((col, descending));
                        self.rebuild(source);
                        ui.memory_mut(|m| m.request_focus(focus));
                        ui.ctx().request_repaint();
                    }
                    if !tree {
                        let id = format!("filter-{col}");
                        let hint = format!("Filter {name}");
                        let filter = rect(x, viewport.top() + 22., width - 2., 24.);
                        let edit = filter_edit(
                            ui,
                            filter,
                            &id,
                            &mut self.filters[col],
                            &hint,
                            true,
                            font.clone(),
                            4096,
                            false,
                        );
                        #[cfg(any(debug_assertions, feature = "gui-capture"))]
                        if edit.gained_focus() || edit.lost_focus() {
                            self.revision = self.revision.wrapping_add(1);
                        }
                        if edit.changed() {
                            self.due = Some(Instant::now() + Duration::from_millis(300));
                            ui.ctx().request_repaint_after(Duration::from_millis(300));
                        }
                    }
                    let handle = rect(cell.right() - 3., cell.top(), 6., cell.height())
                        .intersect(ui.clip_rect());
                    if handle.is_positive() {
                        let grip = ui
                            .interact(
                                handle,
                                ui.make_persistent_id(("width", col)),
                                Sense::click_and_drag(),
                            )
                            .on_hover_cursor(CursorIcon::ResizeHorizontal);
                        if grip.double_clicked() {
                            let mut natural = widgets::text_width(ui, name, font) + 20.;
                            for &index in self.order.iter().skip(self.top).take(1000) {
                                if let Some(cells) = source.row(index) {
                                    natural = natural
                                        .max(widgets::text_width(ui, &cells[col], font) + 7.);
                                }
                            }
                            self.widths[col] = natural.clamp(25., 4096.).ceil();
                            self.revision = self.revision.wrapping_add(1);
                            ui.ctx().request_repaint();
                        } else if grip.dragged() {
                            self.widths[col] =
                                (width + grip.drag_delta().x).round().clamp(25., 4096.);
                            self.revision = self.revision.wrapping_add(1);
                        }
                    }
                }
                x += width;
            }
        });
    }
    fn draw(&mut self, ui: &mut Ui, area: Rect, source: Source<'_>) -> Option<Command> {
        if area.height() < 12. || area.width() < 18. {
            return None;
        }
        if let Some(due) = self.due {
            let remaining = due.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.rebuild(source);
            } else {
                ui.ctx().request_repaint_after(remaining);
            }
        }
        inside(ui, area, source.kind.id(), |ui| {
            self.paint(ui, area, source)
        })
    }
    fn paint(&mut self, ui: &mut Ui, area: Rect, source: Source<'_>) -> Option<Command> {
        let kind = source.kind;
        let tree = kind == Kind::Info;
        let font = if tree {
            FontId::proportional(12.)
        } else {
            FontId::monospace(13.)
        };
        let g = Layout::new(area, &self.widths, kind, self.order.len());
        let mut p = ui.painter().clone();
        p.set_fade_to_color(None);
        p.rect(
            area,
            0,
            WHITE,
            Stroke::new(1.0_f32, EDGE),
            StrokeKind::Inside,
        );
        let focus = ui.make_persistent_id("table-focus");
        let target = ui.interact(area, focus, Sense::focusable_noninteractive());
        self.scroll(ui, &g);
        let mut command = self.keys(ui, &g, source, focus);
        self.headers(ui, &g, source, &font, focus);
        if !g.body.is_positive() {
            return command;
        }
        let clip = g.body.intersect(ui.clip_rect());
        let p = p.with_clip_rect(clip);
        let origin = g.origin(self.left);
        let limit = self.order.len().min(self.top.saturating_add(g.rows + 1));
        for n in self.top..limit {
            let index = self.order[n];
            let y = g.body.top() + kind.row_height() * (n - self.top) as f32;
            let row = rect(g.body.left(), y, g.body.width(), kind.row_height());
            let hit = row.intersect(clip);
            if !hit.is_positive() {
                break;
            }
            let Some(cells) = source.row(index) else {
                continue;
            };
            let resp = ui.interact(hit, ui.make_persistent_id(("row", index)), Sense::click());
            if resp.clicked() || resp.double_clicked() || resp.secondary_clicked() {
                let at = resp.interact_pointer_pos().unwrap_or(hit.center());
                self.column = g.at(at.x, origin);
                self.selected = Some(index);
                target.request_focus();
                self.revision = self.revision.wrapping_add(1);
                if resp.secondary_clicked() {
                    command = Some(Command::Menu(RowMenu::new(kind, index, cells.clone(), at)));
                } else if resp.double_clicked() && kind == Kind::Libraries {
                    command = Some(Command::Header(index));
                }
                ui.ctx().request_repaint();
            }
            let selected = self.selected == Some(index);
            let active = selected && ui.memory(|m| m.has_focus(focus));
            let (ink, bg) = if active {
                (WHITE, HIGHLIGHT)
            } else if selected {
                (TEXT, WINDOW)
            } else if resp.hovered() {
                (TEXT, Color32::from_rgb(225, 240, 255))
            } else {
                (TEXT, WHITE)
            };
            if selected || resp.hovered() {
                p.rect_filled(row, 0, bg);
            }
            let mut x = origin;
            for (col, &width) in g.widths.iter().enumerate() {
                let cell = rect(
                    x,
                    y,
                    width - 1.,
                    kind.row_height() - if tree { 0. } else { 1. },
                );
                let pad = if tree && col == 0 { 23. } else { 3. };
                if cell.intersects(clip) {
                    if active && self.column == col {
                        super::tree_highlight(&p, cell);
                    }
                    let raw = &cells[col];
                    let display = widgets::elide(ui, raw, &font, cell.width() - pad - 3.);
                    let (at, align) = if kind.is_numeric(col) {
                        (cell.right_center() - vec2(3., 0.), Align2::RIGHT_CENTER)
                    } else {
                        (cell.left_center() + vec2(pad, 0.), Align2::LEFT_CENTER)
                    };
                    text(
                        &p.with_clip_rect(cell.intersect(clip)),
                        at,
                        align,
                        &display,
                        font.clone(),
                        ink,
                        bg,
                    );
                    if ui.rect_contains_pointer(cell) && !raw.is_empty() {
                        if display != *raw {
                            resp.clone().on_hover_text(raw);
                        } else if matches!(col, 1 | 2)
                            && kind == Kind::Functions
                            && let Some(symbol) =
                                source.library().and_then(|lib| lib.functions.get(index))
                        {
                            let mut details = format!("Lookup file offset: {:08x}", symbol.offset);
                            if let Some(iat) = symbol.iat_offset {
                                details.push_str(&format!("\nIAT file offset: {iat:08x}"));
                            }
                            resp.clone().on_hover_text(details);
                        }
                    }
                }
                if !tree {
                    p.rect_filled(
                        rect(x + width - 1., y, 1., row.height()),
                        0,
                        if active { WHITE } else { GRID },
                    );
                }
                x += width;
            }
            if !tree {
                p.rect_filled(
                    rect(row.left(), row.bottom() - 1., row.width(), 1.),
                    0,
                    GRID,
                );
            }
        }
        command
    }
}
