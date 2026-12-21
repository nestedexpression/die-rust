//! A virtualized XTableView. These headers, editors and scrollbars are the
//! same primitives used by the Strings and Import tables.
use super::*;
use crate::app::strings::surface::{edit, scrollbar, table_header};
use egui::{CursorIcon, Key, StrokeKind};
const BAR: f32 = 14.;
const ROW: f32 = 19.;
/// Region and byte panes reuse the XTableView primitives without enabling
/// extraction, dump or follow actions outside the Extractor.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum TableKind {
    Extractor,
    Entropy,
    Hash,
    Bytes,
}

#[derive(Default)]
pub(in super::super) struct Grid {
    active: bool,
    top: usize,
    left: usize,
    drag: Option<(bool, f32)>,
    widths: [Option<f32>; 9],
}
#[derive(Default)]
pub(super) struct Response {
    pub(super) follow: Option<u64>,
    pub(super) dump: Option<usize>,
    pub(super) changed: bool,
}
impl Grid {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn draw(
        &mut self,
        ui: &mut Ui,
        area: Rect,
        t: &mut DataGrid,
        rows: &[TableRow],
        cols: &[(&str, f32)],
        label: &str,
    ) -> Response {
        self.render(ui, area, t, rows, cols, label, TableKind::Extractor)
    }
    pub(in super::super) fn region(
        &mut self,
        ui: &mut Ui,
        area: Rect,
        t: &mut DataGrid,
        rows: &[TableRow],
        cols: &[(&str, f32)],
        kind: TableKind,
    ) {
        debug_assert!(kind != TableKind::Extractor);
        self.render(ui, area, t, rows, cols, "", kind);
    }
    #[allow(clippy::too_many_arguments)]
    fn render(
        &mut self,
        ui: &mut Ui,
        area: Rect,
        t: &mut DataGrid,
        rows: &[TableRow],
        cols: &[(&str, f32)],
        label: &str,
        kind: TableKind,
    ) -> Response {
        let mut result = Response::default();
        let byte_view = kind == TableKind::Bytes;
        let extract = kind == TableKind::Extractor;
        if !extract
            && ui.input(|i| {
                i.pointer.any_pressed()
                    && i.pointer.interact_pos().is_some_and(|p| !area.contains(p))
            })
        {
            self.active = false;
        }
        let heading = if byte_view { 20. } else { 48. };

        if area.width() < 30. || area.height() < 55. {
            return result;
        }
        if t.filters.len() != cols.len() {
            t.filters = vec![String::new(); cols.len()];
            t.sort = None;
            t.reset();
        }
        if t.dirty {
            t.filter(rows);
        }
        let total = t.order.len();
        let mut sizes = cols
            .iter()
            .enumerate()
            .map(|(i, (_, width))| {
                self.widths[i].unwrap_or(match (i, label) {
                    (2, "PE64" | "PDF" | "ELF64" | "Mach-O64") => 137.,
                    (3, "PE32" | "PE64" | "ELF32" | "ELF64" | "Mach-O32" | "Mach-O64") => 265.,
                    _ => width.abs(),
                })
            })
            .collect::<Vec<_>>();
        let mut view = area.shrink(1.);
        let required = sizes.iter().sum::<f32>();
        let (mut h, mut v) = (false, false);
        for _ in 0..2 {
            h = required > view.width() - if v { BAR } else { 0. };
            v = total as f32 * ROW > view.height() - heading - if h { BAR } else { 0. };
        }
        if h {
            view.max.y -= BAR;
        }
        if v {
            view.max.x -= BAR;
        }
        let last = sizes.len() - 1;
        sizes[last] += (view.width() - required).max(0.);
        let page = ((view.height() - heading) / ROW).floor().max(1.) as usize;
        let mut space = view.width();
        let visible = sizes
            .iter()
            .rev()
            .take_while(|&&n| {
                space -= n;
                space >= 0.
            })
            .count()
            .max(1);
        let max_top = total.saturating_sub(page);
        let max_left = sizes.len().saturating_sub(visible);
        self.top = self.top.min(max_top);
        self.left = self.left.min(max_left);
        ui.painter().rect(
            area,
            0,
            Color32::WHITE,
            Stroke::new(1.0_f32, Color32::from_gray(185)),
            StrokeKind::Inside,
        );
        if ui.rect_contains_pointer(view) && !ui.memory(|m| m.any_popup_open()) {
            let delta = ui.input(|i| i.raw_scroll_delta);
            if delta.y != 0. {
                let step = 3 * ((delta.y.abs() / 40.).round().max(1.) as usize);
                self.top = if delta.y > 0. {
                    self.top.saturating_sub(step)
                } else {
                    (self.top + step).min(max_top)
                };
            }
            if delta.x != 0. {
                self.left = if delta.x > 0. {
                    self.left.saturating_sub(1)
                } else {
                    (self.left + 1).min(max_left)
                };
            }
        }
        if v {
            scrollbar(
                ui,
                rect(view.right(), view.top(), BAR, view.height()),
                true,
                &mut self.top,
                total,
                page,
                &mut self.drag,
            );
        }
        if h {
            scrollbar(
                ui,
                rect(view.left(), view.bottom(), view.width(), BAR),
                false,
                &mut self.left,
                sizes.len(),
                visible,
                &mut self.drag,
            );
        }
        if v && h {
            ui.painter()
                .rect_filled(rect(view.right(), view.bottom(), BAR, BAR), 0, WINDOW);
        }
        let shift = if self.left == max_left {
            (required - view.width()).max(0.)
        } else {
            sizes[..self.left].iter().sum::<f32>()
        };
        let origin = view.left() - shift;
        let font = FontId::monospace(13.);
        let header = rect(view.left(), view.top(), view.width(), heading);
        ui.painter().rect_filled(
            header,
            0,
            if kind == TableKind::Entropy {
                Color32::from_gray(249)
            } else {
                WINDOW
            },
        );
        inside(ui, header, "extractor-table-head", |ui| {
            let mut x = origin;
            for (i, &w) in sizes.iter().enumerate() {
                let cell = rect(x, header.top(), w, 20.);
                if cell.intersects(header) {
                    let sort = match t.sort {
                        Some((col, rev)) if col == i => Some(!rev),
                        None if i == 0 => Some(false),
                        _ => None,
                    };
                    if byte_view {
                        table_header(ui, cell, i, "", false, i == last, None, &font);
                        let p = ui.painter().with_clip_rect(cell.intersect(ui.clip_rect()));
                        widgets::header_text(
                            &p,
                            cell.center(),
                            Align2::CENTER_CENTER,
                            cols[i].0,
                            &font,
                            cell.height(),
                        );
                    } else if table_header(
                        ui,
                        cell,
                        i,
                        cols[i].0,
                        cols[i].1 < 0.,
                        i == last,
                        sort,
                        &font,
                    )
                    .clicked()
                    {
                        t.sort = Some((i, t.sort.is_some_and(|(col, rev)| col == i && !rev)));
                        t.dirty = true;
                    }
                    let border = rect(x + w - 3., header.top(), 6., 20.).intersect(header);
                    if border.is_positive() {
                        let hit = ui
                            .interact(
                                border,
                                ui.make_persistent_id(("extractor-col", i)),
                                Sense::click_and_drag(),
                            )
                            .on_hover_cursor(CursorIcon::ResizeHorizontal);
                        if hit.double_clicked() {
                            self.widths[i] = None;
                        } else if hit.dragged() {
                            self.widths[i] =
                                Some((w + hit.drag_delta().x).round().clamp(25., 2048.));
                        }
                    }
                    if !byte_view {
                        let filter = format!("Filter {}", cols[i].0);
                        t.dirty |= edit(
                            ui,
                            rect(x, header.top() + 22., w - 2., 24.),
                            &filter,
                            &mut t.filters[i],
                            &filter,
                            true,
                            font.clone(),
                            512,
                            false,
                        )
                        .changed();
                    }
                }
                x += w;
            }
        });
        if t.dirty {
            t.filter(rows);
            self.top = 0;
            if t.selected.is_some_and(|s| !t.order.contains(&s)) {
                t.selected = None;
            }
            ui.ctx().request_repaint();
        }
        let total = t.order.len();
        if total > 0 && ui.memory(|m| m.focused().is_none() && !m.any_popup_open()) {
            let old = t
                .selected
                .and_then(|selected| t.order.iter().position(|&i| i == selected));
            let next = ui.input(|i| {
                if i.key_pressed(Key::ArrowDown) {
                    Some(old.map_or(self.top, |p| p + 1))
                } else if i.key_pressed(Key::ArrowUp) {
                    Some(old.unwrap_or(self.top).saturating_sub(1))
                } else if i.key_pressed(Key::PageDown) {
                    Some(old.unwrap_or(self.top) + page)
                } else if i.key_pressed(Key::PageUp) {
                    Some(old.unwrap_or(self.top).saturating_sub(page))
                } else if i.key_pressed(Key::Home) {
                    Some(0)
                } else if i.key_pressed(Key::End) {
                    Some(total - 1)
                } else {
                    None
                }
            });
            if let Some(position) = next {
                let position = position.min(total - 1);
                self.active = true;
                t.selected = Some(t.order[position]);
                self.top = self
                    .top
                    .min(position)
                    .max((position + 1).saturating_sub(page));
                result.changed = true;
            }
        }
        let clip =
            Rect::from_min_max(view.min + vec2(0., heading), view.max).intersect(ui.clip_rect());
        let paint = ui.painter().with_clip_rect(clip);
        let grid = Color32::from_gray(200);
        for pos in self.top..total.min(self.top + page + 1) {
            let index = t.order[pos];
            let record = &rows[index];
            let line = rect(
                view.left(),
                clip.top() + (pos - self.top) as f32 * ROW,
                view.width(),
                ROW,
            );
            let area = line.intersect(clip);
            if !area.is_positive() {
                break;
            }
            let hit = ui.interact(
                area,
                ui.make_persistent_id(("extractor-row", index)),
                Sense::click(),
            );
            if hit.clicked() || hit.secondary_clicked() {
                self.active = true;
                t.selected = Some(index);
                result.changed = true;
                hit.surrender_focus();
            }
            let selected = t.selected == Some(index);
            let bg = if selected {
                if extract {
                    widgets::HIGHLIGHT
                } else if self.active {
                    Color32::from_rgb(17, 130, 220)
                } else {
                    WINDOW
                }
            } else if hit.hovered() {
                Color32::from_rgb(225, 240, 255)
            } else {
                Color32::WHITE
            };
            let bg = if kind == TableKind::Hash && !selected && !hit.hovered() && pos % 2 == 1 {
                Color32::from_rgb(233, 231, 227)
            } else {
                bg
            };
            let fg = if selected && (extract || self.active) {
                Color32::WHITE
            } else {
                TEXT
            };
            paint.rect_filled(line, 0, bg);
            let mut x = origin;
            let mut tip = None;
            for (i, (&width, value)) in sizes.iter().zip(&record.cells).enumerate() {
                let cell = rect(x, line.top(), width, ROW);
                if cell.intersects(clip) {
                    let p = paint.with_clip_rect(cell.intersect(clip));
                    let right = byte_view || cols[i].1 < 0.;
                    let pos = if right {
                        cell.right_center() - vec2(4., 0.5)
                    } else {
                        cell.left_center()
                            + if extract {
                                vec2(4., 0.5)
                            } else {
                                vec2(3., -0.5)
                            }
                    };
                    let clipped = widgets::elide(ui, value, &font, width - 7.);
                    text(
                        &p,
                        pos,
                        if right {
                            Align2::RIGHT_CENTER
                        } else {
                            Align2::LEFT_CENTER
                        },
                        &clipped,
                        font.clone(),
                        fg,
                        bg,
                    );
                    if value != &clipped && ui.rect_contains_pointer(cell) {
                        tip = Some(value);
                    }
                    paint.vline(
                        cell.right() - 0.5,
                        cell.y_range(),
                        Stroke::new(1.0_f32, grid),
                    );
                }
                x += width;
            }
            paint.hline(
                line.x_range(),
                line.bottom() - 0.5,
                Stroke::new(1.0_f32, grid),
            );
            hit.context_menu(|ui| {
                if kind != TableKind::Extractor {
                    bp_map::table_copy_menu(ui, cols, record);
                    return;
                }
                let allowed =
                    record.offset.is_some() && record.size > 0 && output::verified(record);
                let (dump, follow) = bp_map::table_menu(ui, cols, record, allowed, true);
                if dump {
                    result.dump = Some(index);
                }
                if follow {
                    result.follow = record.offset.map(|p| p as u64);
                }
            });
            if let Some(tip) = tip {
                hit.on_hover_text(tip);
            }
        }
        result
    }
}
