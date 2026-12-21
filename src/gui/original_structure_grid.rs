// Physical XTableView and QTreeView body for PE data. Proxy rows always
// refer to their source descriptor; filters never remap record pointers.
#[derive(Default)]
struct PePageState {
    widths: Vec<f32>,
    left: usize,
    top: usize,
    column: usize,
    drag: Option<(bool, f32)>,
    expanded: std::collections::BTreeSet<usize>,
    initialized: bool,
    directory_focus: bool,
    revision: usize,
}

fn directory_descriptor(
    page: &StructurePage,
    index: usize,
    total: usize,
) -> Option<(usize, [String; 2])> {
    let relative = index.checked_mul(8)?;
    Extent::new(relative, 8, page.span.len)?;
    let at = page.span.at.checked_add(relative)?;
    Extent::new(at, 8, total)?;
    let values = page
        .rows
        .get(index)?
        .cells
        .get(2..4)?
        .to_vec()
        .try_into()
        .ok()?;
    Some((at, values))
}

fn debug_descriptor(
    page: &StructurePage,
    index: usize,
    total: usize,
) -> Option<(usize, [String; 8])> {
    let at = page.span.at.checked_add(index.checked_mul(28)?)?;
    Extent::new(at, 28, total)?;
    let fields = page
        .rows
        .get(index)?
        .cells
        .get(1..9)?
        .to_vec()
        .try_into()
        .ok()?;
    Some((at, fields))
}

fn pe_proxy(page: &StructurePage, table: &mut DataGrid, state: &mut PePageState, tree: bool) {
    if state.widths.len() != page.columns.len() {
        state.widths = page.columns.iter().map(|(_, w)| w.abs()).collect();
        if tree && let Some(last) = state.widths.last_mut() {
            *last = 100.;
        }
        table.filters = vec![String::new(); page.columns.len()];
        table.sort = (page.route == Dialog::Metadata("Debug")).then_some((0, false));
        table.reset();
        if tree && !state.initialized {
            state.expanded.insert(0);
        }
        state.initialized = true;
    }
    if !table.dirty {
        return;
    }
    table.filter(&page.rows);
    if tree {
        let mut visible = true;
        table.order.retain(|&i| {
            if !page.info_child(i) {
                visible = state.expanded.contains(&i);
                true
            } else {
                visible
            }
        });
    } else if table.selected.is_none_or(|v| !table.order.contains(&v)) {
        table.selected = table.order.first().copied();
    }
    state.revision = state.revision.wrapping_add(1);
}

fn section_browser(
    ui: &mut Ui,
    area: Rect,
    table: &mut DataGrid,
    page: &StructurePage,
    state: &mut PePageState,
) -> Option<(usize, SectionOp)> {
    use crate::app::strings::surface::{edit as filter_edit, scrollbar, table_header};
    use widgets::rect;
    let mut op = None;
    let cols = &page.columns;
    let rows = &page.rows;
    let debug = page.route == Dialog::Metadata("Debug");
    let directory = page.mode == StructureMode::Directories;
    let previous_scroll = (state.left, state.top);
    let tree = page.mode == StructureMode::Info;
    pe_proxy(page, table, state, tree);
    let font = if tree {
        FontId::proportional(12.)
    } else {
        FontId::monospace(13.)
    };
    let ph = if tree {
        19.
    } else if directory {
        20.
    } else {
        48.
    };
    let rh = if tree { 15. } else { 19. };
    let mut bounds = area.shrink(1.);
    let width = state.widths.iter().sum::<f32>();
    let mut horiz = width > bounds.width();
    let vert = table.order.len() as f32 * rh > bounds.height() - ph - if horiz { 14. } else { 0. };
    if vert {
        bounds.max.x -= 14.;
        horiz = width > bounds.width();
    }
    if horiz {
        bounds.max.y -= 14.;
    }
    if bounds.width() < 10. || bounds.height() < ph {
        return None;
    }
    ui.painter().rect(
        area,
        0,
        Color32::WHITE,
        Stroke::new(1.0_f32, widgets::EDGE),
        egui::StrokeKind::Inside,
    );
    let body = Rect::from_min_max(bounds.min + vec2(0., ph), bounds.max);
    let mut room = bounds.width();
    let shown = state
        .widths
        .iter()
        .rev()
        .take_while(|&&d| {
            room -= d;
            room >= 0.
        })
        .count()
        .max(1);
    let line_count = (body.height() / rh).floor().max(1.) as usize;
    let maxleft = cols.len().saturating_sub(shown);
    let maxtop = table.order.len().saturating_sub(line_count);
    state.left = state.left.min(maxleft);
    state.top = state.top.min(maxtop);
    if ui.is_enabled() && ui.rect_contains_pointer(bounds) {
        let delta = ui.input(|i| i.raw_scroll_delta);
        let n = ((delta.y.abs() / 40.).round().max(1.) as usize).saturating_mul(3);
        if delta.y > 0.1 {
            state.top = state.top.saturating_sub(n)
        }
        if delta.y < -0.1 {
            state.top = state.top.saturating_add(n).min(maxtop)
        }
        if delta.x > 0.1 {
            state.left = state.left.saturating_sub(1)
        }
        if delta.x < -0.1 {
            state.left = state.left.saturating_add(1).min(maxleft)
        }
    }
    if horiz {
        scrollbar(
            ui,
            rect(bounds.left(), bounds.bottom(), bounds.width(), 14.),
            false,
            &mut state.left,
            cols.len(),
            shown,
            &mut state.drag,
        );
    }
    if vert {
        scrollbar(
            ui,
            rect(bounds.right(), bounds.top(), 14., bounds.height()),
            true,
            &mut state.top,
            table.order.len(),
            line_count,
            &mut state.drag,
        );
    }
    let focus = ui.id().with("pe-table-focus");
    let target = ui.interact(area, focus, Sense::focusable_noninteractive());
    // The row proxy and grid can briefly exchange egui focus on mouse-up.
    // Keep the Qt selection active until an actual click outside the table.
    if directory
        && state.directory_focus
        && ui.input(|i| {
            i.key_pressed(Key::Tab)
                || i.pointer.any_pressed()
                    && i.pointer.interact_pos().is_none_or(|p| !body.contains(p))
        })
    {
        state.directory_focus = false;
        state.revision = state.revision.wrapping_add(1);
    }
    if (target.has_focus() || directory && state.directory_focus)
        && !table.order.is_empty()
        && ui.is_enabled()
        && !ui.memory(|m| m.any_popup_open())
    {
        let here = table
            .order
            .iter()
            .position(|&i| Some(i) == table.selected)
            .unwrap_or_default();
        let key = ui.input_mut(|input| {
            [
                Key::ArrowUp,
                Key::ArrowDown,
                Key::PageUp,
                Key::PageDown,
                Key::Home,
                Key::End,
                Key::ArrowLeft,
                Key::ArrowRight,
                Key::Enter,
            ]
            .into_iter()
            .find(|k| input.consume_key(Modifiers::NONE, *k))
        });
        if let Some(key) = key {
            let at = match key {
                Key::ArrowUp => here.saturating_sub(1),
                Key::ArrowDown => here + 1,
                Key::PageUp => here.saturating_sub(line_count),
                Key::PageDown => here + line_count,
                Key::Home => 0,
                Key::End => table.order.len() - 1,
                Key::ArrowLeft | Key::ArrowRight if tree => {
                    let index = table.order[here];
                    if key == Key::ArrowRight {
                        state.expanded.insert(index);
                    } else {
                        state.expanded.remove(&index);
                    }
                    table.dirty = true;
                    here
                }
                Key::ArrowLeft => {
                    state.column = state.column.saturating_sub(1);
                    state.left = state.left.min(state.column);
                    here
                }
                Key::ArrowRight => {
                    state.column = (state.column + 1).min(cols.len() - 1);
                    state.left = state
                        .left
                        .max((state.column + 1).saturating_sub(shown))
                        .min(maxleft);
                    here
                }
                Key::Enter if !tree && !directory => {
                    op = Some((table.order[here], SectionOp::Header));
                    here
                }
                _ => here,
            }
            .min(table.order.len() - 1);
            table.selected = Some(table.order[at]);
            state.top = state.top.min(at).max((at + 1).saturating_sub(line_count));
            ui.ctx().request_repaint();
        }
        if ui.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy)))
            && let Some(v) = table
                .selected
                .and_then(|i| rows.get(i))
                .and_then(|row| row.cells.get(state.column))
        {
            ui.ctx().copy_text(v.clone());
        }
    }
    if previous_scroll != (state.left, state.top) {
        state.revision = state.revision.wrapping_add(1);
    }
    let mut widths = state.widths.clone();
    if let Some(w) = widths.last_mut() {
        *w += (bounds.width() - width).max(0.);
    }
    let origin = bounds.left()
        - if state.left == maxleft {
            (width - bounds.width()).max(0.)
        } else {
            widths[..state.left].iter().sum::<f32>()
        };
    let head = rect(bounds.left(), bounds.top(), bounds.width(), ph);
    ui.painter().rect_filled(head, 0, widgets::WINDOW);
    widgets::inside(ui, head, "pe-head", |ui| {
        ui.set_clip_rect(ui.clip_rect().intersect(head));
        let mut x = origin;
        for (i, &(label, amount)) in cols.iter().enumerate() {
            let w = widths[i];
            let cell = rect(x, head.top(), w, if tree { 19. } else { 20. });
            if cell.intersects(ui.clip_rect()) {
                let order = table.sort.and_then(|(col, rev)| (col == i).then_some(!rev));
                let title =
                    widgets::elide(ui, label, &font, w - if order.is_some() { 19. } else { 4. });
                let sorting = table_header(
                    ui,
                    cell,
                    i,
                    if directory { "" } else { &title },
                    amount < 0.,
                    i + 1 == cols.len(),
                    order,
                    &font,
                );
                if directory {
                    widgets::header_text(
                        &ui.painter().with_clip_rect(cell.intersect(ui.clip_rect())),
                        cell.center(),
                        Align2::CENTER_CENTER,
                        &title,
                        &font,
                        20.,
                    );
                }
                if sorting.clicked() && !tree && debug {
                    table.sort = Some((i, table.sort == Some((i, false))));
                    table.dirty = true;
                    target.request_focus();
                }
                if !tree && !directory {
                    let hint = format!("Filter {label}");
                    let input = filter_edit(
                        ui,
                        rect(x, head.top() + 22., w - 2., 24.),
                        &format!("pe-filter-{i}"),
                        &mut table.filters[i],
                        &hint,
                        true,
                        font.clone(),
                        512,
                        false,
                    );
                    if input.changed() {
                        table.dirty = true;
                        state.top = 0;
                        ui.ctx().request_repaint();
                    }
                }
                let grab = rect(cell.right() - 3., cell.top(), 6., cell.height())
                    .intersect(ui.clip_rect());
                if grab.is_positive() {
                    let r = ui
                        .interact(grab, ui.id().with(("width", i)), Sense::click_and_drag())
                        .on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
                    if r.double_clicked() {
                        let mut natural = widgets::text_width(ui, label, &font) + 20.;
                        for row in rows.iter().take(1000) {
                            natural =
                                natural.max(widgets::text_width(ui, &row.cells[i], &font) + 7.);
                        }
                        state.widths[i] = natural.clamp(25., 4096.).ceil();
                    } else if r.dragged() {
                        state.widths[i] = (w + r.drag_delta().x).clamp(25., 4096.).round();
                    }
                }
            }
            x += w;
        }
    });
    pe_proxy(page, table, state, tree);
    let clip = body.intersect(ui.clip_rect());
    let p = ui.painter().with_clip_rect(clip);
    for n in state.top..table.order.len().min(state.top + line_count + 1) {
        let i = table.order[n];
        let record = &rows[i];
        let y = body.top() + (n - state.top) as f32 * rh;
        let row = rect(body.left(), y, body.width(), rh);
        let hit = row.intersect(clip);
        if !hit.is_positive() {
            break;
        }
        let response = ui.interact(hit, ui.id().with(("pe-record", i)), Sense::click());
        let child = tree && page.info_child(i);
        let branch = tree && !child && page.info_child(i + 1);
        if response.clicked() || response.double_clicked() || response.secondary_clicked() {
            let at = response.interact_pointer_pos().unwrap_or(hit.center());
            let mut cursor = origin;
            state.column = widths
                .iter()
                .position(|w| {
                    cursor += w;
                    at.x < cursor
                })
                .unwrap_or(cols.len() - 1);
            if branch && (at.x < origin + 20. || response.double_clicked()) {
                if !state.expanded.remove(&i) {
                    state.expanded.insert(i);
                }
                table.dirty = true;
            } else {
                table.selected = Some(i);
                if directory {
                    state.directory_focus = true;
                    state.revision = state.revision.wrapping_add(1);
                }
                if response.double_clicked() && !tree && !directory {
                    op = Some((i, SectionOp::Header));
                }
            }
            target.request_focus();
            ui.ctx().request_repaint();
        }
        let marked = table.selected == Some(i);
        let active = marked
            && if directory {
                state.directory_focus
            } else {
                target.has_focus()
            };
        let bg = if active {
            widgets::HIGHLIGHT
        } else if marked {
            widgets::WINDOW
        } else {
            Color32::WHITE
        };
        let fg = if directory && i >= page.span.len / 8 {
            widgets::DISABLED
        } else if active {
            Color32::WHITE
        } else {
            widgets::TEXT
        };
        if marked {
            if tree && active {
                tree_highlight(&p, row)
            } else {
                p.rect_filled(row, 0, bg);
            }
        }
        let mut x = origin;
        for (col, (value, (_, amount))) in record.cells.iter().zip(cols).enumerate() {
            let w = widths[col];
            let cell = rect(x, y, w - 1., rh - if tree { 0. } else { 1. });
            if cell.intersects(clip) {
                let mut fill = bg;
                if !tree && active && col == state.column {
                    tree_highlight(&p, cell);
                }
                if tree && col == 1 && !child && !value.is_empty() && !marked {
                    fill = widgets::WINDOW;
                    p.rect_filled(rect(x, y, w, rh), 0, fill);
                }
                if branch && col == 0 {
                    let c = pos2(x + 10., cell.center().y);
                    let offsets = if state.expanded.contains(&i) {
                        [(-4., -2.), (4., -2.), (0., 2.)]
                    } else {
                        [(-2., -4.), (-2., 4.), (2., 0.)]
                    };
                    p.add(egui::Shape::convex_polygon(
                        offsets.map(|(dx, dy)| c + vec2(dx, dy)).to_vec(),
                        if active {
                            Color32::WHITE
                        } else {
                            Color32::from_gray(95)
                        },
                        Stroke::NONE,
                    ));
                }
                let s = widgets::elide(ui, value, &font, (w - 7.).max(0.));
                let (at, align) = if *amount < 0. {
                    (
                        cell.right_center() - vec2(if tree { 2. } else { 3. }, 0.),
                        Align2::RIGHT_CENTER,
                    )
                } else {
                    (cell.left_center() + vec2(3., 0.), Align2::LEFT_CENTER)
                };
                widgets::text(
                    &p.with_clip_rect(cell.intersect(clip)),
                    at,
                    align,
                    &s,
                    font.clone(),
                    fg,
                    fill,
                );
                if s != *value && ui.rect_contains_pointer(cell) {
                    response.clone().on_hover_text(value);
                }
                if !tree {
                    p.vline(
                        cell.right() + 0.5,
                        row.y_range(),
                        Stroke::new(1.0_f32, Color32::from_gray(200)),
                    );
                }
            }
            x += w;
        }
        if !tree {
            p.hline(
                row.x_range(),
                row.bottom() - 0.5,
                Stroke::new(1.0_f32, Color32::from_gray(200)),
            );
        }
        response.context_menu(|ui| {
            ui.spacing_mut().item_spacing.y = 0.;
            let backed = record.offset.is_some() && record.size > 0;
            for (icon, name, cmd) in [
                ("Edit", "Edit", SectionOp::Header),
                ("Binary", "Hex", SectionOp::Hex),
                ("Disasm", "Disasm", SectionOp::Disasm),
                ("Entropy", "Entropy", SectionOp::Entropy),
                ("Download", "Dump to file", SectionOp::Dump),
            ] {
                if tree
                    || debug && !matches!(cmd, SectionOp::Header)
                    || directory && matches!(cmd, SectionOp::Disasm | SectionOp::Dump)
                {
                    continue;
                }
                if structure_menu_item(
                    ui,
                    if debug || directory { "" } else { icon },
                    name,
                    backed
                        || matches!(cmd, SectionOp::Header)
                            && (!directory || i < page.span.len / 8),
                )
                .clicked()
                {
                    op = Some((i, cmd));
                    ui.close_menu();
                }
            }
            let copy = ui
                .menu_button("      Copy", |ui| {
                    for ((name, _), v) in cols.iter().zip(&record.cells) {
                        if !name.is_empty() && structure_menu_item(ui, "Copy", name, true).clicked()
                        {
                            ui.ctx().copy_text(v.clone());
                            ui.close_menu();
                        }
                    }
                    ui.separator();
                    for value in record.cells.iter().filter(|v| !v.is_empty()) {
                        if structure_menu_item(ui, "Copy", value, true).clicked() {
                            ui.ctx().copy_text(value.clone());
                            ui.close_menu();
                        }
                    }
                })
                .response;
            widgets::paint_icon(
                ui,
                "Copy",
                widgets::rect(copy.rect.left() + 4., copy.rect.center().y - 8., 16., 16.),
                true,
            );
        });
    }
    op
}
impl StructurePage {
    fn info_child(&self, i: usize) -> bool {
        i != 0
            && self
                .rows
                .get(i)
                .is_some_and(|row| row.cells[0].is_empty() && !row.cells[1].is_empty())
    }
}
