/// Shared, read-only PE payload control. Fusion uses a one-pixel tab
/// overlap, a light panel background, and a shadow below the frame.
/// Keep the returned inner rectangle independent from the selected tab.
fn pe_preview_tabs(ui: &mut Ui, region: Rect, strings: &mut bool) -> Rect {
    use widgets::rect;
    let p = ui.painter().clone();
    let mut frame = Rect::from_min_max(region.min + vec2(0., 25.), region.max);
    if frame.width() < 8. || frame.height() < 7. {
        return Rect::NOTHING;
    }
    frame.max.y -= 1.;
    let border = Color32::from_gray(171);
    let fill = Color32::from_gray(252);
    p.rect(
        frame,
        0,
        fill,
        Stroke::new(1.0_f32, border),
        egui::StrokeKind::Inside,
    );
    p.rect_filled(
        rect(frame.left(), frame.bottom(), frame.width(), 1.),
        0,
        Color32::from_gray(226),
    );
    // Draw the inactive tab first, so that the selected one owns their
    // shared edge. Use logical pixel dimensions at the current UI scale.
    let mut clicked = None;
    for is_str in [!*strings, *strings] {
        let (x, width, label) = if is_str {
            (44., 60., "Strings")
        } else {
            (0., 45., "Hex")
        };
        let active = *strings == is_str;
        let y = region.top() + if active { 0. } else { 2. };
        let r = rect(region.left() + x, y, width, frame.top() - y);
        let edge = if active {
            border
        } else {
            Color32::from_gray(189)
        };
        let response = ui.interact(r, ui.id().with(("pe-tab", is_str)), Sense::click());
        if response.clicked() {
            clicked = Some(is_str)
        }
        let normal = if active {
            Color32::from_gray(253)
        } else {
            Color32::from_gray(233)
        };
        let top = if active {
            Color32::WHITE
        } else {
            Color32::from_gray(236)
        };
        let bottom = if active {
            fill
        } else {
            Color32::from_gray(225)
        };
        let mut mesh = egui::epaint::Mesh::default();
        for row in 0..r.height() as i32 {
            let from_end = r.height() as i32 - row;
            let col = match (active, row, from_end) {
                (_, 0, _) => edge,
                (true, 1..=3, _) | (false, 1, _) => top,
                (true, 4..=11, _) => Color32::from_gray(254),
                (true, 20.., _) | (false, _, 1) => bottom,
                (false, _, 2) => Color32::from_gray(229),
                _ => normal,
            };
            let inset = match row {
                0 => 2.,
                1 => 1.,
                _ => 0.,
            };
            mesh.add_colored_rect(
                rect(
                    r.left() + inset,
                    r.top() + row as f32,
                    r.width() - 2. * inset,
                    1.,
                ),
                col,
            );
        }
        let sides = rect(r.left(), r.top() + 2., r.width(), r.height() - 2.);
        for x in [sides.left(), sides.right() - 1.] {
            mesh.add_colored_rect(rect(x, sides.top(), 1., sides.height()), edge);
        }
        if active {
            mesh.add_colored_rect(rect(r.left() + 1., frame.top(), r.width() - 2., 1.), fill);
        }
        p.add(egui::Shape::mesh(mesh));
        widgets::text(
            &p,
            r.center(),
            Align2::CENTER_CENTER,
            label,
            widgets::controls(ui),
            widgets::TEXT,
            normal,
        );
    }
    if let Some(value) = clicked {
        *strings = value;
        ui.ctx().request_repaint();
    }
    Rect::from_min_max(frame.min + vec2(2., 2.), frame.max - vec2(2., 1.))
}

impl StructurePanel {
    // PE Sections and Debug use corresponding XTableView columns, but
    // different splitters. The data preview is the referenced payload,
    // never the descriptor itself. Double-click opens the latter.
    fn pe_records(
        &mut self,
        ui: &mut Ui,
        r: &Report,
        page: &StructurePage,
        book: &StructureBook,
        icons: &Icons,
    ) -> Option<Action> {
        use widgets::rect;
        let area = ui.available_rect_before_wrap();
        if area.width() < 100. || area.height() < 50. {
            return None;
        }
        let info = page.mode == StructureMode::Info;
        let debug = page.route == Dialog::Metadata("Debug");
        let directory = page.mode == StructureMode::Directories;
        if info {
            for (i, label) in ["+", "-"].into_iter().enumerate() {
                if widgets::button(
                    ui,
                    rect(area.left() + i as f32 * 30., area.top(), 24., 23.),
                    label,
                    true,
                )
                .clicked()
                {
                    self.pe.expanded.clear();
                    if i == 0 {
                        self.pe
                            .expanded
                            .extend((0..page.rows.len()).filter(|n| page.info_child(n + 1)));
                    }
                    self.table.dirty = true;
                    self.pe.revision = self.pe.revision.wrapping_add(1);
                    ui.ctx().request_repaint();
                }
            }
        }
        let save = rect(area.right() - 80., area.top(), 80., 23.);
        if widgets::button(ui, save, "Save", true).clicked() {
            let name = if info {
                "Sections_Info"
            } else {
                page.title.as_str()
            };
            if let Err(e) = save_new(r, name, "txt", page.text(&self.table).as_bytes()) {
                self.error = Some(e);
            }
        }
        if !info
            && !debug
            && !directory
            && widgets::button(
                ui,
                save.translate(vec2(-86., 0.)),
                "Dump all",
                !page.rows.is_empty(),
            )
            .clicked()
        {
            let ranges = page
                .rows
                .iter()
                .filter_map(Extent::of)
                .filter(|s| s.len > 0)
                .collect::<Vec<_>>();
            if let Err(e) = checked_dump(r, &ranges, true) {
                self.error = Some(e);
            }
        }
        let panel = Rect::from_min_max(area.min + vec2(0., 29.), area.max);
        if info {
            section_browser(ui, panel, &mut self.table, page, &mut self.pe);
            ui.advance_cursor_after_rect(area);
            return None;
        }
        if panel.height() < 92. {
            return None;
        }
        let gap = if debug || directory { 4. } else { 6. };
        let available = panel.height() - gap;
        let initial = if debug || directory { 0.412 } else { 0.3975 };
        let height = (available * if self.split > 0. { self.split } else { initial })
            .round()
            .clamp(52., (available - 45.).max(52.));
        let top = rect(panel.left(), panel.top(), panel.width(), height);
        let grip = rect(top.left(), top.bottom(), top.width(), gap);
        let grab = ui
            .interact(grip, ui.id().with("pe-split"), Sense::click_and_drag())
            .on_hover_cursor(egui::CursorIcon::ResizeVertical);
        if grab.dragged()
            && let Some(p) = grab.interact_pointer_pos()
        {
            self.split = ((p.y - panel.top() - gap * 0.5) / available).clamp(0.1, 0.9);
        }
        if grab.double_clicked() {
            self.split = 0.;
        }
        if debug || directory {
            for i in -2..=2 {
                ui.painter().rect_filled(
                    rect(grip.center().x + i as f32 * 3., grip.top() + 1., 1., 1.),
                    0,
                    Color32::from_gray(165),
                );
            }
        }
        let action = self.section_control(ui, top, r, page, book);
        let Some(row) = self.table.selected.and_then(|i| page.rows.get(i)) else {
            ui.advance_cursor_after_rect(area);
            return action;
        };
        // In the pinned viewer, size-zero directory entries open the
        // whole file at zero, *not* the previous entry's range. A nonzero
        // out-of-file payload never falls back to unrelated file data.
        let empty_directory = directory && row.cells.get(3).is_some_and(|s| s == "00000000");
        let span = if empty_directory {
            Extent {
                at: 0,
                len: r.stamp.len as usize,
            }
        } else {
            Extent::of(row).unwrap_or_default()
        };
        let base = if directory {
            if empty_directory {
                Some(0)
            } else {
                row.cells
                    .get(2)
                    .and_then(|v| u64::from_str_radix(v, 16).ok())
            }
        } else if debug {
            row.cells
                .get(7)
                .and_then(|v| u64::from_str_radix(v, 16).ok())
        } else {
            book.address(span.at)
        };
        if self.preview.active != Some(span) {
            self.preview.active = Some(span);
            self.preview.search = Default::default();
        }
        let inner = pe_preview_tabs(
            ui,
            Rect::from_min_max(pos2(area.left(), grip.bottom()), area.max),
            &mut self.preview.strings,
        );
        let mut next = None;
        if inner.is_positive() && span.len > 0 {
            widgets::inside(ui, inner, "pe-record-payload", |ui| {
                ui.set_clip_rect(inner.intersect(ui.clip_rect()));
                if self.preview.strings {
                    ui.spacing_mut().item_spacing = vec2(6., 5.);
                    self.preview.search.set_direct_open(false);
                    next = self
                        .preview
                        .search
                        .draw_region(ui, r, icons, span.at, span.len, base);
                } else {
                    next = binary_hex_descriptor(ui, r, span.at as u64, span.len as u64, None)
                        .0
                        .map(Action::OpenHex);
                }
            });
        }
        if let Some(Action::OpenHex(n)) = &next {
            self.next = Some(Extent {
                at: *n as usize,
                len: self.preview.search.follow_len(*n).unwrap_or(1) as usize,
            });
        }
        ui.advance_cursor_after_rect(area);
        next.or(action)
    }
}
