#[path = "original_structure_map_pe.rs"]
mod pe_map;
// File-backed vs virtual-only memory ranges. The address controls share the
// exact mappings used by the preview; a virtual gap never jumps to offset 0.
#[derive(Default)]
struct InspectorMap {
    pe: pe_map::Surface,
    rows: Vec<TableRow>,
    show: bool,
    binary: bool,
    first: bool,
    mode: usize,
    text: [String; 3],
    find: Option<u64>,
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    revision: usize,
}
#[cfg(any(debug_assertions, feature = "gui-capture"))]
impl HeaderDialog {
    pub(crate) fn structured_map_capture(&self) -> (bool, usize) {
        (self.pending.is_some(), self.state.map.revision)
    }
}
impl OriginalDialogs {
    fn forward_map_find(&mut self, ui: &Ui, report: &Report) -> bool {
        let Some(value) = self.headers.state.map.find.take() else {
            return false;
        };
        self.binary.map_find(
            ui,
            report,
            value,
            report.header_field("Endianness", false) == "BE",
        )
    }
}
impl InspectorMap {
    fn addr(&self, book: &StructureBook, at: usize) -> Option<u64> {
        if self.binary {
            Some(at as u64)
        } else {
            book.address(at)
        }
    }
    fn sync(&mut self, book: &StructureBook, at: usize, digits: usize) {
        let addr = self.addr(book, at);
        let base = if self.binary { 0 } else { book.base };
        self.text = [
            Some(at as u64),
            addr,
            addr.and_then(|v| v.checked_sub(base)),
        ]
        .map(|v| v.map(|n| format!("{n:0digits$x}")).unwrap_or_default());
    }
    fn target(&self, book: &StructureBook, total: usize) -> Option<usize> {
        let text = self.text[self.mode]
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .replace(':', "");
        let value = u64::from_str_radix(&text, 16).ok()?;
        book.translate(value, if self.binary { 0 } else { self.mode }, total)
    }
    fn reset(&mut self, book: &StructureBook, total: usize, digits: usize) {
        self.rows.clear();
        self.first = true;
        if self.binary {
            self.rows.push(TableRow {
                cells: vec![
                    format!("{:0digits$x}", 0),
                    format!("{:0digits$x}", 0),
                    format!("{total:0digits$x}"),
                    "Data".into(),
                ],
                offset: Some(0),
                size: total,
            });
        } else {
            for region in &book.regions {
                if !self.show && region.file.is_none() {
                    continue;
                }
                let num = |n: Option<u64>| n.map(|v| format!("{v:0digits$x}")).unwrap_or_default();
                self.rows.push(TableRow {
                    cells: vec![
                        num(region.file.map(|v| v as u64)),
                        num(region.address),
                        format!("{:0digits$x}", region.len),
                        region.title.clone(),
                    ],
                    offset: region.file,
                    size: region.len,
                });
            }
        }
        self.sync(book, 0, digits);
    }
}
impl StructurePanel {
    fn memory_map(
        &mut self,
        ui: &mut Ui,
        r: &Report,
        book: &StructureBook,
        icons: &Icons,
        colons: bool,
    ) -> Option<Action> {
        let format = r.value["format"]["format"].as_str().unwrap_or("Binary");
        if format == "PE" {
            if let Err(msg) = self.map.pe.draw(ui, r, book) {
                self.error = Some(msg);
            }
            self.map.find = self.map.pe.find.take();
            #[cfg(any(debug_assertions, feature = "gui-capture"))]
            {
                self.map.revision = self.map.pe.revision;
            }
            return None;
        }
        let total = r.stamp.len as usize;
        let digits = if format == "PE"
            || book
                .regions
                .iter()
                .any(|reg| reg.address.is_some_and(|v| v > 65535))
        {
            if book.base > u32::MAX as u64 { 16 } else { 8 }
        } else if total > 65535 {
            8
        } else {
            4
        };
        let w = if digits == 16 {
            136.
        } else if digits == 8 {
            88.
        } else {
            74.
        };
        let cols = [("Offset", -w), ("Address", -w), ("Size", -w), ("Name", 0.)];
        if !self.map.first {
            self.map.show = true;
            self.map.reset(book, total, digits);
            self.table.reset();
        }
        let trigger = (self.map.binary, self.map.show);
        let mut reload = false;
        ui.horizontal(|ui| {
            let label = if self.map.binary {
                "Binary"
            } else {
                r.selector_label()
            };
            select_combo(ui, "map-input", label, 120., |ui| {
                ui.selectable_value(&mut self.map.binary, false, r.selector_label());
                if r.selector_label() != "Binary" {
                    ui.selectable_value(&mut self.map.binary, true, "Binary");
                }
            });
            let kind = if self.map.binary {
                "Regions"
            } else {
                match format {
                    "PE" | "MACH" => "Sections",
                    "ELF" => "Segments",
                    _ => "Regions",
                }
            };
            select_combo(ui, "map-kind", kind, 120., |ui| {
                ui.selectable_value(
                    &mut self.map.binary,
                    false,
                    match format {
                        "PE" | "MACH" => "Sections",
                        "ELF" => "Segments",
                        _ => "Regions",
                    },
                );
                if kind != "Regions" {
                    ui.selectable_value(&mut self.map.binary, true, "Regions");
                }
            });
            ui.checkbox(&mut self.map.show, "Show all");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if tool(ui, icons, "Save", "Save", 58., true)
                    && let Err(e) = save_new(
                        r,
                        "Memory map",
                        "txt",
                        self.table.export(&cols, &self.map.rows).as_bytes(),
                    )
                {
                    self.error = Some(e);
                }
                if tool(
                    ui,
                    icons,
                    "Download",
                    "Dump all",
                    82.,
                    !self.map.rows.is_empty(),
                ) {
                    let ranges = self
                        .map
                        .rows
                        .iter()
                        .filter_map(Extent::of)
                        .filter(|s| s.len > 0)
                        .collect::<Vec<_>>();
                    if let Err(e) = checked_dump(r, &ranges, true) {
                        self.error = Some(e);
                    }
                }
                reload = tool(ui, icons, "Refresh", "Reload", 70., true);
            });
        });
        if reload || trigger != (self.map.binary, self.map.show) {
            self.map.reset(book, total, digits);
            self.table.reset();
            self.selected = None;
            self.preview = StructurePreview::default();
        }
        ui.add_space(1.);
        let area = ui.available_rect_before_wrap();
        if area.width() < 350. || area.height() < 140. {
            return None;
        }
        if self.split == 0. {
            self.split = 0.625;
        }
        let (top, lower) = divider(ui, area, true, &mut self.split);
        let left_w = (top.width() / 2. - 3.).max(302.).min(top.width() - 100.);
        let controls = Rect::from_min_size(top.min, vec2(left_w, top.height()));
        let mut list = top;
        list.min.x = controls.right() + 6.;
        let mut go = false;
        widgets::inside(ui, controls, "map-controls", |ui| {
            ui.set_clip_rect(controls.intersect(ui.clip_rect()));
            for (i, key) in ["File offset", "Virtual address", "Relative virtual address"]
                .iter()
                .enumerate()
            {
                let row = controls.top() + i as f32 * 29.;
                if ui
                    .put(
                        widgets::rect(controls.left(), row, 145., 23.),
                        egui::RadioButton::new(self.map.mode == i, *key),
                    )
                    .clicked()
                {
                    self.map.mode = i;
                }
                let edit = ui.put(
                    widgets::rect(controls.left() + 151., row, (left_w - 179.).max(40.), 23.),
                    egui::TextEdit::singleline(&mut self.map.text[i])
                        .horizontal_align(egui::Align::Center)
                        .char_limit(24)
                        .font(egui::TextStyle::Monospace),
                );
                if edit.gained_focus() {
                    self.map.mode = i;
                }
                if edit.lost_focus() && ui.input(|k| k.key_pressed(Key::Enter)) {
                    self.map.mode = i;
                    go = true;
                }
                if bp_map::find_button(
                    ui,
                    widgets::rect(controls.right() - 22., row, 22., 23.),
                    true,
                ) {
                    self.map.mode = i;
                    self.map.find = bp_map::parse_at(&self.map.text[i]);
                }
            }
            let w = (left_w - 12.) / 3.;
            for (i, key) in ["Mode", "Endianness", "Architecture"]
                .into_iter()
                .enumerate()
            {
                let area = widgets::rect(
                    controls.left() + i as f32 * (w + 6.),
                    controls.top() + 88.,
                    w,
                    50.,
                );
                let field = widgets::group(ui, area, key);
                let text = if self.map.binary {
                    ""
                } else {
                    r.header_field(key, false)
                };
                widgets::field(
                    ui,
                    field,
                    if !text.is_empty() {
                        text
                    } else if i == 2 {
                        "NOEXEC"
                    } else {
                        "Unknown"
                    },
                    false,
                );
            }
        });
        let result = structure_grid(
            ui,
            list,
            "map-table",
            &mut self.table,
            &cols,
            &self.map.rows,
        );
        if self.table.selected != self.selected {
            self.selected = self.table.selected;
            if let Some(span) = self
                .selected
                .and_then(|i| self.map.rows.get(i))
                .and_then(Extent::of)
            {
                self.map.sync(book, span.at, digits);
                self.preview.select(span);
                if result.is_some() {
                    self.next = Some(span);
                }
            }
        }
        if go {
            if let Some(at) = self.map.target(book, total) {
                self.map.sync(book, at, digits);
                self.preview.select(Extent { at, len: 1 });
                self.table.selected =
                    self.map.rows.iter().position(|row| {
                        Extent::of(row).is_some_and(|s| (s.at..s.end()).contains(&at))
                    });
                self.selected = self.table.selected;
            } else {
                self.error = Some("The address is not backed by a file byte.".into());
            }
        }
        let mut bytes = lower;
        widgets::text(
            ui.painter(),
            lower.left_top(),
            Align2::LEFT_TOP,
            "Hex",
            widgets::controls(ui),
            widgets::TEXT,
            widgets::WINDOW,
        );
        bytes.min.y += 18.;
        let preview = self.preview.draw(
            ui,
            bytes,
            r,
            Extent { at: 0, len: total },
            Some(book.base),
            icons,
            colons,
            false,
        );
        ui.advance_cursor_after_rect(area);
        result.or(preview)
    }
}
