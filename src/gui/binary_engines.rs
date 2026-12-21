// DiEWidgetAdvanced and NFDWidgetAdvanced are shared by Binary, PE,
// ELF, Mach and the other structured inspectors. Each owns a scan context;
// switching the selected format or database must not replace the main scan.
use crate::app::tree::{InspectionRow, inspection_rows};

#[derive(Clone, Copy, PartialEq, Eq)]
enum BinaryEngine {
    Nfd,
    Die,
}
#[derive(Default)]
struct BinaryEngineView {
    source: Option<(PathBuf, model::Stamp)>,
    options: Option<Flags>,
    pending: Option<Pending<Vec<InspectionRow>>>,
    rows: Vec<InspectionRow>,
    visible: Vec<usize>,
    collapsed: std::collections::BTreeSet<usize>,
    started: bool,
    revision: usize,
    selected: Option<usize>,
    file_type: String,
    split: f32,
    error: Option<String>,
    filters: [String; 3],
    script: EngineScript,
    popup: Option<&'static str>,
}

fn engine_types(label: &str) -> Vec<&str> {
    let mut choices = vec!["Binary"];
    if matches!(label, "PE32" | "PE64" | "PE" | "NE" | "LE" | "LX") {
        choices.push("MSDOS");
    }
    if !label.is_empty() && label != "Binary" {
        choices.push(label);
    }
    choices
}

fn engine_dos_view(bytes: &[u8]) -> Result<formats::FileInfo, String> {
    if !bytes.starts_with(b"MZ") || bytes.len() < 28 {
        return Err("The selected file no longer contains a DOS header.".into());
    }
    let word = |i: usize| usize::from(u16::from_le_bytes([bytes[i], bytes[i + 1]]));
    let header = word(8) * 16;
    let entry = word(22) * 16 + word(20);
    Ok(formats::FileInfo {
        format: "MSDOS".into(),
        architecture: Some("8086".into()),
        bitness: Some(16),
        entry_address: Some(entry as u64),
        entry_offset: header.checked_add(entry).filter(|off| *off < bytes.len()),
        sections: (header < bytes.len())
            .then(|| formats::Section {
                name: "Load module".into(),
                offset: header,
                size: bytes.len() - header,
                address: 0,
            })
            .into_iter()
            .collect(),
        ..Default::default()
    })
}

fn engine_export(rows: &[InspectionRow]) -> String {
    let mut out = String::new();
    for row in rows {
        for _ in 0..row.depth {
            out.push_str("    ");
        }
        out.push_str(&row.title);
        out.push_str("\r\n");
    }
    out
}

fn scan_engine_rows(
    file: &Path,
    data: &[u8],
    selected: &Flags,
    formatted: bool,
    hide: bool,
    sort: bool,
) -> Result<Vec<InspectionRow>, String> {
    let engine = if selected.nfd {
        Engine::Nfd
    } else {
        Engine::Die
    };
    let view = if selected.force_file_type.as_deref() == Some("MSDOS") {
        Some(engine_dos_view(data)?)
    } else {
        None
    };
    let scan = binaryfacet::scan_data_as(file, data, selected, view)?;
    let title = scan.format.raw_label();
    let value = serde_json::to_value(scan).map_err(|e| e.to_string())?;
    Ok(inspection_rows(
        &value,
        title,
        engine,
        formatted,
        hide,
        sort,
        selected.all_types,
    ))
}

impl BinaryEngineView {
    fn refresh(&mut self) {
        self.visible.clear();
        let mut hidden = None;
        for (i, n) in self.rows.iter().enumerate() {
            if hidden.is_some_and(|depth| n.depth > depth) {
                continue;
            }
            self.visible.push(i);
            hidden = self.collapsed.contains(&i).then_some(n.depth);
        }
        self.revision = self.revision.wrapping_add(1);
    }

    fn draw(
        &mut self,
        ui: &mut Ui,
        report: &Report,
        flags: &Flags,
        engine: BinaryEngine,
        style: (
            &crate::app::preferences::Preferences,
            bool,
            bool,
            bool,
            bool,
        ),
    ) -> (Option<Action>, bool) {
        let (preferences, formatted, highlight, hide, sort) = style;
        let key = (report.path.clone(), report.stamp);
        if self.source.as_ref() != Some(&key) {
            *self = Self {
                source: Some(key),
                options: Some(flags.clone()),
                file_type: report.raw_label.clone(),
                ..Default::default()
            };
        }
        if let Some(result) = self.pending.as_ref().and_then(|j| j.poll(ui.ctx())) {
            self.pending = None;
            match result {
                Ok(data) => self.rows = data,
                Err(e) => self.error = Some(e),
            }
            self.refresh();
        }
        let Some(options) = self.options.as_mut() else {
            return (None, false);
        };
        let is_die = engine == BinaryEngine::Die;
        let busy = self.pending.is_some();
        let body_rect = ui.available_rect_before_wrap();
        let left = body_rect.left();
        let top = body_rect.top();
        let right = body_rect.right();
        let panel = BpRect(body_rect);
        let row = if is_die {
            panel.toolbar(0., [120., 150., 150., 89., 58., 59.], &[0, 1, 2], 3)
        } else {
            let [kind, flags, save, scan] = panel.toolbar(0., [120., 150., 58., 59.], &[0, 1], 2);
            [kind, flags, Rect::NOTHING, Rect::NOTHING, save, scan]
        };
        let id = if is_die {
            "advanced-die"
        } else {
            "advanced-nfd"
        };
        let mut changed = false;
        let mut popup = None;
        let label = self.file_type.clone();
        if widgets::combo(ui, row[0], "engine-format", &label, |ui| {
            for value in engine_types(&report.raw_label) {
                if ui
                    .add_enabled(!busy, egui::SelectableLabel::new(value == label, value))
                    .clicked()
                {
                    changed = label != value;
                    self.file_type = value.into();
                    ui.close_menu();
                }
            }
        })
        .is_some()
        {
            popup = Some("type");
        }
        if widgets::combo(ui, row[1], "flags", "Flags", |ui| {
            ui.add_enabled_ui(!busy, |ui| {
                let f = &mut options.signature_options;
                ui.checkbox(&mut f.deep, "Deep scan");
                ui.checkbox(&mut f.heuristic, "Heuristic scan");
                ui.checkbox(&mut options.all_types, "All types");
                ui.checkbox(&mut f.recursive, "Recursive scan");
                ui.checkbox(&mut f.verbose, "Verbose");
                ui.checkbox(&mut f.overlay, "Overlay scan");
                ui.checkbox(&mut f.resources, "Resource scan");
                ui.checkbox(&mut f.archives, "Archive scan");
                ui.checkbox(&mut f.first_wrapper, "First Wrapper Only");
            });
        })
        .is_some()
        {
            popup = Some("flags");
        }
        let mut open_editor = false;
        if is_die {
            if widgets::combo(ui, row[2], "database", "Database", |ui| {
                // The pinned XScanEngine always uses its main database.
                ui.add_enabled(false, egui::Checkbox::new(&mut true, "Main"));
                let mut use_custom = options.custom_db.is_some();
                if ui
                    .add_enabled(
                        !busy && flags.custom_db.is_some(),
                        egui::Checkbox::new(&mut use_custom, "Custom"),
                    )
                    .changed()
                {
                    options.custom_db = if use_custom {
                        flags.custom_db.clone()
                    } else {
                        None
                    };
                }
            })
            .is_some()
            {
                popup = Some("database");
            }
            open_editor =
                widgets::icon_button(ui, row[3], "Signature", "Signatures", !busy).clicked();
        }
        if popup != self.popup {
            self.popup = popup;
            self.revision = self.revision.wrapping_add(1);
        }
        let scan = widgets::icon_button(ui, row[5], "Search", "Scan", !busy).clicked();
        if widgets::icon_button(ui, row[4], "Save", "Save", !busy).clicked() {
            self.error = save_new(
                report,
                if is_die { "DiE" } else { "NFD" },
                "txt",
                engine_export(&self.rows).as_bytes(),
            )
            .err();
        }
        if (scan || changed || !self.started) && !busy {
            self.started = true;
            self.error = None;
            self.selected = None;
            self.script = EngineScript::default();
            self.collapsed.clear();
            self.rows.clear();
            self.visible.clear();
            let file = report.path.clone();
            let mut selected = options.clone();
            selected.signatures = is_die;
            selected.nfd = !is_die;
            selected.nfd_sort = sort;
            selected.yara = false;
            selected.peid = false;
            selected.analysis = false;
            selected.disassembly_limit = 0;
            selected.force_file_type = Some(self.file_type.clone());
            selected.auto_engine = false;
            selected.cancel = None;
            selected.signature_options.cancel = None;
            selected.signature_options.library_root = file.parent().map(Path::to_owned);
            selected.nested = true;
            match Pending::start(ui.ctx(), report, move |data| {
                scan_engine_rows(&file, data, &selected, formatted, hide, sort)
            }) {
                Ok(job) => self.pending = Some(job),
                Err(e) => self.error = Some(e),
            }
        }
        let tree_top = top + 29.;
        let height = (body_rect.height() - if is_die { 62. } else { 34. }).max(1.);
        let mid = tree_top + (height * if self.split > 0. { self.split } else { 0.5 }).round();
        let handle = widgets::rect(left, mid, body_rect.width(), 4.);
        let split = ui
            .interact(
                handle,
                ui.id().with(("engine-splitter", id)),
                Sense::click_and_drag(),
            )
            .on_hover_cursor(egui::CursorIcon::ResizeVertical);
        if split.dragged()
            && let Some(p) = split.interact_pointer_pos()
        {
            self.split = ((p.y - tree_top - 2.) / height).clamp(0.12, 0.88);
        }
        if split.double_clicked() {
            self.split = 0.;
        }
        if split.drag_stopped() || split.double_clicked() {
            self.revision = self.revision.wrapping_add(1);
        }
        for i in -2..=2 {
            ui.painter().rect_filled(
                Rect::from_center_size(handle.center() + vec2(3. * i as f32, -0.5), vec2(1., 1.)),
                0.,
                Color32::from_gray(165),
            );
        }
        let tree = Rect::from_min_max(pos2(left, tree_top), pos2(right, mid));
        let action = self.draw_engine_tree(
            ui,
            tree,
            id,
            report.stamp.len,
            preferences,
            highlight,
            is_die,
        );
        let font = widgets::controls(ui);
        if is_die {
            let lower =
                Rect::from_min_max(pos2(left, mid + 4.), pos2(right, body_rect.bottom() - 29.));
            if self.script.draw(ui, lower, preferences.font(5)) {
                self.revision = self.revision.wrapping_add(1);
            }
            let name = widgets::rect(
                left,
                body_rect.bottom() - 23.,
                (body_rect.width() / 3.).round(),
                23.,
            );
            widgets::edit_frame(ui, name, false);
            let name_text = widgets::elide(ui, &self.script.name, &font, name.width() - 8.);
            widgets::text(
                ui.painter(),
                name.left_center() + vec2(4., 0.),
                Align2::LEFT_CENTER,
                &name_text,
                font.clone(),
                widgets::TEXT,
                Color32::WHITE,
            );
            ui.interact(name, ui.id().with("signature-file"), Sense::click())
                .context_menu(|ui| {
                    if ui.button("Copy").clicked() {
                        ui.ctx().copy_text(self.script.name.clone());
                        ui.close_menu();
                    }
                });
        } else {
            let header = pos2(left, mid + 16.);
            widgets::text(
                ui.painter(),
                header,
                Align2::LEFT_CENTER,
                "Heuristic",
                font.clone(),
                widgets::TEXT,
                widgets::WINDOW,
            );
            let lower = Rect::from_min_max(pos2(left, mid + 25.), pos2(right, body_rect.bottom()));
            body(ui, lower, "binary-nfd-heuristics", |ui| {
                let inner = ui.available_rect_before_wrap().shrink(2.);
                widgets::inside(ui, inner, "binary-nfd-heuristic-table", |ui| {
                    let widths = [100., 100., (inner.width() - 200.).max(40.)];
                    let mono = preferences.font(1);
                    let top = inner.min.y;
                    let head = Rect::from_min_size(inner.min, vec2(inner.width(), 21.));
                    let fill = Color32::from_gray(239);
                    ui.painter().rect_filled(head, 0., fill);
                    widgets::border(ui, head);
                    let mut x = inner.min.x;
                    for (i, (label, w)) in [
                        ("Type", widths[0]),
                        ("Name", widths[1]),
                        ("Value", widths[2]),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        let cell = widgets::rect(x, top, w, 21.);
                        widgets::text(
                            ui.painter(),
                            cell.center(),
                            Align2::CENTER_CENTER,
                            label,
                            mono.clone(),
                            widgets::TEXT,
                            fill,
                        );
                        if i == 0 {
                            let p = cell.right_center() - vec2(9., 0.);
                            ui.painter().add(egui::Shape::convex_polygon(
                                vec![p + vec2(-3., -2.), p + vec2(3., -2.), p + vec2(0., 2.)],
                                Color32::DARK_GRAY,
                                Stroke::NONE,
                            ));
                        }
                        ui.painter().vline(
                            cell.right() - 0.5,
                            cell.y_range(),
                            Stroke::new(1.0_f32, Color32::from_gray(197)),
                        );
                        x += w;
                    }
                    x = inner.min.x;
                    for (i, (hint, width)) in [
                        ("Filter Type", widths[0]),
                        ("Filter Name", widths[1]),
                        ("Filter Value", widths[2]),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        widgets::inside(
                            ui,
                            widgets::rect(x + 1., top + 23., width - 3., 23.),
                            &format!("nfd-filter-{i}"),
                            |ui| {
                                ui.add_sized(
                                    vec2(width - 3., 23.),
                                    egui::TextEdit::singleline(&mut self.filters[i])
                                        .font(egui::TextStyle::Monospace)
                                        .hint_text(hint),
                                );
                            },
                        );
                        x += width;
                    }
                });
            });
        }
        ui.advance_cursor_after_rect(body_rect);
        (action, open_editor)
    }

    fn select_result(&mut self, index: Option<usize>, die: bool) {
        self.selected = index;
        self.revision = self.revision.wrapping_add(1);
        if die {
            self.script = EngineScript::default();
            if let Some(row) = index.and_then(|i| self.rows.get(i))
                && !row.source.is_empty()
                && let Some(o) = self.options.as_ref()
            {
                self.script.open(&row.source, o);
            }
        }
    }

    fn draw_engine_tree(
        &mut self,
        ui: &mut Ui,
        area: Rect,
        id: &str,
        len: u64,
        prefs: &crate::app::preferences::Preferences,
        highlight: bool,
        die: bool,
    ) -> Option<Action> {
        let mut action = None;
        let mut select = None;
        let mut toggle = None;
        let font = prefs.font(2);
        let height = (font.size + 3.).max(15.);
        body(ui, area, id, |ui| {
            if let Some(error) = self.error.as_ref() {
                ui.colored_label(Color32::DARK_RED, error);
            }
            if self.pending.is_some() {
                ui.label("Scanning…");
                return;
            }
            let focus = ui.id().with("result-focus");
            let active = ui.memory(|m| m.has_focus(focus));
            let mut view = ScrollArea::vertical()
                .id_salt("engine-tree")
                .auto_shrink([false, false]);
            if active
                && !self.visible.is_empty()
                && let Some(i) = self.selected
            {
                if ui.input_mut(|x| x.consume_key(Modifiers::COMMAND, Key::C)) {
                    ui.ctx().copy_text(self.rows[i].title.clone());
                }
                let up = ui.input_mut(|x| x.consume_key(Modifiers::NONE, Key::ArrowUp));
                let down = ui.input_mut(|x| x.consume_key(Modifiers::NONE, Key::ArrowDown));
                if (up || down)
                    && let Some(n) = self.visible.iter().position(|&a| a == i)
                {
                    let n = if up {
                        n.saturating_sub(1)
                    } else {
                        (n + 1).min(self.visible.len() - 1)
                    };
                    select = Some(self.visible[n]);
                    if self.visible.len() as f32 * height > area.height() {
                        view = view.vertical_scroll_offset(
                            (height * n as f32 - area.height() * 0.5).max(0.),
                        );
                    }
                }
                if self.rows[i].branch
                    && ((ui.input_mut(|x| x.consume_key(Modifiers::NONE, Key::ArrowLeft))
                        && !self.collapsed.contains(&i))
                        || (ui.input_mut(|x| x.consume_key(Modifiers::NONE, Key::ArrowRight))
                            && self.collapsed.contains(&i)))
                {
                    toggle = Some(i);
                }
            }
            ui.spacing_mut().item_spacing = vec2(0., 0.);
            view.show_rows(ui, height, self.visible.len(), |ui, range| {
                for &i in &self.visible[range] {
                    let row = &self.rows[i];
                    let (r, response) =
                        ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::click());
                    let chosen = self.selected == Some(i);
                    let bg = if chosen && active {
                        widgets::HIGHLIGHT
                    } else if chosen {
                        Color32::from_gray(240)
                    } else {
                        row.bg.filter(|_| highlight).unwrap_or(Color32::WHITE)
                    };
                    let color = if chosen && active {
                        Color32::WHITE
                    } else if highlight {
                        prefs
                            .scan_colors
                            .get(&row.kind)
                            .map_or(row.color, |c| Color32::from_rgb(c[0], c[1], c[2]))
                    } else {
                        widgets::TEXT
                    };
                    let painter = ui.painter().with_clip_rect(r.intersect(ui.clip_rect()));
                    if bg != Color32::WHITE {
                        painter.rect_filled(r, 0., bg);
                    }
                    let x = r.left() + row.depth as f32 * 20.;
                    if row.branch {
                        let c = pos2(x + 10., r.center().y);
                        let pts = if self.collapsed.contains(&i) {
                            [[-2., -4.], [2., 0.], [-2., 4.]]
                        } else {
                            [[-4., -2.], [4., -2.], [0., 2.]]
                        };
                        painter.add(egui::Shape::convex_polygon(
                            pts.into_iter().map(|d| c + vec2(d[0], d[1])).collect(),
                            if chosen && active {
                                Color32::WHITE
                            } else {
                                Color32::from_gray(95)
                            },
                            Stroke::NONE,
                        ));
                    }
                    widgets::text(
                        &painter,
                        pos2(x + 23., r.center().y),
                        Align2::LEFT_CENTER,
                        &row.title,
                        font.clone(),
                        color,
                        bg,
                    );
                    if response.clicked() || response.secondary_clicked() {
                        ui.memory_mut(|m| m.request_focus(focus));
                        let arrow = row.branch
                            && response
                                .interact_pointer_pos()
                                .is_some_and(|p| p.x < x + 20.);
                        if arrow || row.branch && response.double_clicked() {
                            toggle = Some(i);
                        } else {
                            select = Some(i);
                        }
                    }
                    if response.double_clicked()
                        && let Some(n) = row.offset.filter(|&o| o < len)
                    {
                        action = Some(Action::OpenHex(n));
                    }
                    response.context_menu(|ui| {
                        if ui.button("Copy").clicked() {
                            ui.ctx().copy_text(row.title.clone());
                            ui.close_menu();
                        }
                        if ui.button("Copy all").clicked() {
                            ui.ctx().copy_text(engine_export(&self.rows));
                            ui.close_menu();
                        }
                    });
                }
            });
        });
        if let Some(i) = toggle {
            if !self.collapsed.remove(&i) {
                self.collapsed.insert(i);
            }
            self.refresh();
            if self
                .selected
                .is_some_and(|idx| !self.visible.contains(&idx))
            {
                select = Some(i);
            }
        }
        if let Some(i) = select {
            self.select_result(Some(i), die);
        }
        action
    }
}
#[cfg(any(debug_assertions, feature = "gui-capture"))]
impl OriginalDialogs {
    pub(crate) fn engine_capture_state(&self, dialog: Dialog) -> (bool, usize) {
        let p = if dialog == Dialog::Tab(Tab::Signatures) {
            &self.binary_die
        } else {
            &self.binary_nfd
        };
        (
            !p.started || p.pending.is_some() || p.script.pending.is_some(),
            p.revision,
        )
    }
}
include!("engine_script.rs");
