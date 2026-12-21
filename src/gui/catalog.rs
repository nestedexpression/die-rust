//! Browse local databases and explicitly edit or run a selected trusted rule.
use super::*;
#[path = "debugger.rs"]
mod debugger;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

pub(super) struct Catalog {
    pub tags: Vec<String>,
    pub query: String,
    files: Vec<(String, PathBuf)>,
    selected: Option<usize>,
    text: String,
    truncated: bool,
    find: String,
    next: usize,
    scroll_to_match: bool,
    readonly: bool,
    saved_text: String,
    finding: bool,
    next_match: Option<usize>,
    options: binaryfacet::signatures::SignatureOptions,
    profiling: bool,
    show_type: bool,
    show_version: bool,
    show_info: bool,
    output: String,
    message: String,
    run: Option<std::sync::mpsc::Receiver<(PathBuf, String)>>,
    debug: Option<debugger::Panel>,
    groups: Vec<(String, Vec<usize>)>,
    expanded: BTreeSet<usize>,
    scroll_to_selected: bool,
    source_lines: Vec<usize>,
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    capture_revision: usize,
}
impl Default for Catalog {
    fn default() -> Self {
        Self {
            tags: vec![],
            query: String::new(),
            files: vec![],
            selected: None,
            text: String::new(),
            truncated: false,
            find: String::new(),
            next: 0,
            scroll_to_match: false,
            readonly: true,
            saved_text: String::new(),
            finding: false,
            next_match: None,
            options: binaryfacet::signatures::SignatureOptions {
                deep: true,
                verbose: true,
                heuristic: true,
                ..Default::default()
            },
            profiling: true,
            show_type: true,
            show_version: true,
            show_info: true,
            output: String::new(),
            message: String::new(),
            run: None,
            debug: None,
            groups: Vec::new(),
            expanded: BTreeSet::new(),
            scroll_to_selected: false,
            source_lines: Vec::new(),
            #[cfg(any(debug_assertions, feature = "gui-capture"))]
            capture_revision: 0,
        }
    }
}

pub(super) fn plain(path: &Path, dir: bool) -> bool {
    let Ok(meta) = path.symlink_metadata() else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    if dir {
        meta.file_type().is_dir()
    } else {
        meta.file_type().is_file()
    }
}

pub(super) fn read_text(path: &Path, limit: u64) -> Result<String, String> {
    if !plain(path, false) {
        return Err("Only regular local rule files are supported.".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("This rule file exceeds the 2 MiB display limit.".into());
    }
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

impl Catalog {
    pub fn reload_tags(&mut self, options: &Flags, report: &Report) {
        let group = report.value["format"]["format"].as_str().unwrap_or("");
        let mut tags = BTreeSet::new();
        if !group.is_empty() && group.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            for root in [Some(&options.db_dir), options.custom_db.as_ref()]
                .into_iter()
                .flatten()
            {
                let d = root.join("_metadata");
                if !plain(&d, true) {
                    continue;
                }
                let Ok(raw) = read_text(&d.join(format!("{group}.txt")), 2 * 1024 * 1024) else {
                    continue;
                };
                for line in raw.lines() {
                    if let Some((_, tail)) = line.rsplit_once('#') {
                        for tag in tail
                            .split([',', ';'])
                            .map(str::trim)
                            .filter(|s| !s.is_empty() && s.len() < 100)
                        {
                            if tags.len() < 512 {
                                tags.insert(tag.to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
        }
        tags.extend(options.signature_options.include_tags.iter().cloned());
        tags.extend(options.signature_options.exclude_tags.iter().cloned());
        self.tags = tags.into_iter().collect();
    }
    pub fn refresh(&mut self, options: &Flags, report: Option<&Report>) {
        self.cancel_debug();
        self.files.clear();
        self.selected = None;
        self.truncated = false;
        self.text.clear();
        self.saved_text.clear();
        self.source_lines.clear();
        #[cfg(any(debug_assertions, feature = "gui-capture"))]
        {
            self.capture_revision = 0;
        }
        self.output.clear();
        self.message.clear();
        self.readonly = true;
        self.run = None;
        if options.peid {
            self.files
                .push(("PE/userdb.txt".to_owned(), options.peid_db.clone()));
        } else {
            let roots = if options.yara {
                vec![&options.yara_dir]
            } else {
                [Some(&options.db_dir), options.custom_db.as_ref()]
                    .into_iter()
                    .flatten()
                    .collect()
            };
            for root in roots {
                let mut queue = vec![(root.clone(), 0)];
                let mut visited = 0usize;
                while let Some((dir, depth)) = queue.pop() {
                    if !plain(&dir, true) {
                        continue;
                    }
                    let Ok(entries) = std::fs::read_dir(&dir) else {
                        continue;
                    };
                    for file in entries.flatten() {
                        visited += 1;
                        if visited > 30_000 {
                            self.truncated = true;
                            break;
                        }
                        let path = file.path();
                        let name = file.file_name();
                        let name = name.to_string_lossy();
                        if name.starts_with('.') || name == "_metadata" || name == "_icons" {
                            continue;
                        }
                        if file.file_type().is_ok_and(|t| t.is_dir()) {
                            if depth < 5 {
                                queue.push((path, depth + 1));
                            }
                        } else if file.file_type().is_ok_and(|t| t.is_file())
                            && (name.ends_with(".sg")
                                || name.ends_with(".yar")
                                || name.ends_with(".yara")
                                || name == "_init"
                                || name == "_init.js"
                                || name.ends_with(".js"))
                        {
                            let rel = path
                                .strip_prefix(root)
                                .unwrap_or(&path)
                                .to_string_lossy()
                                .replace('\\', "/");
                            self.files.push((rel, path));
                        }
                    }
                    if self.truncated {
                        break;
                    }
                }
            }
        }
        self.files.sort_by_cached_key(|f| f.0.to_ascii_lowercase());
        self.groups.clear();
        self.expanded.clear();
        // Opening Signatures directly selects the first rule for this format.
        // A detection-tree jump is the only case with an explicit target.
        let wanted = (!self.query.is_empty()).then_some(self.query.as_str());
        let initial =
            wanted.and_then(|q| self.files.iter().position(|(name, _)| name.ends_with(q)));
        for (i, (relative, _)) in self.files.iter().enumerate() {
            if let Some((group, _)) = relative.split_once('/') {
                if let Some((name, ids)) = self.groups.last_mut()
                    && name == group
                {
                    ids.push(i);
                } else {
                    self.groups.push((group.to_owned(), vec![i]));
                }
            } else {
                self.groups.push((relative.clone(), vec![i]));
            }
        }
        if let Some(i) = initial {
            self.expand_initial(i);
        } else if let Some(report) = report
            && let Some(fmt) = report.value["format"]["format"].as_str()
            && let Some(i) = self
                .groups
                .iter()
                .find(|(g, _)| g == fmt)
                .and_then(|(_, ids)| {
                    ids.iter()
                        .copied()
                        .find(|&i| self.files[i].0.ends_with(".sg"))
                })
        {
            self.expand_initial(i);
        }
    }

    fn expand_initial(&mut self, index: usize) {
        if let Some(g) = self.groups.iter().position(|(_, ids)| ids.contains(&index)) {
            self.expanded.insert(g);
        }
        self.select(index);
        self.scroll_to_selected = true;
    }
    fn select(&mut self, index: usize) {
        self.selected = Some(index);
        self.next = 0;
        self.text = read_text(&self.files[index].1, 2 * 1024 * 1024).unwrap_or_else(|e| e);
        self.saved_text.clone_from(&self.text);
        self.index_lines();
    }

    fn index_lines(&mut self) {
        self.source_lines.clear();
        self.source_lines.push(0);
        self.source_lines.extend(
            self.text
                .bytes()
                .enumerate()
                .filter_map(|(i, b)| (b == b'\n').then_some(i + 1)),
        );
    }

    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    pub(crate) fn capture_state(&self) -> (bool, usize) {
        (
            self.run.is_some() || self.debug.is_some(),
            self.capture_revision,
        )
    }

    pub(crate) fn cancel_debug(&mut self) {
        self.debug = None;
    }
    pub fn draw_with_file(
        &mut self,
        ui: &mut Ui,
        report: Option<&Report>,
        backup: bool,
        #[cfg(any(debug_assertions, feature = "gui-capture"))] capture: &mut super::native::Capture,
    ) {
        if let Some(panel) = self.debug.as_mut() {
            if let Some(value) = panel.show(
                ui.ctx(),
                #[cfg(any(debug_assertions, feature = "gui-capture"))]
                capture,
            ) {
                self.debug = None;
                if let Ok((_, group, name, _)) = self.entry() {
                    let result = Self::format_run(
                        value,
                        &group,
                        &name,
                        (
                            self.show_type,
                            self.show_version,
                            self.show_info,
                            self.profiling,
                        ),
                    );
                    if !self.output.is_empty() {
                        self.output.push('\n')
                    }
                    self.output.push_str(&result);
                    #[cfg(any(debug_assertions, feature = "gui-capture"))]
                    {
                        self.capture_revision += 1;
                    }
                    if self.output.len() > 96 * 1024 {
                        let mut end = self.output.len() - 96 * 1024;
                        while !self.output.is_char_boundary(end) {
                            end += 1
                        }
                        self.output.drain(..end);
                    }
                }
                ui.ctx().request_repaint();
            } else {
                ui.disable();
            }
        }
        use egui::{ScrollArea, TextEdit, TextStyle};
        if let Some(rx) = &self.run {
            match rx.try_recv() {
                Ok((path, result)) => {
                    self.run = None;
                    if self
                        .selected
                        .and_then(|i| self.files.get(i))
                        .is_some_and(|f| f.1 == path)
                    {
                        if !self.output.is_empty() {
                            self.output.push('\n');
                        }
                        self.output.push_str(&result);
                        #[cfg(any(debug_assertions, feature = "gui-capture"))]
                        {
                            self.capture_revision += 1;
                        }
                        if self.output.len() > 96 * 1024 {
                            let mut end = 96 * 1024;
                            while !self.output.is_char_boundary(end) {
                                end -= 1;
                            }
                            self.output.truncate(end);
                        }
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.run = None;
                    self.output.push_str("Signature worker stopped.\n");
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(100));
                }
            }
        }
        let width = ui.available_width();
        let height = ui.available_height();
        ui.spacing_mut().item_spacing.y = 5.;
        ui.horizontal_top(|ui| {
            let left = (width * 0.41).max(130.);
            ui.allocate_ui(vec2(left, height), |ui| {
                ui.set_width(left);
                egui::Frame::new()
                    .fill(Color32::WHITE)
                    .stroke(egui::Stroke::new(1.0_f32, Color32::from_gray(185)))
                    .show(ui, |ui| {
                        ui.set_width((left - 4.).max(60.));
                        ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                            self.draw_groups(ui, height);
                        });
                    });
            });
            ui.separator();
            ui.vertical(|ui| {
                let ready = self.entry().is_ok();
                let can_run =
                    report.is_some() && self.run.is_none() && self.debug.is_none() && ready;
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            ready && self.edited() && !self.readonly,
                            egui::Button::new("Save").min_size(vec2(78., 22.)),
                        )
                        .clicked()
                    {
                        self.message = self
                            .save(backup)
                            .map(|_| "Saved".to_owned())
                            .unwrap_or_else(|e| e);
                    }
                    ui.checkbox(&mut self.readonly, "Readonly");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                can_run,
                                egui::Button::new("Debug").min_size(vec2(80., 22.)),
                            )
                            .on_hover_text(
                                "Debug this trusted JavaScript signature against the loaded data.",
                            )
                            .clicked()
                            && let Some(report) = report
                        {
                            self.start_run(ui.ctx(), report, true);
                        }
                        if ui
                            .add_enabled(can_run, egui::Button::new("Run").min_size(vec2(78., 22.)))
                            .clicked()
                            && let Some(report) = report
                        {
                            self.start_run(ui.ctx(), report, false);
                        }
                        ui.add_enabled_ui(false, |ui| {
                            egui::ComboBox::from_id_salt("signature-invocation")
                                .selected_text("detect")
                                .width(94.)
                                .show_ui(ui, |_| {});
                        });
                    });
                });
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut self.options.recursive, "Recursive scan");
                    ui.checkbox(&mut self.options.deep, "Deep scan");
                    ui.checkbox(&mut self.options.verbose, "Verbose");
                    ui.checkbox(&mut self.options.heuristic, "Heuristic scan");
                    ui.checkbox(&mut self.profiling, "Profiling");
                });
                ui.horizontal(|ui| {
                    let top = ui.available_rect_before_wrap().min;
                    let width = ui.available_width();
                    let (_, _) = ui.allocate_exact_size(vec2(width, 36.), egui::Sense::hover());
                    let at = |x: f32, y: f32, w: f32, h: f32| {
                        egui::Rect::from_min_size(top + vec2(x, y), vec2(w, h))
                    };
                    if ui
                        .put(at(0., 8., 80., 23.), egui::Button::new("Find"))
                        .clicked()
                    {
                        self.finding = !self.finding;
                    }
                    ui.scope_builder(
                        egui::UiBuilder::new().max_rect(at(86., 8., 80., 23.)),
                        |ui| {
                            if ui
                                .add_enabled(
                                    !self.find.is_empty(),
                                    egui::Button::new("Next").min_size(vec2(78., 22.)),
                                )
                                .clicked()
                            {
                                self.next_match = Some(self.next);
                            }
                        },
                    );
                    let spot = (width - 270.).max(172.);
                    ui.painter().text(
                        top + vec2(spot, 0.),
                        egui::Align2::LEFT_TOP,
                        "Detect",
                        ui.style().text_styles[&TextStyle::Body].clone(),
                        Color32::BLACK,
                    );
                    ui.scope_builder(
                        egui::UiBuilder::new().max_rect(at(spot, 19., 269., 18.)),
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.checkbox(&mut self.show_type, "Show type");
                                ui.checkbox(&mut self.show_version, "Show version");
                                ui.checkbox(&mut self.show_info, "Show info");
                            });
                        },
                    );
                });
                if self.finding {
                    ui.horizontal(|ui| {
                        ui.label("Find");
                        if ui.text_edit_singleline(&mut self.find).changed() {
                            self.next = 0;
                            self.next_match = Some(0);
                        }
                    });
                }
                let desired_height = (height * 0.32 - if self.finding { 23. } else { 0. }).max(72.);
                let mut editor = ScrollArea::both()
                    .id_salt("signature-editor-source-scroll")
                    .max_height(desired_height)
                    .min_scrolled_height(desired_height)
                    .auto_shrink([false, false]);
                let byte_offset = self.next_match.take().and_then(|start| {
                    if self.find.is_empty() {
                        return None;
                    }
                    self.text
                        .get(start..)
                        .and_then(|s| s.find(&self.find))
                        .map(|n| n + start)
                        .or_else(|| self.text.find(&self.find))
                });
                if let Some(offset) = byte_offset {
                    self.next = offset + self.find.len();
                    let line = self.text[..offset].bytes().filter(|b| *b == b'\n').count();
                    editor = editor.vertical_scroll_offset(line.saturating_sub(3) as f32 * 15.);
                }
                if self.readonly {
                    if self.selected.is_none() {
                        ui.label("Select a signature to inspect its source.");
                    } else {
                        egui::Frame::new()
                            .fill(Color32::WHITE)
                            .stroke(egui::Stroke::new(1.0_f32, Color32::from_gray(185)))
                            .show(ui, |ui| {
                                let font = TextStyle::Monospace.resolve(ui.style());
                                ui.spacing_mut().item_spacing.y = 0.;
                                editor.show_rows(ui, 15., self.source_lines.len(), |ui, range| {
                                    for n in range {
                                        let start = self.source_lines[n];
                                        let end = self
                                            .source_lines
                                            .get(n + 1)
                                            .copied()
                                            .unwrap_or(self.text.len());
                                        let raw =
                                            self.text[start..end].trim_end_matches(['\r', '\n']);
                                        let mut job = egui::text::LayoutJob::default();
                                        job.wrap.max_width = f32::INFINITY;
                                        let base = egui::TextFormat {
                                            font_id: font.clone(),
                                            color: Color32::BLACK,
                                            ..Default::default()
                                        };
                                        job.append(
                                            &format!("{:4} ", n + 1),
                                            0.,
                                            egui::TextFormat {
                                                background: Color32::from_gray(224),
                                                ..base.clone()
                                            },
                                        );
                                        let color = if ["//", "/*", "*"]
                                            .iter()
                                            .any(|prefix| raw.trim_start().starts_with(prefix))
                                        {
                                            Color32::from_rgb(180, 0, 0)
                                        } else {
                                            Color32::BLACK
                                        };
                                        let background =
                                            if byte_offset.is_some_and(|o| o >= start && o < end) {
                                                Color32::LIGHT_YELLOW
                                            } else {
                                                Color32::TRANSPARENT
                                            };
                                        job.append(
                                            raw,
                                            6.,
                                            egui::TextFormat {
                                                color,
                                                background,
                                                ..base
                                            },
                                        );
                                        ui.add(egui::Label::new(job).extend().selectable(true));
                                    }
                                });
                            });
                    }
                } else {
                    editor.show(ui, |ui| {
                        if self.selected.is_none() {
                            ui.label("Select a signature to inspect its source.");
                            return;
                        }
                        let editor = TextEdit::multiline(&mut self.text)
                            .code_editor()
                            .id_salt(("signature-edit", self.selected))
                            .desired_rows((desired_height / 15.) as usize)
                            .desired_width(ui.available_width())
                            .font(TextStyle::Monospace)
                            .clip_text(false)
                            .interactive(ready)
                            .char_limit(binaryfacet::signatures::editor::MAX_EDIT_BYTES);
                        let mut shown = editor.show(ui);
                        if shown.response.changed() {
                            self.index_lines();
                        }
                        if let Some(offset) = byte_offset {
                            let head = self.text[..offset].chars().count();
                            let end = head + self.find.chars().count();
                            shown
                                .state
                                .cursor
                                .set_char_range(Some(egui::text::CCursorRange::two(
                                    egui::text::CCursor::new(head),
                                    egui::text::CCursor::new(end),
                                )));
                            shown.state.store(ui.ctx(), shown.response.id);
                            shown.response.request_focus();
                        }
                    });
                }
                let height = (ui.available_height() - 34.).max(50.);
                ScrollArea::both()
                    .id_salt("signature-editor-result")
                    .max_height(height)
                    .min_scrolled_height(height)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_sized(
                            vec2(ui.available_width(), height),
                            TextEdit::multiline(&mut self.output.as_str())
                                .font(TextStyle::Monospace),
                        );
                    });
                ui.horizontal(|ui| {
                    if self.run.is_some() {
                        ui.spinner();
                    } else {
                        ui.label(&self.message);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Clear result").clicked() {
                            self.output.clear();
                            self.message.clear();
                        }
                    });
                });
            });
        });
    }

    fn draw_groups(&mut self, ui: &mut Ui, height: f32) {
        #[derive(Clone, Copy)]
        enum Row {
            Group(usize),
            File(usize, bool),
        }
        let mut rows = Vec::new();
        for (k, (_, ids)) in self.groups.iter().enumerate() {
            if ids.len() == 1 && !self.files[ids[0]].0.contains('/') {
                rows.push(Row::File(ids[0], false));
            } else {
                rows.push(Row::Group(k));
                if self.expanded.contains(&k) {
                    rows.extend(ids.iter().map(|&i| Row::File(i, true)));
                }
            }
        }
        let mut scroll = egui::ScrollArea::both()
            .id_salt("signature-editor-files")
            .max_height(height - 6.)
            .auto_shrink([false, false]);
        if std::mem::take(&mut self.scroll_to_selected)
            && let Some(n) = rows
                .iter()
                .position(|r| matches!(r,Row::File(i,_) if Some(*i) == self.selected))
        {
            let visible = ((height - 6.) / 15.).floor().max(1.) as usize;
            scroll = scroll.vertical_scroll_offset((n + 1).saturating_sub(visible) as f32 * 15.);
        }
        let enabled = !self.edited();
        ui.spacing_mut().item_spacing.y = 0.;
        let mut pick = None;
        let font = egui::TextStyle::Body.resolve(ui.style());
        scroll.show_rows(ui, 15., rows.len(), |ui, range| {
            for &row in &rows[range] {
                let (rect, response) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 15.), egui::Sense::click());
                let (text, indent, selected, group) = match row {
                    Row::Group(i) => {
                        let glyph = if self.expanded.contains(&i) {
                            "▼"
                        } else {
                            "▶"
                        };
                        ui.painter().text(
                            rect.left_center() + vec2(25., 0.),
                            egui::Align2::LEFT_CENTER,
                            glyph,
                            egui::FontId::proportional(8.),
                            Color32::DARK_GRAY,
                        );
                        (self.groups[i].0.as_str(), 41., false, Some(i))
                    }
                    Row::File(i, indent) => {
                        let (relative, path) = &self.files[i];
                        let title = relative
                            .split_once('/')
                            .map_or(relative.as_str(), |(_, p)| p);
                        let clicked = response
                            .clone()
                            .on_hover_text(path.display().to_string())
                            .clicked();
                        if enabled && clicked {
                            pick = Some(i);
                        }
                        (
                            title,
                            if indent { 60. } else { 41. },
                            self.selected == Some(i),
                            None,
                        )
                    }
                };
                if selected {
                    ui.painter().rect_filled(rect, 0., widgets::HIGHLIGHT);
                } else if response.hovered() {
                    ui.painter()
                        .rect_filled(rect, 0., Color32::from_rgb(227, 242, 253));
                }
                ui.painter().text(
                    rect.left_center() + vec2(indent, 0.),
                    egui::Align2::LEFT_CENTER,
                    text,
                    font.clone(),
                    if selected {
                        Color32::WHITE
                    } else {
                        Color32::BLACK
                    },
                );
                if let Some(i) = group
                    && response.clicked()
                    && !self.expanded.remove(&i)
                {
                    self.expanded.insert(i);
                }
            }
        });
        if let Some(i) = pick {
            self.select(i);
            self.message.clear();
        }
        if self.edited() && ui.button("Discard unsaved changes").clicked() {
            self.text.clone_from(&self.saved_text);
            self.index_lines();
            self.message.clear();
        }
    }

    fn edited(&self) -> bool {
        self.text != self.saved_text
    }

    fn entry(&self) -> Result<(PathBuf, String, String, PathBuf), String> {
        let Some((rel, file)) = self.selected.and_then(|i| self.files.get(i)) else {
            return Err("Select a detection rule.".into());
        };
        let Some((group, name)) = rel.split_once('/') else {
            return Err("Only a detection rule can be edited or run.".into());
        };
        if !name.to_ascii_lowercase().ends_with(".sg") || name.contains('/') {
            return Err("Only a detection rule can be edited or run.".into());
        }
        let parent = file.parent().ok_or("Missing rule directory.")?;
        let root = parent.parent().ok_or("Missing database directory.")?;
        if parent.file_name() != Some(std::ffi::OsStr::new(group))
            || file.file_name() != Some(std::ffi::OsStr::new(name))
        {
            return Err("Rule path does not match the database.".into());
        }
        Ok((
            root.to_owned(),
            group.to_owned(),
            name.to_owned(),
            file.clone(),
        ))
    }

    fn save(&mut self, backup: bool) -> Result<(), String> {
        let (root, _, _, file) = self.entry()?;
        if !plain(&root, true) || !file.parent().is_some_and(|p| plain(p, true)) {
            return Err("Refusing to edit a rule through a redirected directory.".into());
        }
        let previous = read_source(&file)?;
        let normalized = previous
            .strip_prefix(&[0xef, 0xbb, 0xbf])
            .unwrap_or(&previous);
        if normalized != self.saved_text.as_bytes() {
            return Err("The rule changed on disk. Reopen the editor before saving.".into());
        }
        let cap = binaryfacet::signatures::editor::MAX_EDIT_BYTES;
        if self.text.len() > cap {
            return Err("Signature exceeds the 2 MiB limit.".into());
        }
        let mut data = Vec::new();
        if previous.starts_with(&[0xef, 0xbb, 0xbf]) {
            data.extend_from_slice(&previous[..3]);
        }
        data.extend_from_slice(self.text.as_bytes());
        atomic_rule_save(&file, &previous, &data, backup)?;
        self.saved_text.clone_from(&self.text);
        Ok(())
    }

    fn format_run(
        result: Result<binaryfacet::signatures::editor::Run, String>,
        group: &str,
        name: &str,
        show: (bool, bool, bool, bool),
    ) -> String {
        let (k, v, i, prof) = show;
        match result {
            Ok(value) => {
                let mut out = String::new();
                if prof {
                    out.push_str(&format!(
                        "{group}/{name}: detect() in {:.3} ms\n",
                        value.elapsed.as_secs_f64() * 1000.
                    ));
                }
                for m in &value.matches {
                    if k {
                        out.push_str(&format!("{}: ", m.kind));
                    }
                    out.push_str(&m.name);
                    if v && !m.version.is_empty() {
                        out.push_str(&format!(" ({})", m.version));
                    }
                    if i && !m.options.is_empty() {
                        out.push_str(&format!(" [{}]", m.options));
                    }
                    out.push('\n');
                }
                if value.matches.is_empty() {
                    let result = if value.result.is_empty() {
                        "No detection"
                    } else {
                        &value.result
                    };
                    out.push_str(result);
                    out.push('\n');
                }
                out
            }
            Err(e) => format!("{group}/{name}: {e}\n"),
        }
    }
    fn start_run(&mut self, ctx: &egui::Context, report: &Report, debug: bool) {
        let Ok((db, group, name, path)) = self.entry() else {
            return;
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let text = self.text.clone();
        let (filename, input, stamp, limit) = (
            report.title(),
            report.path.clone(),
            report.stamp,
            report.flags.max_bytes,
        );
        let options = self.options.clone();
        let (k, v, i, prof) = (
            self.show_type,
            self.show_version,
            self.show_info,
            self.profiling,
        );
        let read = move || -> Result<Vec<u8>, String> {
            if stamp.len > limit || stamp.len > binaryfacet::DEFAULT_LIMIT {
                return Err("Input exceeds the signature editor scan limit.".into());
            }
            let mut data = Vec::new();
            stamp
                .checked_file(&input)?
                .take(stamp.len + 1)
                .read_to_end(&mut data)
                .map_err(|e| e.to_string())?;
            if data.len() as u64 != stamp.len
                || super::super::model::Stamp::from_path(&input)? != stamp
            {
                return Err("The input changed during inspection.".into());
            }
            Ok(data)
        };
        if debug {
            let request = binaryfacet::signatures::debugger::Request {
                db,
                group,
                rule: name,
                filename,
                source: text,
                options,
            };
            match binaryfacet::signatures::debugger::Session::start(request, move || {
                read().map(std::sync::Arc::from)
            }) {
                Ok(session) => {
                    self.debug = Some(debugger::Panel::new(session));
                    self.message.clear();
                    ctx.request_repaint();
                }
                Err(e) => self.message = e,
            }
            return;
        }
        let ctx = ctx.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("signature-editor-io".into())
            .spawn(move || {
                let evaluate = || {
                    let data = read()?;
                    binaryfacet::signatures::editor::evaluate(
                        &data, &filename, &db, &group, &name, &text, &options,
                    )
                };
                let value = Self::format_run(evaluate(), &group, &name, (k, v, i, prof));
                let _ = tx.send((path, value));
                ctx.request_repaint();
            })
        {
            self.message = e.to_string();
            return;
        }
        self.message.clear();
        self.run = Some(rx);
    }
    pub fn draw(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label("Filter");
            ui.add(egui::TextEdit::singleline(&mut self.query).desired_width(200.));
            ui.label(format!(
                "{} files{}",
                self.files.len(),
                if self.truncated {
                    " (listing limited)"
                } else {
                    ""
                }
            ));
            ui.add_enabled(false, egui::Checkbox::new(&mut true, "Readonly"));
        });
        let needle = self.query.trim().to_ascii_lowercase();
        let indices: Vec<_> = self
            .files
            .iter()
            .enumerate()
            .filter(|(_, r)| needle.is_empty() || r.0.to_ascii_lowercase().contains(&needle))
            .map(|(i, _)| i)
            .collect();
        let h = (ui.available_height() - 44.).max(80.);
        let w = ui.available_width();
        ui.horizontal_top(|ui| {
            ui.allocate_ui(vec2(w * 0.36, h), |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("signature-files")
                    .max_height(h)
                    .auto_shrink([false, false])
                    .show_rows(ui, 18., indices.len(), |ui, range| {
                        for &index in &indices[range] {
                            let label = &self.files[index].0;
                            if ui
                                .add(
                                    egui::Label::new(RichText::new(label).color(
                                        if self.selected == Some(index) {
                                            widgets::HIGHLIGHT
                                        } else {
                                            widgets::TEXT
                                        },
                                    ))
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                )
                                .on_hover_text(label)
                                .clicked()
                            {
                                self.select(index);
                            }
                        }
                    });
            });
            ui.separator();
            ui.allocate_ui(vec2((w * 0.64 - 20.).max(70.), h), |ui| {
                if self.selected.is_none() {
                    ui.label("Select a signature to inspect its source.");
                    return;
                }
                let line = self
                    .text
                    .get(..self.next)
                    .map(|t| t.lines().count().saturating_sub(1))
                    .unwrap_or_default();
                let focus = !self.find.is_empty() && self.next > 0;
                let rows: Vec<_> = self.text.lines().collect();
                let mut area = egui::ScrollArea::both()
                    .id_salt(("rule-text", self.selected))
                    .max_height(h)
                    .auto_shrink([false, false]);
                if focus && std::mem::take(&mut self.scroll_to_match) {
                    area = area.vertical_scroll_offset(line.saturating_sub(3) as f32 * 17.);
                }
                ui.spacing_mut().item_spacing.y = 0.;
                area.show_rows(ui, 17., rows.len(), |ui, range| {
                    for n in range {
                        let text = RichText::new(format!("{:4}  {}", n + 1, rows[n])).monospace();
                        ui.add(
                            egui::Label::new(if focus && line == n {
                                text.background_color(Color32::LIGHT_YELLOW)
                            } else {
                                text
                            })
                            .extend()
                            .selectable(true),
                        );
                    }
                });
            });
        });
        ui.horizontal(|ui| {
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(self.text.clone());
            }
            ui.label("Find");
            if ui.text_edit_singleline(&mut self.find).changed() {
                self.next = 0;
            }
            if ui
                .add_enabled(!self.find.is_empty(), egui::Button::new("Next"))
                .clicked()
            {
                let start = self.next.min(self.text.len());
                self.next = self
                    .text
                    .get(start..)
                    .and_then(|s| s.find(&self.find))
                    .map(|n| n + start)
                    .or_else(|| self.text.find(&self.find))
                    .map(|n| n + self.find.len())
                    .unwrap_or_default();
                self.scroll_to_match = true;
            }
        });
    }
}

fn read_source(path: &Path) -> Result<Vec<u8>, String> {
    if !plain(path, false) {
        return Err("Only regular local rule files are supported.".into());
    }
    let limit = binaryfacet::signatures::editor::MAX_EDIT_BYTES as u64;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("Signature exceeds the 2 MiB limit.".into());
    }
    Ok(bytes)
}

fn atomic_rule_save(path: &Path, previous: &[u8], data: &[u8], backup: bool) -> Result<(), String> {
    use std::io::Write;
    let parent = path.parent().ok_or("Missing rule directory.")?;
    let write = |target: &Path, data: &[u8]| -> Result<(), String> {
        let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
        temp.write_all(data)
            .and_then(|()| temp.as_file().sync_all())
            .map_err(|e| e.to_string())?;
        temp.persist(target).map_err(|e| e.to_string())?;
        Ok(())
    };
    if backup {
        let mut name = path.file_name().ok_or("Missing rule name.")?.to_os_string();
        name.push(".bak");
        let target = parent.join(name);
        if target.symlink_metadata().is_ok() && !plain(&target, false) {
            return Err("Backup destination is not a regular file.".into());
        }
        write(&target, previous)?;
    }
    if read_source(path)? != previous {
        return Err("The rule changed on disk. No changes were saved to it.".into());
    }
    write(path, data)
}

#[cfg(test)]
mod editor_tests {
    use super::*;
    #[test]
    fn saves_rule_and_exact_backup_without_changing_neighbor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("one.sg");
        let neighbor = dir.path().join("two.sg");
        let original = b"\xef\xbb\xbfhello\r\n";
        let new = b"\xef\xbb\xbfworld\r\n";
        std::fs::write(&path, original).unwrap();
        std::fs::write(&neighbor, b"untouched").unwrap();
        atomic_rule_save(&path, original, new, true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), new);
        assert_eq!(
            std::fs::read(dir.path().join("one.sg.bak")).unwrap(),
            original
        );
        assert_eq!(std::fs::read(neighbor).unwrap(), b"untouched");
        assert!(atomic_rule_save(&path, original, b"stale", false).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), new);
    }
}
