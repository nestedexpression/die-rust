//! Main-window, FormatsWidget and DIE_Widget geometry and interaction.
use super::*;
use crate::widgets::{EDGE, HIGHLIGHT, TEXT, border, combo, field, group, inside, rect};
use egui::{Align2, FontId, Rect, Stroke, pos2};

/// Qt's vertical layout grows the format group and the results pane together
/// between their size hints, then gives the remaining space to the tree.
fn advanced_panel_height(client: f32) -> f32 {
    ((client - 408.) * 0.5)
        .max(client - 539.)
        .round()
        .clamp(84., 146.)
}

fn footer_height(client: f32, active_advanced: bool, nfd: bool) -> f32 {
    if nfd {
        52.
    } else if active_advanced {
        ((client - 508.) * 0.5).floor().clamp(52., 60.)
    } else {
        60.
    }
}

// FormatsWidget and the NFD ribbon describe the selected package, not the
// underlying ZIP container reported separately by the detection engine.
fn ribbon_value<'a>(report: &'a Report, key: &str, nfd: bool) -> &'a str {
    match (report.selector_label(), key) {
        ("APK" | "JAR", "Architecture") => "Universal",
        ("APK" | "JAR", "Type") => "Package",
        _ => report.header_field(key, nfd),
    }
}

impl Inspector {
    pub(super) fn classic_window(&mut self, ctx: &egui::Context, ui: &mut Ui) {
        let bounds = ui.max_rect();
        let x = bounds.left();
        let y = bounds.top();
        let right = bounds.right();
        let bottom = bounds.bottom();
        let busy = self.job.is_some();
        widgets::text(
            ui.painter(),
            pos2(x, y + 1.),
            Align2::LEFT_TOP,
            "File name",
            widgets::controls(ui),
            TEXT,
            widgets::WINDOW,
        );
        border(ui, rect(x + 1., y + 19., bounds.width() - 1., 28.));
        let name = rect(x + 3., y + 21., bounds.width() - 6., 23.);
        let recent = self
            .icons
            .button(
                ui,
                rect(name.left(), name.top(), 22., 22.),
                "List",
                "",
                !busy && !self.classic.recent.is_empty(),
            )
            .on_hover_text("Recent files");
        let menu = ui.id().with("recent-popup");
        if recent.clicked() {
            ui.memory_mut(|m| m.toggle_popup(menu));
        }
        let mut picked = None;
        egui::popup_below_widget(
            ui,
            menu,
            &recent,
            egui::PopupCloseBehavior::CloseOnClick,
            |ui| {
                #[cfg(any(debug_assertions, feature = "gui-capture"))]
                ui.data_mut(|d| {
                    d.insert_temp(
                        egui::Id::new("root-popup-capture"),
                        String::from("main-filemenu"),
                    )
                });
                ui.set_min_width(285.);
                egui::ScrollArea::vertical()
                    .max_height(330.)
                    .show(ui, |ui| {
                        for file in &self.classic.recent {
                            if ui
                                .selectable_label(
                                    false,
                                    file.display().to_string().replace('\\', "/"),
                                )
                                .clicked()
                            {
                                picked = Some(file.clone());
                            }
                        }
                    });
                ui.separator();
                if ui.button("Clear").clicked() {
                    self.classic.recent.clear();
                    self.save_session();
                }
            },
        );
        if let Some(path) = picked {
            self.open(ctx, path);
        }
        let edit = rect(name.left() + 28., name.top(), name.width() - 114., 23.);
        let has_path = !self.path.is_empty();
        let r = inside(ui, edit, "file-name", |ui| {
            if busy {
                ui.disable();
            }
            ui.add_sized(
                [edit.width(), 23.],
                egui::TextEdit::singleline(&mut self.path)
                    .desired_width(edit.width())
                    .vertical_align(egui::Align::Center)
                    .margin(egui::Margin {
                        left: 4,
                        right: if has_path { 21 } else { 4 },
                        top: 3,
                        bottom: 3,
                    }),
            )
        })
        .on_hover_text(&self.path);
        if ctx.input(|i| i.pointer.any_pressed() || i.key_pressed(Key::Tab)) || has_path {
            self.classic.first_focus = false;
        }
        if self.classic.first_focus {
            r.request_focus();
        }
        let focused = self.classic.first_focus || r.has_focus();
        if !focused || !has_path {
            // The real TextEdit remains responsible for entry, selection,
            // horizontal scrolling and IME. Paint the idle text in ClearType.
            widgets::edit_frame(ui, edit, focused);
            let area = Rect::from_min_max(edit.min + vec2(3., 1.), edit.max - vec2(23., 1.));
            if has_path {
                widgets::text(
                    &ui.painter().with_clip_rect(area.intersect(ui.clip_rect())),
                    pos2(area.left(), edit.center().y),
                    Align2::LEFT_CENTER,
                    &self.path,
                    widgets::controls(ui),
                    TEXT,
                    Color32::WHITE,
                );
            } else if focused {
                let elapsed = ui.input(|input| input.time);
                let start = ui.data_mut(|d| {
                    *d.get_temp_mut_or_insert_with(r.id.with("focus_time"), || elapsed)
                });
                if (elapsed - start) % 1.0 < 0.5 {
                    ui.painter()
                        .rect_filled(rect(area.left(), edit.top() + 4., 1., 15.), 0, TEXT);
                }
                ctx.request_repaint_after(Duration::from_millis(500));
            }
        }
        if r.changed() {
            self.original = None;
            self.options.force_file_type = None;
        }
        if r.lost_focus() && ctx.input(|i| i.key_pressed(Key::Enter)) {
            let path = PathBuf::from(self.path.trim().trim_matches('"'));
            if !path.as_os_str().is_empty() {
                self.open(ctx, path);
            }
        }
        if has_path && !busy {
            let cr = rect(edit.right() - 20., edit.top() + 2., 18., 19.);
            let clear = ui
                .interact(cr, ui.id().with("clear-file"), egui::Sense::click())
                .on_hover_text("Clear");
            let c = cr.center() - vec2(4., 0.);
            ui.painter().circle_filled(
                c,
                7.,
                if clear.hovered() {
                    HIGHLIGHT
                } else {
                    Color32::from_gray(75)
                },
            );
            for dir in [-1., 1.] {
                let d = vec2(3.0, dir * 3.0);
                ui.painter()
                    .line_segment([c - d, c + d], Stroke::new(1.6_f32, Color32::WHITE));
            }
            if clear.clicked() {
                self.path.clear();
                self.original = None;
                self.report = None;
            }
        }
        if self
            .icons
            .button(
                ui,
                rect(name.right() - 80., name.top(), 80., 22.),
                "Open",
                "",
                !busy,
            )
            .on_hover_text("Open file (Ctrl+O)")
            .clicked()
        {
            self.choose(ctx);
        }
        let start = y + 54.;
        let rail = rect(right - 108., start + 3., 108., bottom - start - 3.);
        self.rail(ctx, ui, rail, busy);
        let width = rail.left() - 6. - x;
        let active = self.report.is_some() && !busy;
        let mut top = start;
        inside(
            ui,
            rect(x, start, width, bottom - start),
            "format-panel",
            |ui| {
                if !active {
                    ui.disable();
                }
                self.file_properties(ui, rect(x, top, width, 50.));
                if self.classic.advanced {
                    top += 60.;
                    self.advanced_tools(ctx, ui, rect(x, top, width, 55.));
                    top += 65.;
                    // The format and scan group split the surplus vertical space.
                    let panel_h = advanced_panel_height(bounds.height() + 18.);
                    self.format_panel(ctx, ui, rect(x, top, width, panel_h));
                    top += panel_h + 7.;
                } else {
                    top += 57.;
                }
                self.engine_row(ctx, ui, rect(x, top, width, 50.));
            },
        );
        top += 56.;
        let nfd = self.classic.engine.resolved(self.report.as_deref()) == Engine::Nfd;
        if nfd && let Some(report) = self.report.as_ref() {
            let native = if self.classic.native_label.is_empty() {
                report.selector_label()
            } else {
                &self.classic.native_label
            };
            let mut forced = self.options.force_file_type.as_deref() == Some("Binary");
            combo(
                ui,
                rect(x, top, 120., 23.),
                "nfd-file-type",
                report.selector_label(),
                |ui| {
                    ui.selectable_value(&mut forced, false, native);
                    if native != "Binary" {
                        ui.selectable_value(&mut forced, true, "Binary");
                    }
                },
            );
            let column = ((width - 138.) / 4.).round();
            for (left, key) in [
                (x + 126., "Mode"),
                (x + 132. + column, "Endianness"),
                (x + width - column, "Architecture"),
            ] {
                field(
                    ui,
                    rect(left, top, column, 23.),
                    ribbon_value(report, key, true),
                    false,
                );
            }
            if forced != (self.options.force_file_type.as_deref() == Some("Binary")) && !busy {
                self.options.force_file_type = forced.then(|| "Binary".to_owned());
                self.scan(ctx);
            }
            top += 29.;
        }
        let fh = footer_height(bounds.height() + 18., self.classic.advanced && active, nfd);
        let footer = rect(x, bottom - fh, width, fh);
        let tree = rect(x, top, width, footer.top() - 6. - top);
        self.results(ui, tree);
        if let Some(job) = self.job.as_ref() {
            let elapsed = job.started.elapsed().as_secs_f32();
            let text = if self.classic.stopping {
                "Stopping after the active operation...".to_owned()
            } else {
                format!("{}...   {elapsed:.1} s", job.label)
            };
            let pr = rect(footer.left(), footer.center().y - 10., width - 106., 20.);
            ui.painter().rect(
                pr,
                2,
                Color32::WHITE,
                Stroke::new(1.0_f32, EDGE),
                egui::StrokeKind::Inside,
            );
            let strip = pr.width() * 0.22;
            let offset = (pr.width() - strip) * ((elapsed * 2.7).sin() + 1.) * 0.5;
            ui.painter().rect_filled(
                rect(pr.left() + offset, pr.top() + 1., strip, 18.),
                2,
                Color32::from_rgb(168, 215, 244),
            );
            ui.painter().text(
                pr.center(),
                Align2::CENTER_CENTER,
                text,
                FontId::proportional(12.),
                TEXT,
            );
            if self
                .icons
                .button(
                    ui,
                    rect(footer.right() - 100., footer.top(), 100., footer.height()),
                    "",
                    "Stop",
                    !self.classic.stopping,
                )
                .clicked()
            {
                self.stop_scan();
            }
        } else {
            inside(ui, footer, "footer", |ui| {
                if !active {
                    ui.disable();
                }
                self.scan_controls(ctx, ui, footer);
            });
        }
    }

    fn rail(&mut self, ctx: &egui::Context, ui: &mut Ui, r: Rect, busy: bool) {
        border(ui, Rect::from_min_max(r.min + vec2(1., 0.), r.max));
        let r = r.shrink(3.);
        let x = r.left();
        let w = r.width();
        let mut y = r.top();
        let cr = rect(x, y, w, 19.);
        let response = ui.interact(cr, ui.id().with("advanced-toggle"), egui::Sense::click());
        if response.clicked() {
            self.classic.advanced = !self.classic.advanced;
        }
        response.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::WidgetType::Checkbox,
                ui.is_enabled(),
                self.classic.advanced,
                "Advanced",
            )
        });
        let tick = rect(x, y + 2., 14., 14.);
        let p = ui.painter();
        p.rect(
            tick,
            0,
            Color32::WHITE,
            Stroke::new(
                1.0_f32,
                if response.hovered() || response.has_focus() {
                    HIGHLIGHT
                } else {
                    EDGE
                },
            ),
            egui::StrokeKind::Inside,
        );
        if self.classic.advanced {
            p.add(egui::Shape::line(
                vec![
                    pos2(x + 3., y + 8.),
                    pos2(x + 6., y + 12.),
                    pos2(x + 11., y + 4.),
                ],
                Stroke::new(1.8_f32, TEXT),
            ));
        }
        widgets::text(
            p,
            pos2(x + 19., y + 2.),
            Align2::LEFT_TOP,
            "Advanced",
            widgets::controls(ui),
            TEXT,
            Color32::from_gray(237),
        );
        y += 26.;
        if self.classic.advanced {
            if self
                .icons
                .button(ui, rect(x, y, w, 22.), "Demangle", "Demangle", true)
                .clicked()
            {
                self.show(Dialog::Demangle);
            }
            y += 28.;
        }
        if self
            .icons
            .button(ui, rect(x, y, w, 22.), "", "Update database", !busy)
            .on_hover_text("Update database")
            .clicked()
        {
            self.show(Dialog::Update);
            // Only a deliberate toolbar click can initiate this network check.
            // Download and replacement require a further explicit confirmation.
            self.updater.start(ctx, self.options.db_dir.clone(), true);
        }
        let bottom = r.bottom();
        for (i, (icon, label)) in [
            ("Shortcut", "Shortcuts"),
            ("Option", "Options"),
            ("Info", "About"),
            ("Exit", "Exit"),
        ]
        .into_iter()
        .enumerate()
        {
            let y = bottom - 22. - (3 - i) as f32 * 28.;
            if self
                .icons
                .button(ui, rect(x, y, w, 22.), icon, label, !busy || i != 1)
                .clicked()
            {
                match i {
                    0 => self.show(Dialog::Shortcuts),
                    1 => self.settings = true,
                    2 => self.show(Dialog::About),
                    _ => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                }
            }
        }
    }

    fn file_properties(&mut self, ui: &mut Ui, r: Rect) {
        let x = r.left();
        let y = r.top();
        let report = self.report.as_deref();
        let label = report.map(|r| r.selector_label()).unwrap_or_default();
        let ft = group(ui, rect(x, y, 120., 50.), "File type");
        let mut choice = self.options.force_file_type.clone();
        let native = if self.classic.native_label.is_empty() {
            label
        } else {
            self.classic.native_label.as_str()
        };
        combo(ui, ft, "file-type", label, |ui| {
            if !native.is_empty() {
                if native != "Binary" {
                    ui.selectable_value(&mut choice, Some("Binary".to_owned()), "Binary");
                }
                if matches!(native, "PE32" | "PE64" | "LE" | "LX" | "NE") {
                    ui.selectable_value(&mut choice, Some("MSDOS".to_owned()), "MSDOS");
                }
                ui.selectable_value(&mut choice, None, native);
            }
        });
        if choice != self.options.force_file_type {
            self.options.force_file_type = choice;
            self.scan(ui.ctx());
            return;
        }
        let data = report.map(|r| &r.value).unwrap_or(&Value::Null);
        let size = report.map(|r| model::size(r.stamp.len)).unwrap_or_default();
        field(
            ui,
            group(ui, rect(x + 126., y, 130., 50.), "File size"),
            &size,
            false,
        );
        if self.classic.advanced {
            let family = data["format"]["format"].as_str().unwrap_or_default();
            let ribbon = report.map(|r| &r.ribbon);
            let bits = data["format"]["bitness"].as_u64().unwrap_or(0);
            let base_value = data["pe_metadata"]["image_base"]
                .as_u64()
                .or_else(|| ribbon.and_then(|m| m.base));
            let entry_value = data["format"]["entry_address"]
                .as_u64()
                .or_else(|| ribbon.and_then(|m| m.entry))
                .or_else(|| data["pe_metadata"]["image_base"].as_u64());
            let number = |n: u64| {
                if bits == 64 {
                    format!("{n:016x}")
                } else {
                    format!("{:08x}", n as u32)
                }
            };
            let (base_text, entry_text, bold_base, bold_entry) = match family {
                "" => (String::new(), String::new(), false, false),
                "MSDOS" => {
                    let linear = entry_value.unwrap_or(0);
                    (
                        "1000:0000".into(),
                        format!("{:04x}:{:04x}", 0x1000 + (linear >> 4), linear & 15),
                        true,
                        true,
                    )
                }
                "MACH" => {
                    let n = base_value.unwrap_or(0);
                    let entry = entry_value.unwrap_or(u64::MAX);
                    (number(n), number(entry), n != 0, entry != 0)
                }
                "DEX" => (
                    "ffffffff".into(),
                    format!("{:04x}", entry_value.unwrap_or(0) as u16),
                    true,
                    entry_value.is_some_and(|n| n != 0),
                ),
                "PE" | "ELF" | "NE" | "LE" => {
                    let n = base_value.unwrap_or(0);
                    let entry = entry_value.unwrap_or(0);
                    (number(n), number(entry), n != 0, entry != 0)
                }
                _ if data["archive"].is_object() => ("ffff".into(), "00000000".into(), true, false),
                _ => ("0000".into(), "00000000".into(), false, false),
            };
            let entry_width = (r.width() - 420.).clamp(150., 180.);
            let base_width = (r.width() - entry_width - 284.).clamp(100., 140.);
            let entry = group(
                ui,
                rect(r.right() - entry_width, y, entry_width, 50.),
                "Entry point",
            );
            let base = group(
                ui,
                rect(
                    r.right() - entry_width - base_width - 6.,
                    y,
                    base_width,
                    50.,
                ),
                "Base address",
            );
            field(ui, base, &base_text, bold_base);
            field(
                ui,
                rect(entry.left(), entry.top(), entry.width() - 28., 23.),
                &entry_text,
                bold_entry,
            );
            if self
                .icons
                .button(
                    ui,
                    rect(entry.right() - 22., entry.top(), 22., 22.),
                    "Entry",
                    "",
                    report.is_some(),
                )
                .on_hover_text("Entry point")
                .clicked()
            {
                self.show(Dialog::Tab(if family == "DEX" {
                    Tab::Hex
                } else {
                    Tab::Disassembly
                }));
            }
        }
    }

    fn engine_row(&mut self, ctx: &egui::Context, ui: &mut Ui, r: Rect) {
        let w = (r.width() - 24. - 410.).max(156.);
        let scan = group(ui, rect(r.left(), r.top(), w, 50.), "Scan");
        let mut picked = self.classic.engine;
        combo(ui, scan, "scan-engine", picked.label(), |ui| {
            ui.set_min_width(175.);
            for engine in [Engine::Automatic, Engine::Die, Engine::Nfd, Engine::Yara] {
                ui.selectable_value(&mut picked, engine, engine.label());
            }
        });
        let remaining = r.width() - w - 24.;
        let mut x = r.left() + w + 6.;
        for (key, fraction) in [
            ("Endianness", 80.),
            ("Mode", 90.),
            ("Architecture", 120.),
            ("Type", 120.),
        ] {
            let width = remaining * fraction / 410.;
            let s = self
                .report
                .as_ref()
                .map(|p| ribbon_value(p, key, false))
                .unwrap_or_default();
            let val = group(ui, rect(x, r.top(), width, 50.), key);
            field(ui, val, s, false);
            x += width + 6.;
        }
        if picked != self.classic.engine {
            self.set_engine(ctx, picked);
        }
    }

    fn scan_controls(&mut self, ctx: &egui::Context, ui: &mut Ui, r: Rect) {
        let x = r.left();
        let y = r.top();
        let second = r.bottom() - if r.height() < 60. { 23. } else { 27. };
        let scan = rect(r.right() - 100., r.top(), 100., r.height());
        let w = (r.width() - 86. - 106. - 18.).min(600.) / 4.;
        let right = scan.left() - 6.;
        let engine = self.classic.engine.resolved(self.report.as_deref());
        let die = engine == Engine::Die;
        if die {
            if self
                .icons
                .button(ui, rect(x, y, 80., 23.), "", "Signatures", true)
                .clicked()
            {
                self.classic.catalog.query.clear();
                self.show(Dialog::Signatures);
            }
            let sig = &mut self.options.signature_options;
            let select = |idx: f32| rect(x + 86. + idx * (w + 6.), y, w, 23.);
            combo(ui, select(0.), "flags", "Flags", |ui| {
                ui.checkbox(&mut sig.deep, "Deep scan");
                ui.checkbox(&mut sig.heuristic, "Heuristic scan");
                ui.checkbox(&mut self.options.all_types, "All types");
                ui.checkbox(&mut sig.recursive, "Recursive scan");
                ui.checkbox(&mut sig.verbose, "Verbose");
                ui.checkbox(&mut sig.overlay, "Overlay scan");
                ui.checkbox(&mut sig.resources, "Resource scan");
                ui.checkbox(&mut sig.archives, "Archive scan");
                ui.checkbox(&mut sig.first_wrapper, "First Wrapper Only");
            });
            combo(ui, select(1.), "database", "Database", |ui| {
                ui.add_enabled(false, egui::Checkbox::new(&mut true, "Main"));
                let mut selected = self.options.custom_db.is_some();
                if ui.checkbox(&mut selected, "Custom").changed() {
                    if selected {
                        if self.classic.custom_path.is_none() {
                            self.classic.custom_path = rfd::FileDialog::new()
                                .set_title("Select trusted custom database")
                                .pick_folder();
                        }
                        self.options.custom_db = self.classic.custom_path.clone();
                    } else {
                        self.options.custom_db = None;
                    }
                }
            });
            for (i, (label, selected)) in [
                ("Include tags", &mut sig.include_tags),
                ("Exclude tags", &mut sig.exclude_tags),
            ]
            .into_iter()
            .enumerate()
            {
                combo(ui, select(2. + i as f32), label, label, |ui| {
                    if self.classic.catalog.tags.is_empty() {
                        ui.label("No signature tags");
                    }
                    for tag in &self.classic.catalog.tags {
                        let mut flag = selected.contains(tag);
                        if ui.checkbox(&mut flag, tag).changed() {
                            if flag {
                                selected.push(tag.clone());
                            } else {
                                selected.retain(|t| t != tag);
                            }
                        }
                    }
                });
            }
            if self
                .icons
                .button(ui, rect(x, second, 80., 23.), "", "Directory", true)
                .clicked()
            {
                self.show(Dialog::Directory);
            }
            let has_log = self.report.is_some();
            if self
                .icons
                .button(ui, rect(x + 86., second, 80., 23.), "", "Log", has_log)
                .clicked()
            {
                self.show(Dialog::Tab(Tab::Diagnostics));
            }
        } else if engine == Engine::Nfd {
            let sig = &mut self.options.signature_options;
            combo(ui, rect(x, y, 150., 23.), "flags", "Flags", |ui| {
                ui.checkbox(&mut sig.recursive, "Recursive scan");
                ui.checkbox(&mut sig.deep, "Deep scan");
                ui.checkbox(&mut sig.heuristic, "Heuristic scan");
                ui.checkbox(&mut sig.verbose, "Verbose");
                ui.checkbox(&mut self.options.all_types, "All types");
            });
            if self
                .icons
                .button(ui, rect(x, second, 80., 23.), "", "Directory", true)
                .clicked()
            {
                self.show(Dialog::Directory);
            }
            if self
                .icons
                .button(ui, rect(x + 86., second, 80., 23.), "", "Collection", true)
                .clicked()
            {
                self.show(Dialog::Collection);
            }
            self.icons
                .button(ui, rect(x + 172., second, 80., 23.), "", "Log", false);
        } else {
            if self
                .icons
                .button(ui, rect(x, y, 80., 23.), "", "Info", true)
                .clicked()
            {
                self.show(Dialog::Tab(self.classic.engine.results()));
            }
            if self
                .icons
                .button(ui, rect(x + 86., y, 80., 23.), "", "Rules", true)
                .clicked()
            {
                if engine == Engine::Yara {
                    if let Err(err) = dialogs::original_dialogs::open_rules(&self.options.yara_dir)
                    {
                        self.fail(err);
                    }
                } else {
                    self.classic.catalog.query.clear();
                    self.show(Dialog::Signatures);
                }
            }
        }
        let unit = if engine == Engine::Nfd { "msec" } else { "ms" };
        let elapsed = self.report.as_ref().map_or(0, |r| r.elapsed.as_millis());
        let ms = format!("{elapsed} {unit}");
        if self
            .icons
            .button(ui, rect(right - 119., second, 23., 23.), "", ">", true)
            .on_hover_text("Extra information")
            .clicked()
        {
            self.show(Dialog::Report);
        }
        if die {
            if self
                .icons
                .button(
                    ui,
                    rect(right - 90., y + 29., 90., r.height() - 29.),
                    "",
                    &ms,
                    self.report.is_some(),
                )
                .on_hover_text("Scan timings")
                .clicked()
            {
                self.show(Dialog::Timing);
            }
        } else {
            field(ui, rect(right - 90., second, 90., 23.), &ms, false);
        }
        if self
            .icons
            .button(ui, scan, "", "Scan", true)
            .on_hover_text("Scan (F5)")
            .clicked()
        {
            self.scan(ctx);
        }
    }
}

#[cfg(test)]
mod fusion_layout_tests {
    use super::*;
    #[test]
    fn native_resize_constraints() {
        for (height, panel, footer) in [
            (500., 84., 52.),
            (575., 84., 52.),
            (590., 91., 52.),
            (600., 96., 52.),
            (610., 101., 52.),
            (614., 103., 53.),
            (615., 104., 53.),
            (620., 106., 56.),
            (625., 109., 58.),
            (640., 116., 60.),
            (660., 126., 60.),
            (680., 141., 60.),
            (700., 146., 60.),
            (720., 146., 60.),
            (900., 146., 60.),
        ] {
            assert_eq!(advanced_panel_height(height), panel);
            assert_eq!(footer_height(height, true, false), footer);
            assert_eq!(footer_height(height, false, false), 60.);
        }
    }
}
