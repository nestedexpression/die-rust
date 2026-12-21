//! Native secondary windows. Remote services are deliberately not contacted.
use super::*;
use egui::ScrollArea;

#[path = "original_dialogs.rs"]
pub(super) mod original_dialogs;
pub(super) use original_dialogs::OriginalDialogs;

pub(super) fn is_format_dialog(dialog: Dialog) -> bool {
    matches!(
        dialog,
        Dialog::Info
            | Dialog::Tab(
                Tab::Hashes
                    | Tab::Yara
                    | Tab::Entropy
                    | Tab::Hex
                    | Tab::Histogram
                    | Tab::Strings
                    | Tab::Disassembly
                    | Tab::Sections
                    | Tab::Imports
                    | Tab::Archive
                    | Tab::Signatures
                    | Tab::Overview
            )
            | Dialog::MemoryMap
            | Dialog::Metadata(_)
            | Dialog::Structure(_)
    )
}
pub(super) fn preferred_size(dialog: Dialog) -> egui::Vec2 {
    if is_format_dialog(dialog) {
        return vec2(1348., 485.);
    }
    let (width, height) = match dialog {
        Dialog::About => (554., 350.),
        Dialog::Shortcuts => (600., 340.),
        Dialog::Demangle => (477., 284.),
        Dialog::Update => (550., 285.),
        Dialog::Mime => (445., 160.),
        Dialog::Timing => (510., 210.),
        Dialog::ArchiveUnpack => (492., 227.),
        Dialog::ArchiveManifest | Dialog::ArchiveAndroidManifest => (690., 400.),
        Dialog::Collection => (683., 426.),
        Dialog::Signatures => (1001., 509.),
        Dialog::Tab(Tab::Diagnostics) => (542., 351.),
        Dialog::Tab(Tab::Hashes | Tab::Entropy) => (763., 599.),
        Dialog::Tab(Tab::Hex) => (968., 446.),
        _ => (880., 590.),
    };
    vec2(width, height)
}

/// Keep one body for native child viewports and on-screen fallback windows.
/// Child windows already have a title bar; do not draw a second one.
fn dialog_shell(
    ctx: &egui::Context,
    label: &str,
    size: egui::Vec2,
    open: &mut bool,
    draw: impl FnOnce(&mut Ui),
) {
    if ctx.viewport_id() != egui::ViewportId::ROOT {
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(widgets::WINDOW).inner_margin(11))
            .show(ctx, draw);
    } else {
        let available = (ctx.screen_rect().size() - vec2(34., 60.)).max(vec2(180., 128.));
        let size = size.min(available);
        egui::Window::new(label)
            .id(egui::Id::new(("inspect-window", label)))
            .open(open)
            .collapsible(false)
            .max_size(available)
            .default_size(size)
            .default_pos(egui::pos2(
                (available.x - size.x) * 0.5 + 7.,
                (available.y - size.y) * 0.5 + 7.,
            ))
            .show(ctx, draw);
    }
}

pub(super) fn title(dialog: Dialog) -> &'static str {
    match dialog {
        Dialog::Tab(Tab::Hashes) => "Hash",
        Dialog::Tab(Tab::Yara) => "Yara",
        Dialog::Tab(Tab::Histogram) => "Visualization",
        Dialog::Tab(Tab::Disassembly) => "Disasm",
        Dialog::Tab(Tab::Diagnostics) => "Log",
        Dialog::Tab(Tab::Hex) => "Hex",
        Dialog::Tab(Tab::Imports) => "Import",
        Dialog::Tab(tab) => tab.label(),
        Dialog::About => "About",
        Dialog::Info => "File info",

        Dialog::Shortcuts => "Shortcuts",
        Dialog::Demangle => "Demangle",
        Dialog::Update => "Update database",
        Dialog::Mime => "MIME",
        Dialog::Timing => "Signature timings",
        Dialog::Directory => "Directory scan",
        Dialog::Collection => "Collection",
        Dialog::ArchiveUnpack => "Unpack",
        Dialog::ArchiveManifest => "Manifest",
        Dialog::ArchiveAndroidManifest => "Android manifest",
        Dialog::Signatures => "Signatures",
        Dialog::Metadata(key) => key,
        Dialog::Structure(_) => "Sections",
        Dialog::Report => "Extra information",
        Dialog::MemoryMap => "Memory map",
        Dialog::Details => "Information",
    }
}

pub(super) fn demangle(text: &str, mode: usize) -> String {
    let s = text.trim();
    if s.is_empty() {
        return String::new();
    }
    if s.len() > 4096 {
        return "Name exceeds 4,096 bytes".into();
    }
    if mode != 1 {
        if let Ok(name) = rustc_demangle::try_demangle(s) {
            return format!("{name:#}");
        }
    }
    if mode != 2 {
        if let Ok(sym) = cpp_demangle::Symbol::new(s.as_bytes()) {
            if let Ok(name) = sym.demangle() {
                return name;
            }
        }
    }
    if s.starts_with('?') {
        "Microsoft C++ name (unsupported)".into()
    } else {
        "Unrecognized symbol".into()
    }
}

impl Inspector {
    pub(super) fn settings_window(&mut self, ctx: &egui::Context) {
        self.options_body(ctx);
    }
    pub(super) fn dialog_window(&mut self, ctx: &egui::Context, dialog: Dialog) {
        if is_format_dialog(dialog) {
            self.format_window(ctx, dialog);
            return;
        }
        let mut open = true;
        let mut close = false;
        let mut action = None;
        let mut chosen = None;
        let size = preferred_size(dialog);
        dialog_shell(ctx, title(dialog), size, &mut open, |ui| {
            if dialog == Dialog::Collection {
                close = self.classic.collection.draw(ui, &self.options);
                return;
            }
            let h = (ui.available_height() - 34.).max(70.);
            ui.set_min_width(size.x.min(350.));
            ui.allocate_ui(vec2(ui.available_width(), h), |ui| match dialog {
                Dialog::ArchiveManifest | Dialog::ArchiveAndroidManifest => {
                    if let Some(report) = self.report.as_deref() {
                        self.archive_export.manifest(
                            ui,
                            report,
                            dialog == Dialog::ArchiveAndroidManifest,
                        );
                    }
                }
                Dialog::ArchiveUnpack => {
                    if let Some(report) = self.report.as_deref() {
                        self.archive_export.show(ui, report);
                    }
                }
                Dialog::About => {
                    ui.horizontal_top(|ui| {
                        let art = self.icons.image("about");
                        let factor = (h / 324.).min(1.);
                        ui.image((art.id(), vec2(240. * factor, 324. * factor)));
                        ui.vertical(|ui| {
                            ui.heading("BinaryFacet v0.1.0");
                            ui.label("Rust port of Detect It Easy");
                            ui.label("Copyright (c) 2012-2026 hors");
                            ui.separator();
                            ScrollArea::vertical()
                                .max_height((h - 80.).max(60.))
                                .show(ui, |ui| {
                                    ui.add(
                                        egui::Label::new(include_str!("icons/LICENSE.txt"))
                                            .wrap()
                                            .selectable(true),
                                    );
                                });
                        });
                    });
                }
                Dialog::Shortcuts => {
                    ui.horizontal(|ui| {
                        ui.label("Filter");
                        ui.text_edit_singleline(&mut self.classic.shortcut_filter);
                        if ui.button("Clear").clicked() {
                            self.classic.shortcut_filter.clear();
                        }
                    });
                    let needle = self.classic.shortcut_filter.trim().to_ascii_lowercase();
                    egui::Grid::new("shortcuts")
                        .num_columns(2)
                        .striped(true)
                        .min_col_width(205.)
                        .show(ui, |ui| {
                            ui.strong("Action");
                            ui.strong("Shortcut");
                            ui.end_row();
                            for (label, key) in [
                                ("Open file", "Ctrl+O"),
                                ("Exit", "Ctrl+Q"),
                                ("Full screen", "F11"),
                                ("Scan", "F5"),
                                ("Search", "Ctrl+F"),
                                ("Save JSON", "Ctrl+S"),
                                ("Close / Stop", "Esc"),
                            ] {
                                if format!("{label} {key}")
                                    .to_ascii_lowercase()
                                    .contains(&needle)
                                {
                                    ui.label(label);
                                    ui.label(key);
                                    ui.end_row();
                                }
                            }
                        });
                }
                Dialog::Demangle => {
                    let names = ["Automatic", "Itanium C++", "Rust"];
                    ui.horizontal(|ui| {
                        ui.label("Mode");
                        egui::ComboBox::from_id_salt("symbol-mode")
                            .selected_text(names[self.classic.demangle_mode])
                            .width(175.)
                            .show_ui(ui, |ui| {
                                for (i, name) in names.into_iter().enumerate() {
                                    ui.selectable_value(&mut self.classic.demangle_mode, i, name);
                                }
                            });
                    });
                    let edit_height = ((h - 62.) / 2.).max(45.);
                    ui.add_sized(
                        [ui.available_width(), edit_height],
                        egui::TextEdit::multiline(&mut self.classic.demangle_input)
                            .font(egui::TextStyle::Monospace)
                            .char_limit(16 * 1024),
                    );
                    ui.label(names[self.classic.demangle_mode]);
                    let result = self
                        .classic
                        .demangle_input
                        .lines()
                        .take(256)
                        .map(|s| demangle(s, self.classic.demangle_mode))
                        .collect::<Vec<_>>()
                        .join("\n");
                    ui.add_sized(
                        [ui.available_width(), edit_height],
                        egui::TextEdit::multiline(&mut result.as_str())
                            .font(egui::TextStyle::Monospace),
                    );
                }
                Dialog::Update => self.update_dialog_ui(ctx, ui, &mut close),
                Dialog::Directory => {
                    chosen = self.classic.batch.draw(ui, &mut self.options);
                }
                Dialog::Signatures => self.classic.catalog.draw_with_file(
                    ui,
                    self.report.as_deref(),
                    self.classic.preferences.save_backup,
                    #[cfg(any(debug_assertions, feature = "gui-capture"))]
                    &mut self.capture,
                ),
                Dialog::Metadata("VirusTotal") => self.virus_total_ui(ui),
                Dialog::Tab(tab @ (Tab::Yara | Tab::Hashes | Tab::Entropy)) => {
                    if let Some(report) = self.report.as_deref() {
                        action =
                            self.classic
                                .original
                                .draw(ui, tab, report, &self.options, &self.icons);
                    }
                }
                Dialog::Tab(Tab::Strings) => {
                    if let Some(report) = self.report.as_deref() {
                        action = self.classic.strings.draw(ui, report, &self.icons);
                    }
                }
                _ => {
                    let Some(r) = self.report.as_deref() else {
                        ui.spinner();
                        return;
                    };
                    if matches!(dialog, Dialog::Tab(_) | Dialog::Report) {
                        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::F)) {
                            self.view.start_find();
                        }
                        if dialog == Dialog::Report {
                            ui.horizontal_top(|ui| {
                                ui.allocate_ui(vec2(143., h), |ui| self.view.navigation(ui, r));
                                ui.separator();
                                ui.allocate_ui(vec2(ui.available_width(), h), |ui| {
                                    action = self.view.content(ui, r, self.job.is_some())
                                });
                            });
                        } else {
                            action = self.view.content(ui, r, self.job.is_some());
                        }
                    } else {
                        ScrollArea::both()
                            .auto_shrink([false, false])
                            .max_height(h)
                            .show(ui, |ui| {
                                action = report_detail(ui, r, dialog);
                            });
                    }
                }
            });
            ui.separator();
            ui.horizontal(|ui| {
                if matches!(
                    dialog,
                    Dialog::Report | Dialog::Tab(Tab::Json) | Dialog::Info
                ) {
                    if ui.button("Save JSON").clicked() {
                        self.save();
                    }
                    if ui.button("Copy JSON").clicked() {
                        if let Some(report) = &self.report {
                            match report.json() {
                                Ok(s) => ctx.copy_text(s),
                                Err(e) => self.fail(e),
                            }
                        }
                    }
                }
                if self.job.is_some() {
                    ui.spinner();
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    close |= ui
                        .add_sized(
                            [78., 23.],
                            egui::Button::new(if dialog == Dialog::Directory {
                                "OK"
                            } else {
                                "Close"
                            }),
                        )
                        .clicked();
                });
            });
        });
        if !open || close {
            if dialog == Dialog::Directory {
                self.classic.batch.stop();
            } else if dialog == Dialog::Collection {
                self.classic.collection.stop();
            } else if dialog == Dialog::Signatures {
                self.classic.catalog.cancel_debug();
            }
            self.classic.dialog = None;
        }
        if let Some(path) = chosen {
            self.open(ctx, path);
        }
        if let Some(action) = action {
            self.action(ctx, action);
        }
    }
}

fn report_detail(ui: &mut Ui, r: &Report, dialog: Dialog) -> Option<Action> {
    let data = &r.value;
    let pe = &data["pe_metadata"];
    let mut action = None;
    match dialog {
        Dialog::Info | Dialog::Mime => {
            egui::Grid::new("file-info")
                .striped(true)
                .min_col_width(118.)
                .show(ui, |ui| {
                    if let Some(fields) = data["info"].as_object() {
                        for (name, value) in fields {
                            if dialog == Dialog::Mime
                                && !matches!(name.as_str(), "MIME" | "File type" | "Extension")
                            {
                                continue;
                            }
                            ui.label(name);
                            ui.add(egui::Label::new(string(value)).selectable(true).extend());
                            ui.end_row();
                        }
                    }
                });
            if dialog == Dialog::Mime && data["info"]["MIME"].is_null() {
                ui.label("No MIME type was identified.");
            }
        }
        Dialog::Timing => {
            if let Some(detail) = &r.profile {
                ui.monospace(detail);
            }
            let elapsed = format!("{} ms", r.elapsed.as_millis());
            ui.label(format!("Total scan time: {elapsed}"));
            let count = &data["signature_diagnostics"];
            if count.is_object() {
                ui.label(format!(
                    "Signatures: {} attempted, {} succeeded",
                    count["attempted"], count["succeeded"]
                ));
            }
            ui.label("Per-signature timings were not recorded by this scanner.");
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(elapsed);
            }
        }
        Dialog::MemoryMap | Dialog::Metadata("Extractor") => {
            let rows = items(&data["format"]["sections"]);
            egui::Grid::new("memory-map").striped(true).show(ui, |ui| {
                for label in ["Name", "Offset", "Address", "Size", ""] {
                    ui.strong(label);
                }
                ui.end_row();
                for s in rows {
                    ui.label(string(&s["name"]));
                    ui.monospace(model::addr(&s["offset"]));
                    ui.monospace(model::addr(&s["address"]));
                    ui.monospace(string(&s["size"]));
                    if let Some(n) = s["offset"].as_u64() {
                        if ui
                            .add_enabled(n < r.stamp.len, egui::Button::new("Hex"))
                            .clicked()
                        {
                            action = Some(Action::OpenHex(n));
                        }
                    } else {
                        ui.label("");
                    }
                    ui.end_row();
                }
            });
            if rows.is_empty() {
                ui.label(format!("{} bytes", r.stamp.len));
            }
            if dialog == Dialog::Metadata("Extractor") {
                for row in items(&data["archive"]["entries"]) {
                    let name = string(&row["name"]);
                    ui.horizontal(|ui| {
                        ui.label(name);
                        if let Some(offset) = row["offset"].as_u64() {
                            if ui.button("Hex").clicked() {
                                action = Some(Action::OpenHex(offset));
                            }
                        }
                    });
                }
            }
        }
        Dialog::Metadata(key) => {
            let value = match key {
                "PE" => pe,
                "Section headers" => {
                    if pe["section_headers"].is_null() {
                        &data["format"]["sections"]
                    } else {
                        &pe["section_headers"]
                    }
                }
                "Export" => &pe["exports"],
                "Overlay" => &pe["overlay"],
                "TLS" => &pe["tls"],
                ".NET" => &pe["clr"],
                "Resources" => items(&pe["directories"])
                    .iter()
                    .find(|r| r["index"] == 2)
                    .unwrap_or(&Value::Null),
                "Version" => &pe["version"],
                "Manifest" => &pe["manifest"],
                _ => data,
            };
            if let Some(offset) = value["offset"].as_u64() {
                if ui.button("Hex").clicked() {
                    action = Some(Action::OpenHex(offset));
                }
            }
            if let Some(object) = value.as_object() {
                egui::Grid::new("structure-summary")
                    .num_columns(2)
                    .striped(true)
                    .show(ui, |ui| {
                        for (name, val) in object {
                            if val.is_array() || val.is_object() {
                                continue;
                            }
                            ui.label(name.replace('_', " "));
                            ui.monospace(string(val));
                            ui.end_row();
                        }
                    });
            }
            if let Some(rows) = value.as_array() {
                for row in rows.iter().take(4096) {
                    ui.monospace(string(row));
                }
                if rows.len() > 4096 {
                    ui.label("Additional rows available in JSON export.");
                }
            } else if value.is_string() {
                ui.monospace(string(value));
            }
            if let Some(fields) = value.as_object() {
                for (key, section) in fields.iter().filter(|(_, v)| v.is_object() || v.is_array()) {
                    ui.collapsing(key, |ui| {
                        if let Some(rows) = section.as_array() {
                            for row in rows.iter().take(1024) {
                                ui.monospace(string(row));
                            }
                        } else {
                            ui.monospace(string(section));
                        }
                    });
                }
            }
        }
        _ => {}
    }
    action
}
