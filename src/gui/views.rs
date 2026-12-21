//! Report views. All table rows are virtualized and large views are paged.
use super::model::{self, HexPage, PAGE, Report, addr, items, joined, matches, size, string};
use eframe::egui::{self, Color32, RichText, ScrollArea, Sense, Stroke, Ui, pos2, vec2};
use serde_json::Value;

pub const PANEL: Color32 = Color32::from_gray(248);
pub const EDGE: Color32 = Color32::from_gray(195);
pub const TEXT: Color32 = Color32::from_gray(30);
pub const SOFT: Color32 = Color32::from_gray(89);
pub const MINT: Color32 = Color32::from_rgb(0, 84, 155);
pub const BLUE: Color32 = Color32::from_rgb(48, 110, 183);
pub const AMBER: Color32 = Color32::from_rgb(172, 77, 5);

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tab {
    #[default]
    Overview,
    Signatures,
    Yara,
    Peid,
    Sections,
    Imports,
    Disassembly,
    Archive,
    Histogram,
    Strings,
    Hex,
    Entropy,
    Hashes,
    Diagnostics,
    Json,
}

impl Tab {
    pub fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Signatures => "DiE signatures",
            Self::Yara => "YARA",
            Self::Peid => "PEiD",
            Self::Sections => "Sections",
            Self::Imports => "Imports",
            Self::Disassembly => "Disassembly",
            Self::Archive => "Archive",
            Self::Histogram => "Byte histogram",
            Self::Strings => "Strings",
            Self::Hex => "Hex viewer",
            Self::Entropy => "Entropy",
            Self::Hashes => "Hashes",
            Self::Diagnostics => "Diagnostics",
            Self::Json => "JSON report",
        }
    }

    fn rows(self, value: &Value) -> &[Value] {
        match self {
            Self::Signatures => matches(&value["signatures"]),
            Self::Yara => matches(&value["yara"]),
            Self::Peid => matches(&value["peid"]),
            Self::Sections => items(&value["format"]["sections"]),
            Self::Imports if !items(&value["pe_metadata"]["imports"]).is_empty() => {
                items(&value["pe_metadata"]["imports"])
            }
            Self::Imports => items(&value["format"]["imports"]),
            Self::Archive => items(&value["archive"]["entries"]),
            Self::Disassembly => items(&value["disassembly"]),
            Self::Strings => items(&value["analysis"]["strings"]),
            Self::Diagnostics => items(&value["signature_diagnostics"]["failures"]),
            _ => &[],
        }
    }
}

pub enum Action {
    OpenHex(u64),
    Search { needle: Vec<u8>, start: u64 },
    Error(String),
}

#[derive(Default)]
pub struct Views {
    pub tab: Tab,
    search: String,
    filtered: Option<Vec<usize>>,
    pub hex: Option<HexPage>,
    pub offset: String,
    needle: String,
    as_hex: bool,
    matched: Option<u64>,
    pub scroll_hex: bool,
    raw: Vec<String>,
    focus_find: bool,
    selected: Option<usize>,
    generation: u64,
}

pub fn caption(ui: &mut Ui, title: &str) {
    ui.label(RichText::new(title).color(SOFT).size(12.0).strong());
}

pub fn card() -> egui::Frame {
    egui::Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0_f32, EDGE))
        .corner_radius(3)
        .inner_margin(8)
}

pub fn small_copy(ui: &mut Ui, text: &str) {
    if ui.small_button("Copy").clicked() {
        ui.ctx().copy_text(text.to_owned());
    }
}

fn details(ui: &mut Ui, label: &str, value: &str) {
    ui.colored_label(SOFT, label);
    ui.add(
        egui::Label::new(RichText::new(value).monospace().color(TEXT))
            .selectable(true)
            .wrap(),
    );
    ui.end_row();
}

fn field(row: &Value, key: &str) -> String {
    if row[key].is_null() {
        "—".into()
    } else {
        string(&row[key])
    }
}

fn status(report: &Report, tab: Tab) -> Option<&'static str> {
    match tab {
        Tab::Signatures if !report.flags.signatures => {
            Some("DiE signatures were switched off for this scan.")
        }
        Tab::Yara if !report.flags.yara => Some("YARA was switched off for this scan."),
        Tab::Peid if !report.flags.peid => Some("PEiD was switched off for this scan."),
        Tab::Peid if report.value["format"]["format"] != "PE" => {
            Some("PEiD applies only to PE files.")
        }
        Tab::Disassembly if report.flags.disassembly_limit == 0 => {
            Some("Enable disassembly and rescan to decode an x86 entry point.")
        }
        Tab::Strings | Tab::Hashes | Tab::Entropy | Tab::Histogram if !report.flags.analysis => {
            Some("Enable analysis and rescan to see this view.")
        }
        _ => None,
    }
}

fn row_text(tab: Tab, row: &Value) -> String {
    match tab {
        Tab::Signatures => joined(&[&row["kind"], &row["name"], &row["version"], &row["options"]]),
        Tab::Yara => {
            let tags = items(&row["tags"])
                .iter()
                .map(string)
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "{}   {}   {}",
                field(row, "id"),
                field(row, "namespace"),
                tags
            )
        }
        Tab::Imports if row.is_object() => format!(
            "{}      {} symbols{}",
            field(row, "library"),
            items(&row["symbols"]).len(),
            if row["delayed"] == true {
                "   (delayed)"
            } else {
                ""
            }
        ),
        Tab::Peid => {
            if row["name"].is_string() {
                field(row, "name")
            } else {
                string(row)
            }
        }
        Tab::Archive => format!(
            "{:<35} {:>12}   {:>12}   {}{}",
            field(row, "name"),
            size(row["compressed_size"].as_u64().unwrap_or_default()),
            size(row["uncompressed_size"].as_u64().unwrap_or_default()),
            field(row, "method"),
            if row["encrypted"] == true {
                "   encrypted"
            } else {
                ""
            }
        ),
        Tab::Disassembly => format!(
            "{:>12}   {:<24}  {}",
            addr(&row["address"]),
            field(row, "bytes"),
            field(row, "text")
        ),
        Tab::Sections => format!(
            "{:<19}  {:>14}   {:>14}   {:>12}",
            field(row, "name"),
            addr(&row["offset"]),
            addr(&row["address"]),
            size(row["size"].as_u64().unwrap_or_default())
        ),
        Tab::Strings => format!(
            "{:>12}   {:>9}   {:>7}   {}{}",
            addr(&row["offset"]),
            field(row, "encoding"),
            field(row, "size"),
            field(row, "text"),
            if row["truncated"] == true { "…" } else { "" }
        ),
        Tab::Diagnostics => joined(&[&row["rule"], &row["error"]]),
        _ => string(row),
    }
    .replace(['\n', '\r', '\t'], " ")
}

impl Views {
    pub fn set_tab(&mut self, tab: Tab) {
        if self.tab != tab {
            self.tab = tab;
            self.search.clear();
            self.selected = None;
            self.filtered = None;
            self.generation = self.generation.wrapping_add(1);
        }
    }

    pub fn start_find(&mut self) {
        if matches!(
            self.tab,
            Tab::Overview | Tab::Entropy | Tab::Hashes | Tab::Histogram | Tab::Json
        ) {
            self.set_tab(Tab::Strings);
        }
        self.focus_find = true;
    }

    pub fn show_page(&mut self, page: HexPage, found: bool) {
        self.set_tab(Tab::Hex);
        self.offset = format!("0x{:X}", page.selected);
        self.matched = found.then_some(page.selected);
        self.hex = Some(page);
        self.scroll_hex = true;
    }

    pub fn navigation(&mut self, ui: &mut Ui, report: &Report) {
        ScrollArea::vertical().id_salt("left-nav").show(ui, |ui| {
            let value = &report.value;
            for (group, tabs) in [
                (
                    "RESULTS",
                    &[Tab::Overview, Tab::Signatures, Tab::Yara, Tab::Peid][..],
                ),
                (
                    "STRUCTURE",
                    &[
                        Tab::Sections,
                        Tab::Imports,
                        Tab::Disassembly,
                        Tab::Archive,
                        Tab::Hex,
                        Tab::Strings,
                    ],
                ),
                (
                    "ANALYSIS",
                    &[
                        Tab::Entropy,
                        Tab::Histogram,
                        Tab::Hashes,
                        Tab::Diagnostics,
                        Tab::Json,
                    ],
                ),
            ] {
                caption(ui, group);
                ui.add_space(3.0);
                for &tab in tabs {
                    let mut count = tab.rows(value).len();
                    if tab == Tab::Diagnostics {
                        count += items(&value["warnings"]).len();
                    }
                    let width = ui.available_width();
                    let active = tab == self.tab;
                    let response = ui.add_sized(
                        [width, 29.0],
                        egui::Button::new("")
                            .fill(if active {
                                Color32::from_rgb(209, 229, 248)
                            } else {
                                Color32::TRANSPARENT
                            })
                            .corner_radius(5),
                    );
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(
                            egui::WidgetType::Button,
                            true,
                            active,
                            tab.label(),
                        )
                    });
                    let rect = response.rect;
                    let color = if active {
                        MINT
                    } else if response.hovered() {
                        Color32::WHITE
                    } else {
                        TEXT
                    };
                    let pos = pos2(rect.left() + 8.0, rect.center().y);
                    ui.painter().text(
                        pos,
                        egui::Align2::LEFT_CENTER,
                        tab.label(),
                        egui::FontId::proportional(14.0),
                        color,
                    );
                    if count > 0 {
                        ui.painter().text(
                            pos2(rect.right() - 8., rect.center().y),
                            egui::Align2::RIGHT_CENTER,
                            count.to_string(),
                            egui::FontId::monospace(11.0),
                            if tab == Tab::Diagnostics { AMBER } else { SOFT },
                        );
                    }
                    if response.clicked() {
                        self.set_tab(tab);
                    }
                }
                ui.add_space(12.);
            }
            ui.separator();
            ui.add_space(4.);
            ui.colored_label(
                SOFT,
                format!("Scanned in {:.2} s", report.elapsed.as_secs_f64()),
            );
        });
    }

    pub fn content(&mut self, ui: &mut Ui, report: &Report, busy: bool) -> Option<Action> {
        let v = &report.value;
        let mut action = None;
        ui.horizontal(|ui| {
            ui.heading(RichText::new(self.tab.label()).size(16.0).color(TEXT));
            ui.separator();
            ui.add(
                egui::Label::new(RichText::new(report.title()).monospace().color(SOFT)).truncate(),
            )
            .on_hover_text(report.path.display().to_string());
        });
        ui.add_space(8.);
        if let Some(disabled) = status(report, self.tab) {
            ui.colored_label(SOFT, disabled);
            return None;
        }
        match self.tab {
            Tab::Overview => {
                ScrollArea::vertical().id_salt("overview").show(ui, |ui| {
                    let f = &v["format"];
                    let a = &v["analysis"];
                    let sig = matches(&v["signatures"]);
                    let yara = matches(&v["yara"]);
                    let peid = matches(&v["peid"]);
                    let messages = items(&v["warnings"]);
                    if !messages.is_empty() {
                        ui.horizontal_wrapped(|ui| {
                            ui.colored_label(
                                AMBER,
                                format!(
                                    "{} scan warning(s). Results may be incomplete.",
                                    messages.len()
                                ),
                            );
                            if ui.link("View diagnostics").clicked() {
                                self.set_tab(Tab::Diagnostics);
                            }
                        });
                        ui.add_space(8.);
                    }
                    ui.columns(3, |cols| {
                        summary_card(&mut cols[0], "FORMAT", &report.format());
                        summary_card(&mut cols[1], "FILE SIZE", &size(report.stamp.len));
                        let entropy = a["entropy"]
                            .as_f64()
                            .map(|n| format!("{n:.3} / 8"))
                            .unwrap_or_else(|| "—".into());
                        summary_card(&mut cols[2], "ENTROPY", &entropy);
                    });
                    ui.add_space(12.);
                    card().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        caption(ui, "FILE DETAILS");
                        ui.add_space(5.);
                        egui::Grid::new("details")
                            .num_columns(2)
                            .spacing([28., 9.])
                            .show(ui, |ui| {
                                details(ui, "Size", &format!("{} bytes", report.stamp.len));
                                if let Some(hint) =
                                    v["content_hint"].as_str().filter(|s| !s.is_empty())
                                {
                                    details(ui, "Content", hint);
                                }
                                let pe = &v["pe_metadata"];
                                if pe.is_object() {
                                    details(ui, "Image base", &addr(&pe["image_base"]));
                                    details(ui, "Subsystem", &field(pe, "subsystem_name"));
                                    let kind = if pe["is_dll"] == true {
                                        "DLL"
                                    } else {
                                        "Executable image"
                                    };
                                    let clr = if pe["has_clr"] == true {
                                        "  /  CLR header"
                                    } else {
                                        ""
                                    };
                                    details(ui, "Image type", &format!("{kind}{clr}"));
                                    details(
                                        ui,
                                        "Exports",
                                        &items(&pe["exports"]).len().to_string(),
                                    );
                                    let cert = if pe["has_security_directory"] == true {
                                        "Present (not verified)"
                                    } else {
                                        "Not present"
                                    };
                                    details(ui, "Certificate table", cert);
                                }
                                details(ui, "Architecture", &field(f, "architecture"));
                                if let Some(n) = f["bitness"].as_u64() {
                                    details(ui, "Bitness", &format!("{n}-bit"));
                                }
                                if f["entry_address"].is_u64() {
                                    details(ui, "Entry address", &addr(&f["entry_address"]));
                                }
                                if let Some(off) = f["entry_offset"].as_u64() {
                                    ui.colored_label(SOFT, "Entry offset");
                                    if ui.link(addr(&f["entry_offset"])).clicked() {
                                        action = Some(Action::OpenHex(off));
                                    }
                                    ui.end_row();
                                }
                                if a["text"].is_object() {
                                    details(ui, "Encoding", &field(&a["text"], "encoding"));
                                }
                                details(
                                    ui,
                                    "Sections / imports",
                                    &format!(
                                        "{} / {}",
                                        items(&f["sections"]).len(),
                                        items(&f["imports"]).len()
                                    ),
                                );
                                if let Some(sha) = a["hashes"]["sha256"].as_str() {
                                    ui.colored_label(SOFT, "SHA-256");
                                    ui.horizontal(|ui| {
                                        small_copy(ui, sha);
                                        ui.add(
                                            egui::Label::new(RichText::new(sha).monospace())
                                                .truncate(),
                                        )
                                        .on_hover_text(sha);
                                    });
                                    ui.end_row();
                                }
                            });
                    });
                    ui.add_space(14.);
                    for (tab, rows) in
                        [(Tab::Signatures, sig), (Tab::Yara, yara), (Tab::Peid, peid)]
                    {
                        if status(report, tab).is_some() {
                            continue;
                        }
                        ui.horizontal(|ui| {
                            ui.strong(tab.label());
                            if ui.link(format!("{} matches", rows.len())).clicked() {
                                self.set_tab(tab);
                            }
                        });
                        for row in rows.iter().take(6) {
                            let text = row_text(tab, row);
                            ui.add(
                                egui::Label::new(RichText::new(&text).monospace().color(MINT))
                                    .truncate(),
                            )
                            .on_hover_text(&text);
                        }
                        ui.add_space(5.);
                    }
                    ui.add_space(9.);
                    ui.colored_label(
                        SOFT,
                        "A match identifies a pattern, not a verdict about the file’s safety.",
                    );
                });
            }
            Tab::Hex => return self.hex_view(ui, report, busy),
            Tab::Entropy => return entropy(ui, report),
            Tab::Histogram => histogram(ui, report),
            Tab::Hashes => {
                ScrollArea::vertical().id_salt("hashes").show(ui, |ui| {
                    if let Some(hashes) = v["analysis"]["hashes"].as_object() {
                        for (name, value) in hashes {
                            let hash = string(value);
                            ui.horizontal(|ui| {
                                caption(ui, &name.to_uppercase());
                                small_copy(ui, &hash);
                            });
                            ui.add(
                                egui::Label::new(RichText::new(hash).monospace())
                                    .selectable(true)
                                    .wrap(),
                            );
                            ui.add_space(10.);
                        }
                    } else {
                        ui.label("No hashes are available for this scan.");
                    }
                });
            }
            Tab::Json => {
                if self.raw.is_empty() {
                    self.raw = report
                        .json()
                        .unwrap_or_else(|e| e)
                        .lines()
                        .map(String::from)
                        .collect();
                }
                let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
                ScrollArea::both()
                    .id_salt("raw")
                    .auto_shrink([false, false])
                    .show_rows(ui, row_height, self.raw.len(), |ui, range| {
                        for line in &self.raw[range] {
                            ui.add(
                                egui::Label::new(RichText::new(line).monospace())
                                    .extend()
                                    .selectable(true),
                            );
                        }
                    });
            }
            _ => {
                action = self.list(ui, report);
            }
        }
        action
    }

    fn list(&mut self, ui: &mut Ui, report: &Report) -> Option<Action> {
        let v = &report.value;
        let rows = self.tab.rows(v);
        let mut action = None;
        if self.tab == Tab::Diagnostics {
            let warnings = items(&v["warnings"]);
            if !warnings.is_empty() {
                ScrollArea::vertical()
                    .id_salt("warnings")
                    .max_height(90.)
                    .show(ui, |ui| {
                        for warn in warnings {
                            ui.colored_label(AMBER, string(warn));
                        }
                    });
                ui.separator();
            }
            let diag = &v["signature_diagnostics"];
            if let Some(count) = diag["attempted"].as_u64() {
                ui.label(format!(
                    "DiE scripts: {} of {} ran without an error.",
                    field(diag, "succeeded"),
                    count
                ));
            }
        }
        if self.tab == Tab::Archive {
            let archive = &v["archive"];
            if archive.is_object() {
                ui.label(format!(
                    "{}    {} of {} entries",
                    field(archive, "format"),
                    rows.len(),
                    field(archive, "declared_entries")
                ));
                if archive["truncated"] == true {
                    ui.colored_label(AMBER, "The list is truncated.");
                }
                for warning in items(&archive["warnings"]).iter().take(3) {
                    ui.colored_label(AMBER, string(warning));
                }
            } else {
                ui.colored_label(SOFT, "No supported archive directory in this report.");
                return None;
            }
        }
        if self.tab == Tab::Strings && v["analysis"]["strings_truncated"] == true {
            ui.colored_label(
                AMBER,
                format!(
                    "Showing {} of {} strings. The report is capped.",
                    rows.len(),
                    field(&v["analysis"], "strings_total")
                ),
            );
        }
        if rows.is_empty() {
            if self.tab == Tab::Diagnostics {
                ui.colored_label(SOFT, "No individual script failures were recorded.");
            } else if !items(&v["warnings"]).is_empty() {
                ui.colored_label(
                    AMBER,
                    "No rows reported. Check Diagnostics for scan limitations.",
                );
            } else {
                ui.colored_label(SOFT, "No rows were returned for this view.");
            }
            return None;
        }
        ui.horizontal(|ui| {
            let res = ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("Filter results  (Ctrl+F)")
                    .desired_width((ui.available_width() - 145.).max(100.)),
            );
            if self.focus_find {
                res.request_focus();
                self.focus_find = false;
            }
            let clear = ui.small_button("Clear").clicked();
            if clear {
                self.search.clear();
            }
            if res.changed() || clear {
                self.selected = None;
                self.generation = self.generation.wrapping_add(1);
                let key = self.search.trim().to_lowercase();
                self.filtered = if key.is_empty() {
                    None
                } else {
                    Some(
                        rows.iter()
                            .enumerate()
                            .filter(|(_, r)| r.to_string().to_lowercase().contains(&key))
                            .map(|(i, _)| i)
                            .collect(),
                    )
                };
            }
            ui.colored_label(
                SOFT,
                format!(
                    "{} / {}",
                    self.filtered.as_ref().map(Vec::len).unwrap_or(rows.len()),
                    rows.len()
                ),
            );
        });
        ui.add_space(5.);
        let header = match self.tab {
            Tab::Archive => {
                "Member                               Compressed       Original    Method"
            }
            Tab::Disassembly => "Address       Bytes                         Instruction",
            Tab::Sections => "Name                    File offset      Address          Size",
            Tab::Strings => "File offset    Encoding    Bytes    Text",
            Tab::Diagnostics => "Rule  /  diagnostic",
            Tab::Signatures => "Type  /  name  /  version  /  options",
            Tab::Yara => "Rule  /  source  /  tags",
            Tab::Imports => "Imported library",
            _ => "Match",
        };
        caption(ui, header);
        ui.separator();
        let count = self.filtered.as_ref().map(Vec::len).unwrap_or(rows.len());
        let height = ui.available_height();
        let detail_height = if self.selected.is_some() {
            (height * 0.4).clamp(75., 215.)
        } else {
            0.
        };
        let row_height = ui.text_style_height(&egui::TextStyle::Monospace) + 5.;
        ScrollArea::vertical()
            .id_salt(("rows", self.tab, self.generation))
            .max_height((height - detail_height).max(60.))
            .auto_shrink([false, false])
            .show_rows(ui, row_height, count, |ui, range| {
                for n in range {
                    let idx = self.filtered.as_ref().map_or(n, |f| f[n]);
                    let label = row_text(self.tab, &rows[idx]);
                    let (rect, response) = ui.allocate_exact_size(
                        vec2(ui.available_width(), row_height),
                        Sense::click(),
                    );
                    let selected = self.selected == Some(idx);
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(egui::WidgetType::Button, true, selected, &label)
                    });
                    if selected || response.hovered() || response.has_focus() {
                        ui.painter().rect_filled(
                            rect,
                            4.,
                            if selected {
                                Color32::from_rgb(209, 229, 248)
                            } else {
                                PANEL
                            },
                        );
                    }
                    ui.painter()
                        .with_clip_rect(rect.intersect(ui.clip_rect()))
                        .text(
                            pos2(rect.left() + 4.0, rect.center().y),
                            egui::Align2::LEFT_CENTER,
                            &label,
                            egui::FontId::monospace(13.),
                            if selected { MINT } else { TEXT },
                        );
                    if response.clicked() {
                        self.selected = if self.selected == Some(idx) {
                            None
                        } else {
                            Some(idx)
                        };
                    }
                    response.on_hover_text("Select to view details");
                }
            });
        if let Some((idx, row)) = self
            .selected
            .and_then(|idx| rows.get(idx).map(|row| (idx, row)))
        {
            ui.separator();
            let text = serde_json::to_string_pretty(row).unwrap_or_default();
            ui.horizontal_wrapped(|ui| {
                ui.strong(format!("Row {}", idx + 1));
                small_copy(ui, &text);
                if let Some(off) = row["offset"]
                    .as_u64()
                    .or_else(|| row["patterns"][0]["offset"].as_u64())
                {
                    if off < report.stamp.len && ui.link(format!("Show 0x{off:X} in hex")).clicked()
                    {
                        action = Some(Action::OpenHex(off));
                    }
                }
                if ui.small_button("Close").clicked() {
                    self.selected = None;
                }
            });
            ScrollArea::both()
                .id_salt(("detail", self.tab, idx))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(RichText::new(text).monospace())
                            .selectable(true)
                            .extend(),
                    );
                });
        }
        action
    }

    pub(crate) fn hex_view(&mut self, ui: &mut Ui, report: &Report, busy: bool) -> Option<Action> {
        let mut action = None;
        let start = self.hex.as_ref().map_or(0, |h| h.start);
        let len = report.stamp.len;
        if len == 0 {
            ui.label("Empty file.");
            return None;
        }
        ui.add_enabled_ui(!busy, |ui| {
            ui.horizontal_wrapped(|ui| {
                caption(ui, "OFFSET");
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.offset)
                        .desired_width(112.)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("0x0"),
                );
                if ui.button("Go").clicked()
                    || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    action = Some(match model::parse_address(&self.offset) {
                        Some(n) if n < len => Action::OpenHex(n),
                        _ => Action::Error(
                            "Use a decimal or 0x-prefixed file offset inside this file.".into(),
                        ),
                    });
                }
                if ui
                    .add_enabled(start > 0, egui::Button::new("Previous"))
                    .clicked()
                {
                    action = Some(Action::OpenHex(start.saturating_sub(PAGE)));
                }
                if ui
                    .add_enabled(
                        start.saturating_add(PAGE) < len,
                        egui::Button::new("Next page"),
                    )
                    .clicked()
                {
                    action = Some(Action::OpenHex(start + PAGE));
                }
                ui.colored_label(
                    SOFT,
                    format!("Page {} of {}", start / PAGE + 1, len.div_ceil(PAGE)),
                );
            });
            ui.horizontal_wrapped(|ui| {
                caption(ui, "FIND");
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.needle)
                        .desired_width(210.)
                        .hint_text(if self.as_hex {
                            "4D 5A"
                        } else {
                            "Case-sensitive text"
                        })
                        .char_limit(12288),
                );
                if self.focus_find {
                    r.request_focus();
                    self.focus_find = false;
                }
                let toggled = ui.checkbox(&mut self.as_hex, "Hex bytes").changed();
                if r.changed() || toggled {
                    self.matched = None;
                }
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui
                    .button(if self.matched.is_some() {
                        "Find next"
                    } else {
                        "Search"
                    })
                    .clicked()
                    || enter
                {
                    action = Some(match model::find_bytes(&self.needle, self.as_hex) {
                        Ok(needle) => Action::Search {
                            needle,
                            start: self.matched.map_or(0, |off| off.saturating_add(1)),
                        },
                        Err(e) => Action::Error(e),
                    });
                }
                if self.matched.is_some() && ui.small_button("Reset").clicked() {
                    self.matched = None;
                }
            });
        });
        ui.add_space(5.);
        if let Some(page) = &self.hex {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "OFFSET      00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F    ASCII",
                    )
                    .monospace()
                    .color(SOFT),
                )
                .truncate(),
            );
            ui.separator();
            let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
            let mut scroll = ScrollArea::both()
                .id_salt("hex-page")
                .auto_shrink([false, false]);
            if self.scroll_hex {
                let row = (page.selected - page.start) / 16;
                scroll = scroll.vertical_scroll_offset(
                    row.saturating_sub(4) as f32 * (row_height + ui.spacing().item_spacing.y),
                );
                self.scroll_hex = false;
            }
            scroll.show_rows(
                ui,
                row_height,
                page.bytes.len().div_ceil(16),
                |ui, range| {
                    for n in range {
                        let off = page.start + (n * 16) as u64;
                        let bytes = &page.bytes[n * 16..((n + 1) * 16).min(page.bytes.len())];
                        let label = RichText::new(model::row_text(off, bytes)).monospace();
                        let label = if (off..off + 16).contains(&page.selected) {
                            label
                                .background_color(Color32::from_rgb(209, 229, 248))
                                .color(MINT)
                        } else {
                            label
                        };
                        ui.add(egui::Label::new(label).extend().selectable(true));
                    }
                },
            );
        } else if action.is_none() && !busy {
            action = Some(Action::OpenHex(0));
        }
        action
    }
}

fn summary_card(ui: &mut Ui, title: &str, value: &str) {
    card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        caption(ui, title);
        ui.add_space(4.);
        ui.add(egui::Label::new(RichText::new(value).size(19.).strong().color(MINT)).truncate())
            .on_hover_text(value);
    });
}

fn entropy(ui: &mut Ui, report: &Report) -> Option<Action> {
    let a = &report.value["analysis"];
    let mut action = None;
    let blocks = items(&a["entropy_blocks"]);
    let bits = a["entropy"].as_f64().unwrap_or_default();
    ui.label(format!(
        "Shannon entropy: {bits:.4} bits per byte   •   {} blocks   •   {} block size",
        blocks.len(),
        size(a["entropy_block_size"].as_u64().unwrap_or_default())
    ));
    if blocks.is_empty() {
        ui.label("No entropy blocks.");
        return None;
    }
    ui.add_space(12.);
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 154.), Sense::click());
    let p = ui.painter();
    p.rect_filled(rect, 6., PANEL);
    let graph = rect.shrink(8.);
    let width = graph.width() / blocks.len() as f32;
    for n in [2., 4., 6.] {
        let y = graph.bottom() - graph.height() * n / 8.;
        p.line_segment(
            [pos2(graph.left(), y), pos2(graph.right(), y)],
            Stroke::new(1.0_f32, EDGE),
        );
    }
    for (i, b) in blocks.iter().enumerate() {
        let n = b["entropy"].as_f64().unwrap_or_default().clamp(0., 8.) as f32;
        let x = graph.left() + i as f32 * width;
        let y = graph.bottom() - graph.height() * n / 8.;
        p.rect_filled(
            egui::Rect::from_min_max(
                pos2(x, y),
                pos2((x + width.max(1.)).min(graph.right()), graph.bottom()),
            ),
            0.,
            if n > 7.5 { MINT } else { BLUE },
        );
    }
    if let Some(mouse) = response.hover_pos() {
        let n = (((mouse.x - graph.left()) / width).max(0.) as usize).min(blocks.len() - 1);
        let b = &blocks[n];
        let off = b["offset"].as_u64().unwrap_or_default();
        p.line_segment(
            [pos2(mouse.x, graph.top()), pos2(mouse.x, graph.bottom())],
            Stroke::new(1.0_f32, TEXT),
        );
        if response.clicked() {
            action = Some(Action::OpenHex(off));
        }
        response.on_hover_text(format!(
            "0x{off:X}  •  {:.4} bits/byte\nClick to inspect bytes",
            b["entropy"].as_f64().unwrap_or_default()
        ));
    }
    ui.add_space(6.);
    caption(ui, "FILE OFFSET            BLOCK SIZE          ENTROPY");
    let row_height = ui.text_style_height(&egui::TextStyle::Monospace) + 4.;
    ScrollArea::vertical().id_salt("entropy-table").show_rows(
        ui,
        row_height,
        blocks.len(),
        |ui, range| {
            for b in &blocks[range] {
                let off = b["offset"].as_u64().unwrap_or_default();
                let label = format!(
                    "0x{off:08X}        {:>12}         {:.5}",
                    size(b["size"].as_u64().unwrap_or_default()),
                    b["entropy"].as_f64().unwrap_or_default()
                );
                if ui.link(RichText::new(label).monospace()).clicked() {
                    action = Some(Action::OpenHex(off));
                }
            }
        },
    );
    action
}

fn histogram(ui: &mut Ui, report: &Report) {
    let bytes = &report.value["analysis"]["bytes"];
    let values = items(&bytes["histogram"]);
    if values.is_empty() {
        ui.label("The scan did not include a byte histogram.");
        return;
    }
    ui.horizontal_wrapped(|ui| {
        ui.label(format!("{} distinct bytes", field(bytes, "distinct")));
        ui.separator();
        ui.label(format!("{} zero bytes", field(bytes, "zero")));
        ui.separator();
        ui.label(format!(
            "{} printable ASCII",
            field(bytes, "printable_ascii")
        ));
    });
    let maximum = values
        .iter()
        .filter_map(Value::as_u64)
        .max()
        .unwrap_or(1)
        .max(1);
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 175.), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, 6., PANEL);
    let graph = rect.shrink(8.);
    let step = graph.width() / values.len() as f32;
    for (n, item) in values.iter().enumerate() {
        let amount = item.as_u64().unwrap_or_default();
        let x = graph.left() + step * n as f32;
        let y = graph.bottom() - graph.height() * amount as f32 / maximum as f32;
        painter.rect_filled(
            egui::Rect::from_min_max(
                pos2(x, y),
                pos2((x + step.max(1.)).min(graph.right()), graph.bottom()),
            ),
            0.,
            if (32..127).contains(&n) { MINT } else { BLUE },
        );
    }
    if let Some(mouse) = response.hover_pos() {
        let n = (((mouse.x - graph.left()) / step).max(0.) as usize).min(values.len() - 1);
        response.on_hover_text(format!("0x{n:02X}   •   {} occurrences", values[n]));
    }
    caption(
        ui,
        "BYTE       CHARACTER           COUNT           FREQUENCY",
    );
    let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
    ScrollArea::vertical().id_salt("histogram-table").show_rows(
        ui,
        row_height,
        values.len(),
        |ui, range| {
            for n in range {
                let code = if (32..127).contains(&n) {
                    n as u8 as char
                } else {
                    '.'
                };
                let count = values[n].as_u64().unwrap_or_default();
                let percent = 100. * count as f64 / report.stamp.len.max(1) as f64;
                ui.monospace(format!(
                    "0x{n:02X}        {code}          {count:>12}         {percent:>8.3}%"
                ));
            }
        },
    );
}
