#[derive(Default)]
struct InfoDialog {
    hide_comments: bool,
    binary: bool,
    output: usize,
    category: usize,
    error: Option<String>,
}
fn info_fields(report: &Report, binary: bool) -> Vec<(String, String)> {
    let value = &report.value["info"];
    let mut fields = Vec::new();
    for key in [
        "File name",
        "Size",
        "File type",
        "String",
        "Extension",
        "MIME",
        "Operation system",
        "Architecture",
        "Mode",
        "Type",
        "Endianness",
    ] {
        let text = if binary && key == "File type" {
            "Binary".to_owned()
        } else if binary && !matches!(key, "File name" | "Size") {
            continue;
        } else if key == "String" && value[key].is_null() {
            report.raw_label.clone()
        } else {
            string(&value[key])
        };
        if !text.is_empty() {
            fields.push((key.to_owned(), text));
        }
    }
    if !binary && let Some(map) = value.as_object() {
        for (k, v) in map {
            if !fields.iter().any(|(s, _)| s == k) {
                fields.push((k.clone(), string(v)));
            }
        }
    }
    fields
}
impl InfoDialog {
    fn render(&self, report: &Report) -> String {
        let keys = ["Info", "Hash", "Sections", "Imports"];
        let category = keys[self.category];
        let mut fields = match self.category {
            0 => info_fields(report, self.binary),
            1 => report.value["analysis"]["hashes"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(k, v)| (k.to_uppercase(), string(v)))
                .collect(),
            2 => items(&report.value["format"]["sections"])
                .iter()
                .map(|r| {
                    (
                        string(&r["name"]),
                        format!("{} {}", model::addr(&r["offset"]), model::addr(&r["size"])),
                    )
                })
                .collect(),
            _ => items(&report.value["format"]["imports"])
                .iter()
                .enumerate()
                .map(|(i, r)| (i.to_string(), string(r)))
                .collect(),
        };
        if !self.hide_comments
            && self.output == 0
            && let Some(size) = fields.iter_mut().find(|(k, _)| k == "Size")
        {
            size.1
                .push_str(&format!("({})", model::size(report.stamp.len)));
        }
        match self.output{
            0=>format!("{category}:\n{}",fields.into_iter().map(|(key,v)|format!("    {key}: {v}\n")).collect::<String>()),
            1=>serde_json::to_string_pretty(&serde_json::json!({(category):fields.into_iter().collect::<std::collections::BTreeMap<_,_>>() })).unwrap_or_default(),
            _=>fields.into_iter().map(|(k,v)|format!("{k}{}{v}\n",if self.output==2{";"}else{"\t"})).collect(),
        }
    }
    fn draw(&mut self, ui: &mut Ui, report: &Report, icons: &Icons) {
        let mut save = false;
        ui.horizontal(|ui| {
            let label = if self.binary {
                "Binary"
            } else {
                &report.raw_label
            };
            select_combo(ui, "info-type", label, 120., |ui| {
                ui.selectable_value(&mut self.binary, false, &report.raw_label);
                if report.raw_label != "Binary" {
                    ui.selectable_value(&mut self.binary, true, "Binary");
                }
            });
            let keys = ["Info", "Hash", "Sections", "Imports"];
            select_combo(
                ui,
                "info-category",
                keys[self.category],
                if ui.available_width() > 595. {
                    194.
                } else {
                    90.
                },
                |ui| {
                    for (i, key) in keys.into_iter().enumerate() {
                        if i == 0 || !self.binary {
                            ui.selectable_value(&mut self.category, i, key);
                        }
                    }
                },
            );
            if self.binary {
                self.category = 0;
            }
            let mut comments = !self.hide_comments;
            ui.checkbox(&mut comments, "Comment");
            self.hide_comments = !comments;
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                save = tool(ui, icons, "Save", "Save", 58., true);
                if tool(ui, icons, "Refresh", "Reload", 70., true) {
                    self.error = None;
                    ui.ctx().request_repaint();
                }
                let types = ["Text", "JSON", "CSV", "TSV"];
                select_combo(ui, "info-format", types[self.output], 90., |ui| {
                    for (i, label) in types.into_iter().enumerate() {
                        ui.selectable_value(&mut self.output, i, label);
                    }
                });
            });
        });
        let result = self.render(report);
        if save {
            self.error = save_new(
                report,
                "Info",
                ["txt", "json", "csv", "tsv"][self.output],
                result.as_bytes(),
            )
            .err();
        }
        show_error(ui, &mut self.error);
        let r = ui.available_rect_before_wrap();
        body(ui, r, "info", |ui| {
            ScrollArea::both()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut result.as_str())
                            .font(egui::TextStyle::Monospace)
                            .frame(false)
                            .desired_width(f32::INFINITY)
                            .desired_rows(1),
                    );
                });
        });
    }
}
include!("original_structure.rs");
