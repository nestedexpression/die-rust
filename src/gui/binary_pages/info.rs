//! The Binary inspection page is a report viewer, not a second signature
//! scan. Computing a digest or entropy is deferred until that category opens.
use super::*;

const KINDS: [&str; 4] = ["Info", "Hash", "Entropy", "Check format"];
const OUTPUT: [&str; 3] = ["Text", "JSON", "XML"];

#[derive(Default)]
pub(super) struct Info {
    category: usize,
    format: usize,
    no_comment: bool,
    pending: Option<Pending<Details>>,
    loaded: Option<usize>,
    details: Option<Details>,
    rendered: String,
    key: Option<(usize, usize, bool)>,
}
pub(super) enum Details {
    Rows(Vec<(String, String)>),
    Entropy(String, String),
    Check(Vec<String>),
}
fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
        .replace('\r', "&#13;")
        .replace('\n', "&#10;")
}
fn pretty_json(v: serde_json::Value) -> String {
    use serde::Serialize as _;
    let mut bytes = Vec::new();
    let mut ser = serde_json::Serializer::with_formatter(
        &mut bytes,
        serde_json::ser::PrettyFormatter::with_indent(b"    "),
    );
    if v.serialize(&mut ser).is_err() {
        return "{}".into();
    }
    bytes.push(b'\n');
    String::from_utf8_lossy(&bytes).into_owned()
}
pub(super) fn render(
    value: &Details,
    kind: usize,
    style: usize,
    comments: bool,
    size: u64,
) -> String {
    let title = KINDS[kind.min(3)];
    let rows = match value {
        Details::Rows(rows) => rows
            .iter()
            .map(|(key, value)| {
                let value = if comments && key == "Size" {
                    format!("{value}({})", model::size(size))
                } else {
                    value.clone()
                };
                (key.clone(), value)
            })
            .collect::<Vec<_>>(),
        Details::Entropy(number, status) => {
            let s = if comments {
                format!("{number}({status})")
            } else {
                number.clone()
            };
            return match style {
                1 => pretty_json(serde_json::json!({"data":{"Entropy":s}})),
                2 => format!(
                    "\n<data>\n    <record name=\"Entropy\" value=\"{}\"/>\n</data>\n",
                    xml(&s)
                ),
                _ => format!("Entropy: {s}\n"),
            };
        }
        Details::Check(issues) if issues.is_empty() => {
            return match style {
                1 => pretty_json(serde_json::json!({"data":""})),
                2 => "\n<data/>\n".into(),
                _ => String::new(),
            };
        }
        Details::Check(issues) => issues
            .iter()
            .enumerate()
            .map(|(i, msg)| (format!("Issue {}", i + 1), msg.clone()))
            .collect(),
    };
    match style {
        1 => {
            let ordered = rows
                .into_iter()
                .collect::<std::collections::BTreeMap<_, _>>();
            pretty_json(serde_json::json!({"data":{(title):ordered}}))
        }
        2 => {
            let mut out = format!("\n<data>\n    <record name=\"{title}\">\n");
            for (key, value) in rows {
                out.push_str(&format!(
                    "        <record name=\"{}\" value=\"{}\"/>\n",
                    xml(&key),
                    xml(&value)
                ));
            }
            out.push_str("    </record>\n</data>\n");
            out
        }
        _ => {
            let mut out = format!("{title}:\n");
            for (key, value) in rows {
                out.push_str(&format!("    {key}: {value}\n"));
            }
            out
        }
    }
}

fn details(data: &[u8], kind: usize, path: &Path) -> Details {
    match kind {
        1 => {
            let value = analysis::native_hash(data);
            Details::Rows(
                METHODS
                    .iter()
                    .map(|key| ((*key).to_string(), string(&value["data"]["Hash"][*key])))
                    .collect(),
            )
        }
        2 => {
            let ent = analysis::native_entropy(data, &formats::FileInfo::default());
            Details::Entropy(analysis::qt_number(ent.total), ent.status.to_string())
        }
        _ => {
            let file = formats::inspect_path(data, path);
            let mut issues = Vec::new();
            for s in &file.sections {
                if s.offset
                    .checked_add(s.size)
                    .is_none_or(|end| end > data.len())
                {
                    issues.push(format!("Section {} lies outside the file.", s.name));
                }
            }
            if file.entry_offset.is_some_and(|at| at >= data.len()) {
                issues.push("Entry point lies outside the file.".into());
            }
            if let Some(archive) = binaryfacet::archive::inspect(data) {
                issues.extend(archive.warnings.into_iter().map(str::to_owned));
            }
            Details::Check(issues)
        }
    }
}

impl Info {
    pub fn draw(
        &mut self,
        ui: &mut Ui,
        p: BpRect,
        report: &Report,
        icons: &Icons,
        error: &mut Option<String>,
    ) {
        let row = p.toolbar(0., [120., 170., 78., 90., 70., 58.], &[1], 2);
        widgets::combo(ui, row[0], "bp-info-type", &report.raw_label, |ui| {
            let _ = ui.selectable_label(true, &report.raw_label);
        });
        widgets::combo(ui, row[1], "bp-category", KINDS[self.category], |ui| {
            for (i, key) in KINDS.iter().enumerate() {
                ui.selectable_value(&mut self.category, i, *key);
            }
        });
        let mut comments = !self.no_comment;
        bp_check(ui, row[2].shrink2(vec2(0., 1.)), "Comment", &mut comments);
        self.no_comment = !comments;
        widgets::combo(ui, row[3], "bp-output", OUTPUT[self.format], |ui| {
            for (i, name) in OUTPUT.iter().enumerate() {
                ui.selectable_value(&mut self.format, i, *name);
            }
        });
        let refresh = icons
            .button(ui, row[4], "Refresh", "Reload", self.pending.is_none())
            .clicked();
        let save = icons
            .button(ui, row[5], "Save", "Save", self.pending.is_none())
            .clicked();
        if refresh || self.loaded != Some(self.category) {
            self.key = None;
            self.pending = None;
            self.details = None;
            self.loaded = Some(self.category);
            self.rendered.clear();
            if self.category == 0 {
                self.details = Some(Details::Rows(info_fields(report, false)));
            } else {
                let kind = self.category;
                let path = report.path.clone();
                match Pending::start(ui.ctx(), report, move |bytes| {
                    Ok(details(bytes, kind, &path))
                }) {
                    Ok(pending) => self.pending = Some(pending),
                    Err(e) => *error = Some(e),
                }
            }
        }
        if let Some(result) = self.pending.as_ref().and_then(|job| job.poll(ui.ctx())) {
            self.pending = None;
            match result {
                Ok(data) => self.details = Some(data),
                Err(e) => *error = Some(e),
            }
        }
        let key = (self.category, self.format, comments);
        if self.key != Some(key)
            && let Some(details) = &self.details
        {
            self.rendered = render(
                details,
                self.category,
                self.format,
                comments,
                report.stamp.len,
            );
            self.key = Some(key);
        }
        if save && self.details.is_some() {
            *error = save_new(
                report,
                KINDS[self.category],
                ["txt", "json", "xml"][self.format],
                self.rendered.as_bytes(),
            )
            .err();
        }
        body(ui, p.span(0., 29., 0., 0.), "bp-info-output", |ui| {
            if self.pending.is_some() {
                ui.spinner();
                return;
            }
            let text = &self.rendered;
            ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
            ui.spacing_mut().scroll.bar_width = 13.;
            let f = FontId::monospace(13.);
            let width = text
                .lines()
                .map(|line| line.chars().count())
                .max()
                .unwrap_or_default() as f32
                * 8.
                + 9.;
            let height = text.lines().count() as f32 * 16. + 10.;
            let size = vec2(
                width.max(ui.available_width()),
                height.max(ui.available_height() - 16.),
            );
            ScrollArea::both()
                .id_salt(("info-output", self.category, self.format))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let (area, response) = ui.allocate_exact_size(size, Sense::click());
                    let painter = ui.painter();
                    for (i, line) in text.lines().enumerate() {
                        let top = area.top() + 4. + i as f32 * 16.;
                        if top + 16. < ui.clip_rect().top() {
                            continue;
                        }
                        if top > ui.clip_rect().bottom() {
                            break;
                        }
                        widgets::text(
                            painter,
                            pos2(area.left() + 4., top + 8.),
                            Align2::LEFT_CENTER,
                            line,
                            f.clone(),
                            widgets::TEXT,
                            Color32::WHITE,
                        );
                    }
                    if response.double_clicked() {
                        ui.ctx().copy_text(text.clone());
                    }
                    response.context_menu(|ui| {
                        if ui.button("Copy").clicked() {
                            ui.ctx().copy_text(text.clone());
                            ui.close_menu();
                        }
                    });
                });
        });
    }
}
