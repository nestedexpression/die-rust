//! Secondary controls ported from the pinned 4.1.0 Qt forms:
//! yara_widget 2a44e1a, XHashWidget 291e3ef and XEntropyWidget 7487d25.
//! Workers only open data files for reading. Widget state belongs to one report.
use super::*;
use eframe::egui::{Align2, FontId, Rect, Sense, Stroke, pos2};
use std::io::{Read, Write};
use std::path::{Component, Path};
use binaryfacet::{analysis, formats, yara};

#[path = "pe_import.rs"]
mod pe_import;
#[path = "pe_import_aux.rs"]
mod pe_import_aux;
#[path = "pe_import_model.rs"]
pub(crate) mod pe_import_model;

#[derive(Default)]
pub(crate) struct OriginalDialogs {
    history: Vec<Dialog>,
    cursor: usize,
    tree_split: f32,
    collapsed: std::collections::BTreeSet<&'static str>,
    binary_signatures: BinarySignatures,
    binary: BinaryPages,
    binary_nfd: BinaryEngineView,
    binary_die: BinaryEngineView,
    info: InfoDialog,
    headers: HeaderDialog,
    imports: pe_import::ImportPanel,
    draft: Option<OptionsDraft>,
    hex_width: usize,
    hex_colons: bool,
    hex_font: Option<FontId>,
    tree_font: Option<FontId>,
    hex_binary: bool,
    hex_tools: HexTools,
    yara: YaraDialog,
    #[cfg(windows)]
    binary_yara_owner: strata_winui::BinaryModalOwner,
    hash: RegionDialog,
    entropy: RegionDialog,
}

impl OriginalDialogs {
    pub(super) fn draw(
        &mut self,
        ui: &mut Ui,
        tab: Tab,
        report: &Report,
        options: &Flags,
        icons: &Icons,
    ) -> Option<Action> {
        match tab {
            Tab::Yara => self.yara.draw(ui, report, &options.yara_dir, icons),
            Tab::Hashes => self.hash.draw(ui, report, true, icons),
            Tab::Entropy => self.entropy.draw(ui, report, false, icons),
            _ => None,
        }
    }
}

struct Pending<T>(Receiver<Result<T, String>>);
impl<T: Send + 'static> Pending<T> {
    fn start(
        ctx: &egui::Context,
        report: &Report,
        task: impl FnOnce(&[u8]) -> Result<T, String> + Send + 'static,
    ) -> Result<Self, String> {
        let stamp = report.stamp;
        let path = report.path.clone();
        let limit = report.flags.max_bytes;
        let wake = ctx.clone();
        let view = ctx.viewport_id();
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("strata-dialog".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let result = (|| {
                    if stamp.len > limit {
                        return Err("Input exceeds the configured file size limit.".to_string());
                    }
                    let f = stamp.checked_file(&path)?;
                    let mut bytes = Vec::new();
                    bytes
                        .try_reserve_exact(stamp.len as usize)
                        .map_err(|e| e.to_string())?;
                    f.take(stamp.len)
                        .read_to_end(&mut bytes)
                        .map_err(|e| e.to_string())?;
                    if bytes.len() as u64 != stamp.len || model::Stamp::from_path(&path)? != stamp {
                        return Err("File changed. Rescan before reading its contents.".into());
                    }
                    task(&bytes)
                })();
                let _ = tx.send(result);
                wake.request_repaint_of(view);
            })
            .map_err(|e| e.to_string())?;
        Ok(Self(rx))
    }
    fn poll(&self, ctx: &egui::Context) -> Option<Result<T, String>> {
        match self.0.try_recv() {
            Ok(r) => Some(r),
            Err(TryRecvError::Disconnected) => {
                Some(Err("The worker stopped before returning a result.".into()))
            }
            Err(TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(100));
                None
            }
        }
    }
}

pub(crate) fn save_new(report: &Report, name: &str, ext: &str, bytes: &[u8]) -> Result<(), String> {
    if let Some(mut f) = choose_new(report, name, ext)? {
        f.write_all(bytes)
            .and_then(|_| f.flush())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
pub(crate) fn choose_new(
    report: &Report,
    name: &str,
    ext: &str,
) -> Result<Option<std::fs::File>, String> {
    let choice = rfd::FileDialog::new()
        .set_title(if ext == "png" { "Save diagram" } else { "Save" })
        .add_filter(
            if ext == "png" {
                "PNG image"
            } else {
                "Text files"
            },
            &[ext],
        )
        .set_file_name(format!("{}.{}.{}", report.title(), name, ext))
        .save_file();
    if let Some(path) = choice {
        if !path
            .extension()
            .is_some_and(|x| x.eq_ignore_ascii_case(ext))
        {
            return Err(format!("Choose a .{ext} file."));
        }
        let f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    "Choose a new file name. Existing files are not overwritten.".into()
                } else {
                    err.to_string()
                }
            })?;
        return Ok(Some(f));
    }
    Ok(None)
}
fn edit(ui: &mut Ui, text: &str, width: f32, tooltip: &str) -> egui::Response {
    let mut value = text;
    ui.add_sized(
        [width.max(8.), 23.],
        egui::TextEdit::singleline(&mut value)
            .desired_width(width.max(8.))
            .font(egui::TextStyle::Monospace),
    )
    .on_hover_text(tooltip)
}

pub(crate) fn tool(
    ui: &mut Ui,
    icons: &Icons,
    name: &str,
    label: &str,
    width: f32,
    enabled: bool,
) -> bool {
    let (r, _) = ui.allocate_exact_size(vec2(width, 23.), Sense::hover());
    icons
        .button(ui, r, name, label, enabled)
        .on_hover_text(label)
        .clicked()
}

pub(crate) fn body(ui: &mut Ui, r: Rect, id: &str, draw: impl FnOnce(&mut Ui)) {
    let rect = r.shrink(1.);
    ui.painter().rect(
        r,
        0,
        Color32::WHITE,
        Stroke::new(1.0_f32, widgets::EDGE),
        egui::StrokeKind::Inside,
    );
    widgets::inside(ui, rect, id, |ui| {
        ui.set_clip_rect(ui.clip_rect().intersect(rect));
        ui.set_min_size(rect.size());
        ui.spacing_mut().item_spacing.y = 0.;
        draw(ui);
    });
}

fn divider(ui: &mut Ui, r: Rect, vertical: bool, fraction: &mut f32) -> (Rect, Rect) {
    let dimension = if vertical { r.height() } else { r.width() };
    let ratio = if *fraction == 0. { 0.5 } else { *fraction };
    let pos = dimension * ratio;
    let grab = if vertical {
        Rect::from_min_size(r.min + vec2(0., pos - 3.), vec2(r.width(), 6.))
    } else {
        Rect::from_min_size(r.min + vec2(pos - 3., 0.), vec2(6., r.height()))
    };
    let response = ui
        .interact(grab, ui.id().with(("split", vertical)), Sense::drag())
        .on_hover_cursor(if vertical {
            egui::CursorIcon::ResizeVertical
        } else {
            egui::CursorIcon::ResizeHorizontal
        });
    if response.dragged()
        && let Some(p) = response.interact_pointer_pos()
    {
        let v = if vertical {
            p.y - r.top()
        } else {
            p.x - r.left()
        };
        *fraction = (v / dimension.max(1.)).clamp(0.20, 0.8);
    }
    if response.double_clicked() {
        *fraction = 0.5;
    }
    let mut first = r;
    let mut second = r;
    if vertical {
        first.max.y = grab.top();
        second.min.y = grab.bottom();
    } else {
        first.max.x = grab.left();
        second.min.x = grab.right();
    }
    (first, second)
}

fn row(ui: &mut Ui, cols: &[(&str, f32)], header: bool, selected: bool) -> egui::Response {
    let (r, resp) = ui.allocate_exact_size(
        vec2(ui.available_width().max(1.), 20.),
        if header {
            Sense::hover()
        } else {
            Sense::click()
        },
    );
    let bg = if header {
        Color32::from_gray(241)
    } else if selected {
        widgets::HIGHLIGHT
    } else if resp.hovered() {
        Color32::from_rgb(225, 240, 255)
    } else {
        Color32::WHITE
    };
    ui.painter().rect_filled(r, 0, bg);
    let color = if selected {
        Color32::WHITE
    } else {
        widgets::TEXT
    };
    let mut x = r.left();
    let fixed = cols.iter().map(|(_, width)| width.abs()).sum::<f32>();
    let fluid = cols.iter().filter(|(_, w)| *w == 0.).count().max(1) as f32;
    for &(text, width) in cols {
        let w = if width == 0. {
            ((r.width() - fixed) / fluid).max(5.)
        } else {
            width.abs()
        };
        let rect = Rect::from_min_size(pos2(x, r.top()), vec2(w, r.height()));
        let (p, a) = if header || text == ">" {
            (rect.center(), Align2::CENTER_CENTER)
        } else if width < 0. {
            (rect.right_center() - vec2(5., 0.), Align2::RIGHT_CENTER)
        } else {
            (rect.left_center() + vec2(4., 0.), Align2::LEFT_CENTER)
        };
        let painter = ui.painter().with_clip_rect(rect.shrink(1.));
        if text == ">" {
            painter.rect_filled(rect.shrink(1.), 2, Color32::from_gray(238));
        }
        painter.text(
            p,
            a,
            text,
            FontId::proportional(12.5),
            if text == ">" { widgets::TEXT } else { color },
        );
        ui.painter().vline(
            rect.right() - 0.5,
            rect.y_range(),
            Stroke::new(1.0_f32, Color32::from_gray(215)),
        );
        x += w;
    }
    ui.painter().hline(
        r.x_range(),
        r.bottom() - 0.5,
        Stroke::new(1.0_f32, Color32::from_gray(215)),
    );
    if !header {
        resp.context_menu(|ui| {
            if ui.button("Copy row").clicked() {
                ui.ctx().copy_text(
                    cols.iter()
                        .filter(|p| p.0 != ">")
                        .map(|p| p.0)
                        .collect::<Vec<_>>()
                        .join("\t"),
                );
                ui.close_menu();
            }
        });
    }
    resp
}

pub(crate) fn show_error(ui: &mut Ui, error: &mut Option<String>) {
    if let Some(msg) = error.as_deref() {
        let mut clear = false;
        ui.horizontal(|ui| {
            clear = ui.small_button("x").on_hover_text("Dismiss").clicked();
            ui.add(egui::Label::new(RichText::new(msg).color(Color32::DARK_RED)).truncate())
                .on_hover_text(msg);
        });
        if clear {
            *error = None;
        }
    }
}

fn display_hex(value: usize) -> String {
    format!("{value:08x}")
}

#[derive(Default)]
struct YaraDialog {
    started: bool,
    folder: PathBuf,
    pending: Option<Pending<YaraData>>,
    report: Option<YaraData>,
    selected: Option<usize>,
    selected_match: Option<usize>,
    source: Vec<String>,
    highlight: Option<usize>,
    goto_line: bool,
    split_y: f32,
    split_x: f32,
    collapsed: std::collections::BTreeSet<String>,
    error: Option<String>,
    diagnostic: usize,
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    revision: usize,
    #[cfg(windows)]
    native_errors: strata_winui::YaraModalStack,
}

#[derive(Default)]
struct YaraData {
    matches: Vec<yara::YaraMatch>,
    groups: Vec<(String, Vec<usize>)>,
    diagnostics: Vec<String>,
    status: String,
}
impl YaraData {
    fn new(matches: Vec<yara::YaraMatch>, diagnostics: Vec<String>, status: String) -> Self {
        let mut map = std::collections::BTreeMap::new();
        let mut groups = Vec::<(String, Vec<usize>)>::new();
        for (i, item) in matches.iter().enumerate() {
            let slot = *map.entry(&item.namespace).or_insert_with(|| {
                groups.push((item.namespace.clone(), vec![]));
                groups.len() - 1
            });
            groups[slot].1.push(i);
        }
        Self {
            matches,
            groups,
            diagnostics,
            status,
        }
    }
    fn text(&self) -> String {
        let mut output = String::new();
        for (name, items) in &self.groups {
            output.push_str(name);
            output.push_str("\r\n");
            for &i in items {
                output.push_str("    ");
                output.push_str(&self.matches[i].id);
                output.push_str("\r\n");
            }
        }
        output
    }
}

fn scan_yara(data: &[u8], path: &Path) -> Result<YaraData, String> {
    let result = yara::scan_dialog(data, path);
    let diagnostics = result
        .diagnostics
        .iter()
        .filter(|d| d.is_error)
        .map(|d| {
            let file = if path.is_file() || d.file.is_empty() || Path::new(&d.file) == path {
                path.to_owned()
            } else {
                path.join(&d.file)
            };
            let line = d.line.map(|line| format!("[{line}] ")).unwrap_or_default();
            format!(
                "{}: {line}{}",
                file.to_string_lossy().replace('\\', "/"),
                d.message
            )
        })
        .collect();
    let status = format!(
        "{} rules, {} matches, {} msec",
        result.rule_count,
        result.matches.len(),
        result.elapsed_ms
    );
    Ok(YaraData::new(result.matches, diagnostics, status))
}

fn source_lines(
    root: &Path,
    item: &yara::YaraMatch,
) -> Result<(Vec<String>, Option<usize>), String> {
    let name = Path::new(&item.source_file);
    if name.as_os_str().is_empty() {
        return Ok((Vec::new(), None));
    }
    let mut path = if root.is_file() {
        root.parent().ok_or("Missing rules directory")?.to_owned()
    } else {
        root.to_owned()
    };
    let mut components = name.components().peekable();
    while let Some(c) = components.next() {
        let Component::Normal(s) = c else {
            return Err("Invalid rules file path".into());
        };
        if s.to_string_lossy().contains(':') {
            return Err("Invalid rules file name".into());
        }
        path.push(s);
        if !catalog::plain(&path, components.peek().is_some()) {
            return Err("Rules source is not a regular local file.".into());
        }
    }
    let text = catalog::read_text(&path, 4 * 1024 * 1024)?;
    let mut lines = Vec::new();
    let mut selected = None;
    for (i, line) in text.lines().take(100_000).enumerate() {
        let mut words = line
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|part| !part.is_empty());
        if words.any(|name| name == "rule") && words.next() == Some(item.id.as_str()) {
            selected = Some(i);
        }
        let mut line: String = line
            .chars()
            .take(8192)
            .filter(|c| !c.is_control() || *c == '\t')
            .collect();
        if line.contains('\t') {
            line = line.replace('\t', "          ");
        }
        lines.push(line);
    }
    Ok((lines, selected))
}

fn rules_directory(path: &Path) -> Result<PathBuf, String> {
    let mut path = std::path::absolute(path).map_err(|e| e.to_string())?;
    if !profile::local_absolute(&path) {
        return Err("Choose a local YARA rules directory.".into());
    }
    if catalog::plain(&path, false) {
        path.pop();
    }
    if !catalog::plain(&path, true) {
        return Err("The rules directory does not exist or is a link.".into());
    }
    Ok(path)
}

// Both the main YARA engine and the advanced inspector open the configured
// directory, never the JavaScript editor or the file currently being scanned.
pub(crate) fn open_rules(path: &Path) -> Result<(), String> {
    let path = rules_directory(path)?;
    #[cfg(target_os = "windows")]
    let command =
        PathBuf::from(std::env::var_os("SystemRoot").ok_or("Windows directory unavailable")?)
            .join("explorer.exe");
    #[cfg(target_os = "macos")]
    let command = "/usr/bin/open";
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let command = "/usr/bin/xdg-open";
    // Only the explicit Rules button opens the verified directory. Never use
    // the scanned target as an executable, shell input, or command argument.
    std::process::Command::new(command)
        .arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

impl YaraDialog {
    fn scan(&mut self, ctx: &egui::Context, report: &Report, path: &Path) {
        if self.pending.is_some() {
            return;
        }
        self.started = true;
        self.folder = path.to_owned();
        self.error = None;
        self.report = None;
        self.selected = None;
        self.selected_match = None;
        self.source.clear();
        self.highlight = None;
        self.goto_line = false;
        self.diagnostic = 0;
        #[cfg(any(debug_assertions, feature = "gui-capture"))]
        {
            self.revision = self.revision.wrapping_add(1);
        }
        #[cfg(windows)]
        self.native_errors.active(None);
        self.collapsed.clear();
        let dir = self.folder.clone();
        match Pending::start(ctx, report, move |b| scan_yara(b, &dir)) {
            Ok(job) => self.pending = Some(job),
            Err(e) => self.error = Some(e),
        }
    }

    fn select(&mut self, idx: Option<usize>) {
        #[cfg(any(debug_assertions, feature = "gui-capture"))]
        {
            self.revision = self.revision.wrapping_add(1);
        }
        self.selected = idx;
        self.selected_match = None;
        self.source.clear();
        self.highlight = None;
        self.goto_line = false;
        if let Some(record) = idx.and_then(|i| self.report.as_ref()?.matches.get(i)) {
            match source_lines(&self.folder, record) {
                Ok((lines, n)) => {
                    self.source = lines;
                    self.highlight = n;
                    self.goto_line = true;
                }
                Err(e) => self.error = Some(e),
            }
        }
    }

    fn draw(&mut self, ui: &mut Ui, report: &Report, path: &Path, icons: &Icons) -> Option<Action> {
        self.prepare(ui.ctx(), report, path);
        let busy = self.pending.is_some();
        let mut action = None;
        let mut do_scan = false;
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(43., 23.), Sense::hover());
            let rules = icons.button(ui, r, "", "Rules", !busy);
            if rules.clicked() {
                self.error = open_rules(path).err();
            }
            rules.on_hover_ui(|ui| {
                ui.label(path.display().to_string());
                if let Some(data) = &self.report {
                    ui.label(&data.status);
                    if !data.diagnostics.is_empty() {
                        ui.label("Options > Scan > YARA selects the rules folder.");
                        for msg in data.diagnostics.iter().take(3) {
                            ui.label(msg);
                        }
                    }
                }
            });
            if busy {
                ui.spinner();
                ui.label("Scanning...");
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                do_scan = tool(ui, icons, "Search", "Scan", 60., !busy);
                if tool(
                    ui,
                    icons,
                    "Save",
                    "Save",
                    60.,
                    self.report.is_some() && !busy,
                ) && let Some(r) = &self.report
                {
                    self.error = save_new(report, "YARA", "txt", r.text().as_bytes()).err();
                }
            });
        });
        if do_scan {
            self.scan(ui.ctx(), report, path);
        }
        show_error(ui, &mut self.error);
        let all = ui.available_rect_before_wrap();
        if self.split_y == 0. {
            self.split_y = 0.47;
        }
        let (tree, details) = divider(ui, all, true, &mut self.split_y);
        let (source, hits) = divider(ui, details, false, &mut self.split_x);
        let mut change = None;
        body(ui, tree, "yara-tree", |ui| {
            let Some(data) = &self.report else {
                return;
            };
            let mut rows = Vec::with_capacity(data.groups.len() + data.matches.len());
            for (g, (name, indices)) in data.groups.iter().enumerate() {
                rows.push((g, None));
                if !self.collapsed.contains(name) {
                    rows.extend(indices.iter().map(|&i| (g, Some(i))));
                }
            }
            ScrollArea::vertical()
                .id_salt("rules")
                .auto_shrink([false, false])
                .show_rows(ui, 15., rows.len(), |ui, range| {
                    for &(g, idx) in &rows[range] {
                        let name = &data.groups[g].0;
                        let label = idx.map_or(name.as_str(), |i| data.matches[i].id.as_str());
                        let (r, response) =
                            ui.allocate_exact_size(vec2(ui.available_width(), 15.), Sense::click());
                        let selected = idx.is_some() && idx == self.selected;
                        if selected || response.hovered() {
                            ui.painter().rect_filled(
                                r,
                                0,
                                if selected {
                                    widgets::HIGHLIGHT
                                } else {
                                    Color32::from_gray(240)
                                },
                            );
                        }
                        if idx.is_none() {
                            ui.painter().text(
                                r.left_center() + vec2(9., 0.),
                                Align2::CENTER_CENTER,
                                if self.collapsed.contains(name) {
                                    "▶"
                                } else {
                                    "▼"
                                },
                                FontId::proportional(9.),
                                Color32::DARK_GRAY,
                            );
                        }
                        ui.painter().with_clip_rect(r).text(
                            r.left_center() + vec2(if idx.is_some() { 42. } else { 22. }, 0.),
                            Align2::LEFT_CENTER,
                            label,
                            FontId::proportional(12.5),
                            if selected {
                                Color32::WHITE
                            } else {
                                widgets::TEXT
                            },
                        );
                        if response.clicked() {
                            if idx.is_none() && !self.collapsed.remove(name) {
                                self.collapsed.insert(name.clone());
                            }
                            change = Some(idx);
                        }
                        response.on_hover_text(&data.status);
                    }
                });
        });
        if let Some(idx) = change {
            self.select(idx);
        }
        let selected = self
            .selected
            .and_then(|n| self.report.as_ref()?.matches.get(n));
        let name = selected.map_or("", |r| r.namespace.as_str());
        let source_box =
            Rect::from_min_max(source.left_top() + vec2(0., 23.), source.right_bottom());
        widgets::inside(
            ui,
            Rect::from_min_size(source.min, vec2(source.width(), 23.)),
            "rule-name",
            |ui| {
                edit(ui, name, source.width(), "Rule name");
            },
        );
        body(ui, source_box, "rule-source", |ui| {
            let mut scroll = ScrollArea::both()
                .id_salt("rule-lines")
                .auto_shrink([false, false]);
            if self.goto_line {
                scroll =
                    scroll.vertical_scroll_offset(self.highlight.unwrap_or_default() as f32 * 16.);
                self.goto_line = false;
            }
            scroll.show_rows(ui, 16., self.source.len(), |ui, range| {
                for i in range {
                    let mut line = RichText::new(&self.source[i]).monospace();
                    if self.highlight == Some(i) {
                        line = line.background_color(Color32::from_gray(243));
                    }
                    ui.allocate_ui_with_layout(
                        vec2(1., 16.),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.add_space(4.);
                            ui.add(egui::Label::new(line).extend().selectable(true));
                        },
                    );
                }
            });
        });
        body(ui, hits, "yara-matches", |ui| {
            row(
                ui,
                &[("Offset", 120.), ("Size", 80.), ("Name", 0.), ("", 35.)],
                true,
                false,
            );
            if let Some(record) = selected {
                if record.patterns_truncated {
                    ui.colored_label(Color32::DARK_RED, "Additional matches were omitted.");
                }
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show_rows(ui, 20., record.patterns.len(), |ui, range| {
                        for i in range {
                            let hit = &record.patterns[i];
                            let response = row(
                                ui,
                                &[
                                    (&format!("0x{:x}", hit.offset), -120.),
                                    (&format!("0x{:x}", hit.length), -80.),
                                    (&hit.id, 0.),
                                    (">", 35.),
                                ],
                                false,
                                self.selected_match == Some(i),
                            );
                            if response.clicked() {
                                self.selected_match = Some(i);
                                #[cfg(any(debug_assertions, feature = "gui-capture"))]
                                {
                                    self.revision = self.revision.wrapping_add(1);
                                }
                            }
                            if (response.double_clicked()
                                || response.clicked()
                                    && response
                                        .interact_pointer_pos()
                                        .is_some_and(|p| p.x >= response.rect.right() - 36.))
                                && (hit.offset as u64) < report.stamp.len
                            {
                                action = Some(Action::OpenHex(hit.offset as u64));
                            }
                        }
                    });
            }
        });
        ui.advance_cursor_after_rect(all);
        action
    }
}

include!("original_table.rs");
include!("original_plot.rs");
include!("original_regions.rs");
include!("original_format.rs");
include!("binary_signatures.rs");
include!("binary_pages.rs");
include!("binary_engines.rs");
include!("original_info.rs");

include!("original_dialog_tests.rs");

include!("original_options.rs");

include!("original_hex.rs");
#[cfg(any(debug_assertions, feature = "gui-capture"))]
impl OriginalDialogs {
    pub(crate) fn search_capture_state(&self) -> (bool, usize) {
        self.binary.search_capture()
    }

    pub(crate) fn map_capture_state(&self) -> (bool, usize) {
        if self.headers.started {
            return self.headers.structured_map_capture();
        }
        (false, self.binary.map_capture() as usize)
    }

    pub(crate) fn extractor_capture_state(&self) -> (bool, usize) {
        let stage = self.binary.extractor_revision() as usize;
        (stage & 1 != 0, stage)
    }

    pub(crate) fn pe_aux_open(&self) -> bool {
        self.imports.aux.is_open()
    }

    pub(crate) fn import_capture_state(&self) -> (bool, usize) {
        let (busy, rev) = self.imports.capture();
        (busy || self.headers.pending.is_some(), rev)
    }

    pub(crate) fn binary_signature_capture_state(&self) -> (bool, usize) {
        self.binary_signatures.capture_state()
    }

    pub(crate) fn yara_capture_state(&self) -> (bool, usize) {
        (self.yara.pending.is_some(), self.yara.revision)
    }
}

impl OriginalDialogs {
    pub(crate) fn dismiss_import(&mut self) -> bool {
        self.imports.dismiss()
    }

    /// Esc or a close request must consume only the active compiler error.
    /// The format tool window stays open until the user dismisses every error.
    pub(crate) fn dismiss_modal(&mut self) -> bool {
        if self.yara.current_diagnostic().is_none() {
            return false;
        }
        self.yara.diagnostic += 1;
        true
    }
}
impl YaraDialog {
    fn current_diagnostic(&self) -> Option<&str> {
        let messages = &self.report.as_ref()?.diagnostics;
        let index = messages
            .len()
            .checked_sub(self.diagnostic.saturating_add(1))?;
        messages.get(index).map(String::as_str)
    }
}

include!("original_yara_modal.rs");
