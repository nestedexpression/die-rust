//! Flatten the original scan records into a virtualized, collapsible tree.
//! Formatting follows XScanEngine::createTypeString and createResultStringEx.
use super::*;
use crate::widgets::{self, EDGE, HIGHLIGHT, TEXT, inside};
use egui::{Align2, Rect, Stroke, pos2};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

#[derive(Default)]
pub(super) struct Tree {
    nodes: Vec<Node>,
    visible: Vec<usize>,
    collapsed: BTreeSet<usize>,
    selected: Option<usize>,
    layout: Option<(Engine, bool, bool, bool)>,
    info: Option<(String, String)>,
    info_override: Option<String>,
}
struct Node {
    depth: usize,
    branch: bool,
    title: String,
    name: String,
    source: String,
    kind: String,
    color: Color32,
    bg: Option<Color32>,
}
impl Node {
    fn header(depth: usize, title: String) -> Self {
        Self {
            depth,
            branch: true,
            title,
            name: String::new(),
            source: String::new(),
            kind: String::new(),
            color: TEXT,
            bg: None,
        }
    }
}
fn class(row: &Value) -> String {
    string(&row["kind"])
        .trim_start_matches(['~', '!'])
        .to_ascii_lowercase()
}
fn priority(row: &Value) -> u16 {
    match class(row).as_str() {
        "operation system" | "operating system" | "virtual machine" => 10,
        "format" => 12,
        "platform" | "dos extender" => 14,
        "linker" => 20,
        "compiler" => 30,
        "language" => 40,
        "library" => 50,
        "tool" | "pe tool" | "apk tool" | "sign tool" => 60,
        "protector" | "crypter" | "virus" | "malware" | "trojan" => 70,
        ".net obfuscator" | "apk obfuscator" | "jar obfuscator" => 80,
        "protection" | "dongle protection" => 90,
        "packer" | ".net compressor" => 100,
        "joiner" => 110,
        "installer" | "sfx" => 120,
        "debug data" => 200,
        _ => 1000,
    }
}
pub(crate) fn default_color(kind: &str) -> [u8; 3] {
    let c = color(&serde_json::json!({"kind":kind})).0;
    [c.r(), c.g(), c.b()]
}
fn color(row: &Value) -> (Color32, Option<Color32>) {
    let value = match class(row).as_str() {
        "operation system" | "operating system" | "virtual machine" | "platform"
        | "dos extender" | "os" => [128, 128, 0],
        "language" => [0, 128, 128],
        "protection" => [128, 0, 0],
        "packer" | "protector" | "crypter" | "cryptor" | "obfuscator" | "joiner"
        | "dongle protection" | ".net obfuscator" | "apk obfuscator" | "jar obfuscator"
        | "compressor" => [255, 0, 0],
        "format" | "installer" | "sfx" | "archive" | "pe tool" | "apk tool" | "game engine" => {
            [0, 128, 0]
        }
        "sign tool" | "certificate" | "licensing" => [128, 128, 128],
        "corrupted data" | "personal data" | "author" => [128, 0, 0],
        "virus" | "trojan" | "malware" => {
            return (Color32::WHITE, Some(Color32::from_rgb(128, 0, 0)));
        }
        "debug" | "debug data" => [0, 0, 128],
        _ => [0, 0, 0],
    };
    (Color32::from_rgb(value[0], value[1], value[2]), None)
}
fn result(row: &Value, engine: Engine, depth: usize, format: bool) -> Node {
    let mut name = string(&row["name"]);
    let mut source = string(&row["rule"]);
    let mut label = String::new();
    if engine == Engine::Yara {
        name = string(&row["id"]);
        source = string(&row["source_file"]);
        label.push_str(&name);
        let tags = items(&row["tags"])
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        if !tags.is_empty() {
            label.push_str(&format!(" [{tags}]"));
        }
    } else if engine == Engine::Peid {
        label.push_str(&name);
    } else {
        let kind = row["kind"].as_str().unwrap_or("");
        let space = if format { " " } else { "" };
        if kind.starts_with('~') || row["heuristic"] == true {
            label.push_str("(Heur)");
            label.push_str(space);
        } else if kind.starts_with('!') || row["aggressive"] == true {
            label.push_str("(A-Heur)");
            label.push_str(space);
        }
        let mut chars = kind.trim_start_matches(['~', '!']).chars();
        if let Some(first) = chars.next() {
            label.extend(first.to_uppercase());
            label.push_str(chars.as_str());
            label.push_str(": ");
        }
        label.push_str(&name);
        let info = if row["options"].is_null() {
            &row["info"]
        } else {
            &row["options"]
        };
        for (value, l, r) in [(&row["version"], '(', ')'), (info, '[', ']')] {
            if let Some(s) = value.as_str().filter(|v| !v.is_empty()) {
                label.push_str(space);
                label.push(l);
                label.push_str(s);
                label.push(r);
            }
        }
    }
    let (color, bg) = color(row);
    Node {
        depth,
        branch: false,
        title: label.replace(['\r', '\n', '\t'], " "),
        name,
        source,
        kind: class(row),
        color,
        bg,
    }
}
fn hex(n: u64) -> String {
    let width = format!("{n:x}").len().div_ceil(2).max(2) * 2;
    format!("0x{n:0width$x}")
}
fn label(v: &Value) -> String {
    let t = &v["format"];
    let family = t["format"].as_str().unwrap_or("Binary");
    match family {
        "PE" | "ELF" => format!("{}{}", family, t["bitness"].as_u64().unwrap_or(32)),
        "MACH" => format!("Mach-O{}", t["bitness"].as_u64().unwrap_or(32)),
        "MACHOFAT" => "Mach-O FAT".into(),
        "JavaClass" => "Java Class".into(),
        "PYC" => "Python Bytecode".into(),
        _ => family.into(),
    }
}
fn part_name(child: &Value, format: bool) -> String {
    let s = if format { " " } else { "" };
    let mut title = string(&child["part"]);
    if let Some(method) = child["method"].as_str().filter(|v| !v.is_empty()) {
        title.push_str(&format!("{s}[{method}]"));
    }
    title.push_str(": ");
    title.push_str(&label(&child["report"]));
    if let Some(name) = child["name"].as_str().filter(|v| !v.is_empty()) {
        title.push_str(&format!("{s}(\"{name}\")"));
    }
    let offset = hex(child["offset"].as_u64().unwrap_or_default());
    let size = hex(child["report"]["size"].as_u64().unwrap_or_default());
    title.push_str(&format!("{s}[Offset{s}={s}{offset},{s}Size{s}={s}{size}]"));
    title.replace(['\r', '\n', '\t'], " ")
}
impl Engine {
    pub(super) fn resolved(self, report: Option<&Report>) -> Self {
        if self != Self::Automatic {
            return self;
        }
        if let Some(r) = report {
            if r.value["engine"].as_str() == Some("NFD")
                || !items(&r.value["nfd"]).is_empty()
                || matches!(
                    r.value["format"]["format"].as_str(),
                    Some("DEX" | "MACH" | "MACHOFAT" | "JAR" | "APK" | "APKS" | "IPA")
                )
            {
                return Self::Nfd;
            }
        }
        Self::Die
    }
}
impl Tree {
    fn append(&mut self, v: &Value, title: String, depth: usize) {
        if depth > 16 || self.nodes.len() >= 100_000 {
            return;
        }
        let (engine, format, hide, sort) = self.layout.unwrap();
        let key = match engine {
            Engine::Yara => "yara",
            Engine::Peid => "peid",
            Engine::Nfd if v["nfd"].is_array() => "nfd",
            _ => "signatures",
        };
        let idx = self.nodes.len();
        self.nodes.push(Node::header(depth, title));
        let mut rows: Vec<_> = model::matches(&v[key]).iter().collect();
        if sort {
            rows.sort_by_cached_key(|r| priority(r));
        }
        for row in rows {
            if hide && class(row) == "unknown" {
                continue;
            }
            if self.nodes.len() >= 100_000 {
                break;
            }
            self.nodes.push(result(row, engine, depth + 1, format));
        }
        if self.nodes.len() == idx + 1 && !hide && matches!(engine, Engine::Die | Engine::Nfd) {
            self.nodes.push(result(
                &serde_json::json!({"kind":"Unknown","name":"Unknown"}),
                engine,
                depth + 1,
                format,
            ));
        }
        for child in items(&v["children"]) {
            self.append(&child["report"], part_name(child, format), depth + 1);
        }
        if self.nodes.len() == idx + 1 {
            if hide {
                self.nodes.pop();
            } else {
                self.nodes[idx].branch = false;
            }
        }
    }
    fn setup(&mut self, r: &Report, engine: Engine, format: bool, hide: bool, sort: bool) {
        let key = (engine, format, hide, sort);
        if self.layout == Some(key) {
            return;
        }
        *self = Self {
            layout: Some(key),
            ..Self::default()
        };
        if !r.flags.nfd && !r.flags.peid && !r.flags.yara && !r.flags.signatures {
            return;
        }
        let roots = items(&r.value["alternates"]);
        if r.flags.all_types && !roots.is_empty() {
            for root in roots {
                self.append(root, label(root), 0);
            }
        } else {
            self.append(&r.value, r.raw_label.clone(), 0);
        }
        self.refresh();
    }
    fn refresh(&mut self) {
        self.visible.clear();
        let mut hidden = None;
        for (i, n) in self.nodes.iter().enumerate() {
            if hidden.is_some_and(|d| n.depth > d) {
                continue;
            }
            self.visible.push(i);
            hidden = self.collapsed.contains(&i).then_some(n.depth);
        }
    }
    fn toggle(&mut self, i: usize) {
        if !self.collapsed.remove(&i) {
            self.collapsed.insert(i);
        }
        self.refresh();
    }
}

struct ActionRequest {
    source: Option<String>,
    details: Option<(String, String)>,
    open: Option<Dialog>,
}

impl Inspector {
    pub(super) fn results(&mut self, ui: &mut Ui, r: Rect) {
        let active = self.report.is_some();
        ui.painter().rect(
            r,
            0,
            if active {
                Color32::WHITE
            } else {
                widgets::WINDOW
            },
            Stroke::new(1.0_f32, EDGE),
            egui::StrokeKind::Inside,
        );
        let Some(report) = self.report.as_deref() else {
            return;
        };
        let engine = self.classic.engine.resolved(Some(report));
        let tree = &mut self.classic.tree;
        tree.setup(
            report,
            engine,
            self.classic.format_results,
            self.classic.hide_unknown,
            self.classic.sort_results,
        );
        let mut request = ActionRequest {
            source: None,
            details: None,
            open: None,
        };
        let mut toggle = None;
        let mut selected = tree.selected;
        let highlight = self.classic.highlight;
        let palette = &self.classic.preferences.scan_colors;
        let tree_font = self.classic.preferences.font(2);
        let height = (tree_font.size + 3.).max(15.);
        let inner = r.shrink(1.);
        inside(ui, inner, "result-tree", |ui| {
            ui.spacing_mut().item_spacing = vec2(0., 0.);
            let mut scroll = egui::ScrollArea::vertical()
                .id_salt("records")
                .auto_shrink([false, false]);
            if let Some(idx) = selected.filter(|_| !ui.ctx().wants_keyboard_input()) {
                if ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::C)) {
                    ui.ctx().copy_text(tree.nodes[idx].title.clone());
                }
                if let Some(current) = tree.visible.iter().position(|&i| i == idx) {
                    let down = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown));
                    let up = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp));
                    if up || down {
                        let next = if down {
                            (current + 1).min(tree.visible.len() - 1)
                        } else {
                            current.saturating_sub(1)
                        };
                        selected = Some(tree.visible[next]);
                        scroll =
                            scroll.vertical_scroll_offset((next.saturating_sub(3) * 15) as f32);
                    }
                }
                let expand = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowRight));
                let collapse = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowLeft));
                if tree.nodes[idx].branch
                    && ((expand && tree.collapsed.contains(&idx))
                        || (collapse && !tree.collapsed.contains(&idx)))
                {
                    toggle = Some(idx);
                }
            }
            scroll.show_rows(ui, height, tree.visible.len(), |ui, range| {
                for &idx in &tree.visible[range] {
                    let node = &tree.nodes[idx];
                    let (rr, response) = ui.allocate_exact_size(
                        vec2(ui.available_width(), height),
                        egui::Sense::click(),
                    );
                    let chosen = selected == Some(idx);
                    let color = if chosen {
                        Color32::WHITE
                    } else if highlight {
                        palette
                            .get(&node.kind)
                            .map_or(node.color, |c| Color32::from_rgb(c[0], c[1], c[2]))
                    } else {
                        TEXT
                    };
                    let p = ui.painter();
                    if chosen {
                        p.rect_filled(rr, 0, HIGHLIGHT);
                    } else if response.hovered() {
                        p.rect_filled(rr, 0, Color32::from_rgb(231, 244, 253));
                    } else if let Some(bg) = node.bg.filter(|_| highlight) {
                        p.rect_filled(rr, 0, bg);
                    }
                    let x = rr.left() + node.depth as f32 * 20.;
                    if node.branch {
                        let c = pos2(x + 10., rr.center().y);
                        let pts = if tree.collapsed.contains(&idx) {
                            [[-2., -4.], [2., 0.], [-2., 4.]]
                        } else {
                            [[-4., -2.], [4., -2.], [0., 2.]]
                        };
                        p.add(egui::Shape::convex_polygon(
                            pts.into_iter().map(|d| c + vec2(d[0], d[1])).collect(),
                            if chosen {
                                color
                            } else {
                                Color32::from_gray(95)
                            },
                            Stroke::NONE,
                        ));
                    }
                    let marks = !node.name.is_empty()
                        && matches!(engine, Engine::Die | Engine::Yara | Engine::Nfd);
                    let right = if marks { rr.right() - 82. } else { rr.right() };
                    let clip = Rect::from_min_max(rr.min, pos2(right, rr.bottom()));
                    let bg = if chosen {
                        HIGHLIGHT
                    } else if response.hovered() {
                        Color32::from_rgb(231, 244, 253)
                    } else {
                        node.bg.filter(|_| highlight).unwrap_or(Color32::WHITE)
                    };
                    widgets::text(
                        &p.with_clip_rect(clip.intersect(ui.clip_rect())),
                        pos2(x + 23., rr.center().y),
                        Align2::LEFT_CENTER,
                        &node.title,
                        tree_font.clone(),
                        color,
                        bg,
                    );
                    if marks {
                        for (i, mark) in ["S", "?"].into_iter().enumerate() {
                            widgets::text(
                                p,
                                pos2(right + 18. + i as f32 * 35., rr.center().y),
                                Align2::CENTER_CENTER,
                                mark,
                                tree_font.clone(),
                                color,
                                bg,
                            );
                        }
                    }
                    if response.clicked() || response.secondary_clicked() {
                        selected = Some(idx);
                    }
                    if response.clicked() {
                        let px = response.interact_pointer_pos().map_or(rr.left(), |p| p.x);
                        if node.branch && (px < x + 20. || response.double_clicked()) {
                            toggle = Some(idx);
                        }
                        if !node.name.is_empty()
                            && ((marks && px > right) || response.double_clicked())
                        {
                            if marks && px > right && px < right + 35. && !node.source.is_empty() {
                                request.source = Some(
                                    node.source
                                        .rsplit(['/', '\\'])
                                        .next()
                                        .unwrap_or_default()
                                        .into(),
                                );
                                request.open = Some(Dialog::Signatures);
                            } else {
                                request.details = Some((node.name.clone(), node.title.clone()));
                                request.open = Some(Dialog::Details);
                            }
                        }
                    }
                    response.context_menu(|ui| {
                        if ui.button(format!("Copy as \"{}\"", node.title)).clicked() {
                            ui.ctx().copy_text(node.title.clone());
                            ui.close_menu();
                        }
                    });
                    response.on_hover_text(&node.title);
                }
            });
        });
        tree.selected = selected;
        if let Some(i) = toggle {
            tree.toggle(i);
        }
        if let Some(data) = request.details {
            tree.info_override = self
                .classic
                .preferences
                .info_dir
                .as_deref()
                .and_then(|root| {
                    // No signature-provided name is ever interpreted as a path.
                    // Read a restricted local info table only on an explicit click.
                    if !catalog::plain(root, true) {
                        return None;
                    }
                    let raw = catalog::read_text(&root.join("info.json"), 2 * 1024 * 1024).ok()?;
                    let docs: BTreeMap<String, String> = serde_json::from_str(&raw).ok()?;
                    docs.get(&data.0.to_lowercase()).cloned()
                });
            tree.info = Some(data);
        }
        if let Some(source) = request.source {
            self.classic.catalog.query = source;
        }
        if let Some(dialog) = request.open {
            self.show(dialog);
        }
    }
    pub(super) fn detection_info_window(&mut self, ctx: &egui::Context) {
        // Original archive info/html, decoded as inert text only. Lookups
        // never turn a signature-provided name into a filesystem pathname.
        static DOCS: LazyLock<BTreeMap<String, String>> = LazyLock::new(|| {
            serde_json::from_str(include_str!("info.json")).expect("built-in info table")
        });
        let Some((name, description)) = &self.classic.tree.info else {
            self.classic.dialog = None;
            return;
        };
        let mut close = false;
        let mut content = |ui: &mut Ui| {
            ui.strong(description);
            ui.separator();
            if let Some(text) = self
                .classic
                .tree
                .info_override
                .as_ref()
                .or_else(|| DOCS.get(&name.to_lowercase()))
            {
                egui::ScrollArea::vertical()
                    .max_height((ui.available_height() - 34.).max(60.))
                    .show(ui, |ui| {
                        ui.add(egui::Label::new(text).wrap().selectable(true));
                    });
            } else {
                ui.label("No local description. An online search shares this detection name with Google, not the file.");
                if ui.button(format!("Search Google for \"{name}\"")).clicked() {
                    let query: String = name
                        .as_bytes()
                        .iter()
                        .map(|n| format!("%{n:02X}"))
                        .collect();
                    ui.ctx().open_url(egui::OpenUrl::new_tab(format!(
                        "https://www.google.com/search?q={query}"
                    )));
                }
            }
            ui.horizontal(|ui| {
                if ui.button("Copy").clicked() {
                    ui.ctx().copy_text(description.clone());
                }
                close = ui.button("Close").clicked();
            });
        };
        if ctx.viewport_id() == egui::ViewportId::ROOT {
            egui::Window::new("Information")
                .collapsible(false)
                .default_size([535., 290.])
                .show(ctx, &mut content);
        } else {
            egui::CentralPanel::default().show(ctx, &mut content);
        }
        if close {
            self.classic.dialog = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn original_detection_format_and_colors() {
        let os = result(
            &json!({"kind":"operation system","name":"Windows","version":"XP","options":"I386, 32-bit"}),
            Engine::Die,
            1,
            true,
        );
        assert_eq!(os.title, "Operation system: Windows (XP) [I386, 32-bit]");
        assert_eq!(os.color, Color32::from_rgb(128, 128, 0));
        let h = result(
            &json!({"kind":"~language","name":"ASMx86"}),
            Engine::Die,
            1,
            true,
        );
        assert_eq!(h.title, "(Heur) Language: ASMx86");
        assert_eq!(h.color, Color32::from_rgb(0, 128, 128));
        let row = result(
            &json!({"kind":"~protection","name":"Generic","options":"Only one section"}),
            Engine::Die,
            1,
            false,
        );
        assert_eq!(row.title, "(Heur)Protection: Generic[Only one section]");
        assert_eq!(row.color, Color32::from_rgb(128, 0, 0));
    }
    #[test]
    fn nested_records_collapse_independently() {
        let mut tree = Tree {
            layout: Some((Engine::Die, true, false, true)),
            ..Default::default()
        };
        let v = json!({"signatures":[{"name":"Zip","kind":"archive"}],"children":[{"part":"Archive record","offset":12,"method":"deflate","name":"A.txt","report":{"format":{"format":"Binary"},"size":343,"signatures":[{"kind":"format","name":"Text"}]}}]});
        tree.append(&v, "ZIP".into(), 0);
        tree.refresh();
        assert_eq!(tree.visible, vec![0, 1, 2, 3]);
        assert_eq!(
            tree.nodes[2].title,
            "Archive record [deflate]: Binary (\"A.txt\") [Offset = 0x000c, Size = 0x0157]"
        );
        tree.toggle(2);
        assert_eq!(tree.visible, vec![0, 1, 2]);
        tree.toggle(0);
        assert_eq!(tree.visible, vec![0]);
        tree.toggle(0);
        assert_eq!(tree.visible, vec![0, 1, 2]);
    }
}

/// A secondary scanner uses the same result model as the main window.  Its
/// selection, expansion, scroll and source viewer remain private to the pane.
pub(super) struct InspectionRow {
    pub depth: usize,
    pub branch: bool,
    pub title: String,
    pub source: String,
    pub kind: String,
    pub color: Color32,
    pub bg: Option<Color32>,
    pub offset: Option<u64>,
}

pub(super) fn inspection_rows(
    v: &Value,
    title: String,
    engine: Engine,
    formatted: bool,
    hide_unknown: bool,
    sort: bool,
    all_types: bool,
) -> Vec<InspectionRow> {
    let mut tree = Tree {
        layout: Some((engine, formatted, hide_unknown, sort)),
        ..Tree::default()
    };
    let roots = items(&v["alternates"]);
    if all_types && !roots.is_empty() {
        for root in roots {
            tree.append(root, label(root), 0);
        }
    } else {
        tree.append(v, title, 0);
    }
    let mut offsets = BTreeMap::new();
    if engine == Engine::Nfd && !(all_types && !roots.is_empty()) {
        for entry in items(&v["nfd"]) {
            let key = result(entry, Engine::Nfd, 1, formatted).title;
            offsets
                .entry(key)
                .or_insert_with(std::collections::VecDeque::new)
                .push_back(entry["offset"].as_u64());
        }
    }
    tree.nodes
        .into_iter()
        .map(|node| {
            let offset = if !node.branch && node.depth == 1 {
                offsets
                    .get_mut(&node.title)
                    .and_then(|q| q.pop_front())
                    .flatten()
            } else {
                None
            };
            InspectionRow {
                depth: node.depth,
                branch: node.branch,
                title: node.title,
                source: node.source,
                kind: node.kind,
                color: node.color,
                bg: node.bg,
                offset,
            }
        })
        .collect()
}
