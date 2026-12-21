// Format tool windows use one persistent navigation tree, as in DialogMultiFormats.
pub(crate) fn select_combo(
    ui: &mut Ui,
    id: &str,
    label: &str,
    width: f32,
    draw: impl FnOnce(&mut Ui),
) {
    let (r, _) = ui.allocate_exact_size(vec2(width.max(12.), 23.), Sense::hover());
    widgets::combo(ui, r, id, label, draw);
}
fn field(ui: &mut Ui, text: &str, width: f32, bold: bool) {
    let (r, _) = ui.allocate_exact_size(vec2(width.max(12.), 23.), Sense::hover());
    widgets::field(ui, r, text, bold);
}

fn format_family(s: &str) -> &str {
    // Compressed streams, archives, documents and unsupported executable
    // families use the common Binary inspector, not a made-up new window.
    match s {
        "PE" | "ELF" | "MSDOS" | "MACH" | "DEX" | "NE" | "LE" | "LX" => s,
        _ => "Binary",
    }
}

fn default_tree_width(family: &str) -> f32 {
    match format_family(family) {
        "PE" => 248.,
        "Binary" => 224.,
        _ => 207.,
    }
}

/// PE seeds its splitter with 249 of 1326 logical points, then Qt
/// shares subsequent resize space in this ratio up to the tree's hint.
/// Binary keeps a fixed 224-point tree; dragged sizes always win.
fn preferred_tree_width(family: &str, area: Rect, manual: f32) -> f32 {
    if manual > 0. {
        manual
    } else if family == "PE" {
        ((area.width() - 4.) * 249. / 1326.).round().min(281.)
    } else {
        default_tree_width(family)
    }
}

fn format_bounds(area: Rect, preferred: f32) -> (Rect, Rect) {
    // Keep at least one usable column in each pane on very small clients.
    let width = preferred.round().clamp(72., (area.width() - 124.).max(72.));
    let mut tree = area;
    tree.max.x = tree.left() + width;
    let mut body = area;
    body.min.x = tree.right() + 4.;
    (tree, body)
}

// QCommonStyle::CT_ItemViewItem allows one clear pixel above and below
// the 16x16 decoration. This must also drive hit testing, paging and scrolling.
const NAV_ICON: f32 = 16.;
const NAV_ROW: f32 = NAV_ICON + 2.;
const NAV_INDENT: f32 = 20.;
const NAV_MARGIN: f32 = 3.;

fn tree_highlight(p: &egui::Painter, rect: Rect) {
    // Selected QTreeView rows use the Fusion highlight gradient. Only the
    // current, keyboard-focused row has this treatment.
    let mut fill = egui::epaint::Mesh::default();
    let top = Color32::from_rgb(25, 134, 220);
    let bottom = Color32::from_rgb(8, 127, 220);
    fill.colored_vertex(rect.left_top(), top);
    fill.colored_vertex(rect.right_top(), top);
    fill.colored_vertex(rect.left_bottom(), bottom);
    fill.colored_vertex(rect.right_bottom(), bottom);
    fill.add_triangle(0, 1, 2);
    fill.add_triangle(1, 2, 3);
    p.add(egui::Shape::mesh(fill));
    p.rect_stroke(
        rect,
        0,
        Stroke::new(1.0_f32, Color32::from_rgb(24, 130, 216)),
        egui::StrokeKind::Inside,
    );
}

fn binary_pane(dialog: Dialog) -> bool {
    matches!(
        dialog,
        Dialog::Info
            | Dialog::MemoryMap
            | Dialog::Metadata("Search" | "Extractor")
            | Dialog::Tab(Tab::Hashes | Tab::Entropy | Tab::Histogram)
    )
}

impl OriginalDialogs {
    /// A newly opened format window has its own tree, splitter and navigation
    /// history. Closing it must not preserve Back destinations for the next one.
    pub(crate) fn reset_format_shell(&mut self) {
        self.history.clear();
        self.cursor = 0;
        self.tree_split = 0.;
        self.collapsed.clear();
        self.headers = HeaderDialog::default();
        self.binary_die = BinaryEngineView::default();
        self.binary_nfd = BinaryEngineView::default();
        self.imports = pe_import::ImportPanel::default();
    }

    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    pub(crate) fn shell_capture_state(&self) -> (bool, usize, usize) {
        (
            self.collapsed.contains("Info"),
            self.cursor + 129 * self.collapsed.len(),
            self.tree_split.round() as usize,
        )
    }

    pub(crate) fn dismiss_binary_search(&mut self) -> bool {
        self.binary.dismiss_modal()
    }

    fn visit(&mut self, dialog: Dialog) {
        if self.history.get(self.cursor) == Some(&dialog) {
            return;
        }
        self.expose_branch(dialog);
        self.history.truncate(self.cursor + 1);
        self.history.push(dialog);
        if self.history.len() > 128 {
            // Keep the original launch page: Reload always returns there.
            self.history.remove(1);
        }
        self.cursor = self.history.len() - 1;
    }
    fn toolbar(&mut self, ui: &mut Ui, busy: bool) -> (Option<Dialog>, bool) {
        let mut choice = None;
        let mut reload =
            ui.is_enabled() && !busy && ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F5));
        // QHBoxLayout uses a 22 px button row with 6 px spacing. The surrounding
        // layout's 11 px margins belong to dialog_shell, not the content pane.
        let (row, _) = ui.allocate_exact_size(vec2(ui.available_width(), 22.), Sense::hover());
        // All eight FormatWidgets constructors use TextBesideIcon for
        // Refresh and IconOnly for the two history buttons. The .ui file's
        // literal angle brackets are fallbacks, not extra captions.
        let button = |ui: &mut Ui, x, w, key, text, enabled| {
            widgets::icon_button(
                ui,
                widgets::rect(row.left() + x, row.top(), w, 22.),
                key,
                text,
                enabled,
            )
        };
        reload |= button(ui, 0., 70., "Refresh", "Reload", !busy)
            .on_hover_text("Reload (F5)")
            .clicked();
        let back = button(ui, 76., 24., "Backward", "", self.cursor > 0)
            .on_hover_text("Back")
            .clicked();
        let next = button(
            ui,
            106.,
            24.,
            "Forward",
            "",
            self.cursor + 1 < self.history.len(),
        )
        .on_hover_text("Forward")
        .clicked();
        if back && self.cursor > 0 {
            self.cursor -= 1;
            choice = self.history.get(self.cursor).copied();
        } else if next && self.cursor + 1 < self.history.len() {
            self.cursor += 1;
            choice = self.history.get(self.cursor).copied();
        }
        let readonly = widgets::rect(row.right() - 74., row.top(), 74., 22.);
        let mut checked = true;
        if widgets::checkbox(ui, readonly, "Readonly", &mut checked)
            .on_hover_text("Read-only inspection. The source file cannot be edited.")
            .clicked()
        {
            // Do not turn a file inspector into a writer or grant file access.
            ui.ctx().request_repaint();
        }
        (choice, reload)
    }

    fn shell_layout(&mut self, ui: &mut Ui, area: Rect, name: &str) -> (Rect, Rect) {
        let (tree, _) = format_bounds(area, preferred_tree_width(name, area, self.tree_split));
        let grip = widgets::rect(tree.right(), area.top(), 4., area.height());
        let response = ui
            .interact(
                grip,
                ui.id().with("formats-splitter"),
                Sense::click_and_drag(),
            )
            .on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
        if response.dragged()
            && let Some(p) = response.interact_pointer_pos()
        {
            self.tree_split = format_bounds(area, p.x - area.left() - 2.).0.width();
        }
        if response.double_clicked() {
            self.tree_split = 0.;
        }
        let (tree, pane) = format_bounds(area, preferred_tree_width(name, area, self.tree_split));
        if area.height() > 35. {
            let start = area.center().y.round() - 7.;
            // Use one physical mesh for the embossed handle; a one-pixel
            // filled rect can be discarded by the rounded-rect tessellator.
            let mut handle = egui::epaint::Mesh::default();
            for index in 0..6 {
                let x = tree.right() + 2.;
                let y = start + index as f32 * 3.;
                handle.add_colored_rect(widgets::rect(x, y, 2., 2.), Color32::from_gray(245));
                handle.add_colored_rect(widgets::rect(x, y, 1., 1.), Color32::from_gray(187));
            }
            ui.painter().add(egui::Shape::mesh(handle));
        }
        (tree, pane)
    }

    fn expose_branch(&mut self, page: Dialog) {
        let parent = match page {
            Dialog::Tab(Tab::Yara | Tab::Signatures) | Dialog::Metadata("NFD" | "VirusTotal") => {
                Some("Info")
            }
            Dialog::Metadata("IMAGE_DIRECTORY_ENTRIES") => {
                self.collapsed.remove("IMAGE_NT_HEADERS");
                Some("IMAGE_OPTIONAL_HEADER")
            }
            Dialog::Metadata("IMAGE_FILE_HEADER" | "IMAGE_OPTIONAL_HEADER") => {
                Some("IMAGE_NT_HEADERS")
            }
            Dialog::Metadata("Section headers") => Some("Sections"),
            Dialog::Metadata("Import_Info") => Some("Import"),
            _ => self
                .headers
                .book
                .as_ref()
                .and_then(|b| b.pages.iter().find(|p| p.route == page))
                .and_then(|p| p.parent),
        };
        if let Some(key) = parent {
            self.collapsed.remove(key);
        }
    }

    fn import_nodes(&self, out: &mut Vec<FormatNode>) {
        out.push(FormatNode::new(
            "Import",
            0,
            Dialog::Tab(Tab::Imports),
            Some("Import"),
        ));
        if !self.collapsed.contains("Import") {
            out.push(FormatNode::new(
                "Info",
                1,
                Dialog::Metadata("Import_Info"),
                None,
            ));
        }
    }

    fn nodes(&self, r: &Report) -> Vec<FormatNode> {
        let mut out = vec![FormatNode::new("Info", 0, Dialog::Info, Some("Info"))];
        if !self.collapsed.contains("Info") {
            for (name, target) in [
                ("Nauz File Detector (NFD)", Dialog::Metadata("NFD")),
                ("Detect It Easy (DiE)", Dialog::Tab(Tab::Signatures)),
                ("Yara rules", Dialog::Tab(Tab::Yara)),
                ("VirusTotal", Dialog::Metadata("VirusTotal")),
            ] {
                out.push(FormatNode::new(name, 1, target, None));
            }
        }
        let family = r.value["format"]["format"].as_str().unwrap_or("Binary");
        for (name, target) in [
            ("Visualization", Dialog::Tab(Tab::Histogram)),
            ("Hex", Dialog::Tab(Tab::Hex)),
            ("Disasm", Dialog::Tab(Tab::Disassembly)),
            ("Hash", Dialog::Tab(Tab::Hashes)),
            ("Strings", Dialog::Tab(Tab::Strings)),
            ("Signatures", Dialog::Metadata("Signatures")),
            ("Memory map", Dialog::MemoryMap),
            ("Entropy", Dialog::Tab(Tab::Entropy)),
            ("Extractor", Dialog::Metadata("Extractor")),
            ("Search", Dialog::Metadata("Search")),
        ] {
            // dexwidget.cpp omits Disasm, not Search.
            if family != "DEX" || target != Dialog::Tab(Tab::Disassembly) {
                out.push(FormatNode::new(name, 0, target, None));
            }
        }
        if let Some(book) = self.headers.book.as_ref() {
            let parents: std::collections::BTreeSet<_> =
                book.pages.iter().filter_map(|p| p.parent).collect();
            for page in &book.pages {
                // IMAGE_DIRECTORY_ENTRY_IAT stays available in the directory
                // table; PEWidget does not add a separate IAT navigation leaf.
                if family == "PE" && page.route == Dialog::Metadata("IAT") {
                    continue;
                }
                if family == "PE" && page.route == Dialog::Tab(Tab::Imports) {
                    self.import_nodes(&mut out);
                    continue;
                }
                let key = match page.route {
                    Dialog::Tab(Tab::Sections) => Some("Sections"),
                    Dialog::Metadata(name) => Some(name),
                    _ => None,
                };
                if let Some(parent) = page.parent
                    && (self.collapsed.contains(parent)
                        || (parent == "IMAGE_OPTIONAL_HEADER"
                            && self.collapsed.contains("IMAGE_NT_HEADERS")))
                {
                    continue;
                }
                let depth = match page.parent {
                    None => 0,
                    Some("IMAGE_OPTIONAL_HEADER") => 2,
                    Some(_) => 1,
                };
                out.push(FormatNode::new(
                    &page.title,
                    depth,
                    page.route,
                    key.filter(|name| parents.contains(name)),
                ));
            }
        } else {
            // Complete the fixed skeleton immediately. Replace it with actual
            // parsed pages after the asynchronous read, including optional and
            // repeated sections. Blank or malformed data gets no fabricated rows.
            let mut add = |name: &'static str, depth, branch| {
                out.push(FormatNode::new(name, depth, Dialog::Metadata(name), branch))
            };
            match family {
                "PE" => {
                    add("Tools", 0, None);
                    add("IMAGE_DOS_HEADER", 0, None);
                    add("DOS stub", 0, None);
                    add("IMAGE_NT_HEADERS", 0, Some("IMAGE_NT_HEADERS"));
                    if !self.collapsed.contains("IMAGE_NT_HEADERS") {
                        add("IMAGE_FILE_HEADER", 1, None);
                        add("IMAGE_OPTIONAL_HEADER", 1, Some("IMAGE_OPTIONAL_HEADER"));
                        if !self.collapsed.contains("IMAGE_OPTIONAL_HEADER") {
                            add("IMAGE_DIRECTORY_ENTRIES", 2, None);
                        }
                    }
                    if !items(&r.value["format"]["sections"]).is_empty() {
                        out.push(FormatNode::new(
                            "Sections",
                            0,
                            Dialog::Tab(Tab::Sections),
                            Some("Sections"),
                        ));
                        if !self.collapsed.contains("Sections") {
                            out.push(FormatNode::new(
                                "Info",
                                1,
                                Dialog::Metadata("Section headers"),
                                None,
                            ));
                        }
                    }
                    if r.ribbon.pe_import_present {
                        self.import_nodes(&mut out);
                    }
                }
                "ELF" => add("Elf_Ehdr", 0, None),
                "MSDOS" => add("DOS_HEADER", 0, None),
                "MACH" => add(
                    if r.value["format"]["bitness"] == 64 {
                        "mach_header_64"
                    } else {
                        "mach_header"
                    },
                    0,
                    None,
                ),
                "DEX" => add("Header", 0, None),
                _ => {}
            }
        }
        out
    }

    fn tree(&mut self, ui: &mut Ui, area: Rect, dialog: Dialog, r: &Report) -> Option<Dialog> {
        let mut choice = None;
        let nodes = self.nodes(r);
        let target = nodes.iter().position(|n| n.dialog == dialog);
        body(ui, area, "format-nav", |ui| {
            let focus = ui.id().with("nav-focus");
            let focus_target = ui.interact(ui.max_rect(), focus, Sense::focusable_noninteractive());
            // Toolbar Back / Forward updates the cursor before the next page
            // is drawn. Qt returns keyboard focus to the PE Import tree item
            // on this transition; direct first-open remains inactive.
            if ui.is_enabled()
                && r.value["format"]["format"] == "PE"
                && self.history.get(self.cursor).is_some_and(|target| {
                    *target != dialog
                        && matches!(
                            target,
                            Dialog::Tab(Tab::Imports) | Dialog::Metadata("Import_Info")
                        )
                })
            {
                focus_target.request_focus();
            }
            // A native child can retain logical keyboard focus while another
            // window is active. Only paint the active highlight when foreground.
            let owns_keys = ui.is_enabled() && ui.memory(|m| m.has_focus(focus));
            let import_page = matches!(
                dialog,
                Dialog::Tab(Tab::Imports) | Dialog::Metadata("Import_Info")
            ) && r.value["format"]["format"] == "PE";
            let has_focus = owns_keys && (focus_target.has_focus() || import_page);
            if owns_keys {
                ui.memory_mut(|m| {
                    m.set_focus_lock_filter(
                        focus,
                        egui::EventFilter {
                            horizontal_arrows: true,
                            vertical_arrows: true,
                            ..Default::default()
                        },
                    )
                });
            }
            let font = self
                .tree_font
                .clone()
                .unwrap_or_else(|| FontId::proportional(12.));
            let row_height = NAV_ROW.max((font.size + 3.).ceil());
            let viewport_height = ui.available_height();
            let page_size = (viewport_height / row_height).floor().max(1.) as usize;
            let mut reveal = None;
            if owns_keys && let Some(i) = target {
                let input = ui.input_mut(|k| {
                    [
                        Key::ArrowUp,
                        Key::ArrowDown,
                        Key::ArrowRight,
                        Key::ArrowLeft,
                        Key::Home,
                        Key::End,
                        Key::PageUp,
                        Key::PageDown,
                    ]
                    .into_iter()
                    .find(|&key| k.consume_key(Modifiers::NONE, key))
                });
                match input {
                    Some(Key::ArrowUp) => reveal = Some(i.saturating_sub(1)),
                    Some(Key::ArrowDown) => reveal = Some((i + 1).min(nodes.len() - 1)),
                    Some(Key::Home) => reveal = Some(0),
                    Some(Key::End) => reveal = Some(nodes.len() - 1),
                    Some(Key::PageDown) => reveal = Some((i + page_size).min(nodes.len() - 1)),
                    Some(Key::PageUp) => reveal = Some(i.saturating_sub(page_size)),
                    Some(Key::ArrowRight) => {
                        if let Some(id) = nodes[i].branch
                            && !self.collapsed.remove(id)
                            && i + 1 < nodes.len()
                        {
                            reveal = Some(i + 1);
                        }
                    }
                    Some(Key::ArrowLeft) => {
                        if nodes[i].branch.is_none_or(|id| !self.collapsed.insert(id)) {
                            reveal = (0..i).rev().find(|&idx| nodes[idx].depth < nodes[i].depth);
                        }
                    }
                    _ => {}
                }
                if let Some(idx) = reveal {
                    choice = Some(nodes[idx].dialog);
                }
            }
            // A scrolled-to Import can push Info entirely above the viewport.
            // Keep the track visible without moving the pane or sacrificing
            // the last characters of IMAGE_DIRECTORY_ENTRIES at normal width.
            ui.spacing_mut().scroll = egui::style::ScrollStyle {
                floating_width: 6.,
                bar_width: 14.,
                handle_min_length: 27.,
                ..egui::style::ScrollStyle::thin()
            };
            let mut scroll = ScrollArea::vertical()
                .id_salt("nav-tree")
                .auto_shrink([false, false]);
            // Direct opens (especially PE Import), Back and Forward may
            // select a row below the visible area. Reposition only when the
            // selection or layout changes; never fight manual scrolling.
            let placement = (
                dialog,
                target,
                nodes.len(),
                viewport_height.to_bits(),
                row_height.to_bits(),
            );
            let changed = ui.data_mut(|d| {
                let key = focus.with("placement");
                let previous = d.get_temp(key);
                d.insert_temp(key, placement);
                previous != Some(placement)
            });
            if let Some(i) = reveal.or(target.filter(|_| changed)) {
                let scroll_id = ui.make_persistent_id(egui::Id::new("nav-tree"));
                let offset =
                    egui::scroll_area::State::load(ui.ctx(), scroll_id).map_or(0., |s| s.offset.y);
                // Reveal one child with an expanded parent when it fits.
                let extra = usize::from(
                    page_size > 1
                        && nodes
                            .get(i + 1)
                            .is_some_and(|child| child.depth > nodes[i].depth),
                );
                let first = (i + 1 + extra).saturating_sub(page_size);
                let top = offset.clamp(first as f32 * row_height, i as f32 * row_height);
                scroll = scroll.vertical_scroll_offset(
                    top.min((nodes.len() as f32 * row_height - viewport_height).max(0.)),
                );
            }
            scroll.show_rows(ui, row_height, nodes.len(), |ui, range| {
                for i in range {
                    let n = &nodes[i];
                    let indent = n.depth as f32 * NAV_INDENT;
                    let (r, response) = ui.allocate_exact_size(
                        vec2(ui.available_width().max(85.), row_height),
                        Sense::click(),
                    );
                    let marked = target == Some(i);
                    let active = marked && has_focus;
                    let bg = if active {
                        Color32::from_rgb(17, 130, 220)
                    } else if marked {
                        widgets::WINDOW
                    } else if response.hovered() {
                        Color32::from_rgb(225, 240, 255)
                    } else {
                        Color32::WHITE
                    };
                    if active {
                        tree_highlight(ui.painter(), r);
                    } else {
                        ui.painter().rect_filled(r, 0, bg);
                    }
                    if let Some(id) = n.branch {
                        let p = r.left_center() + vec2(indent + NAV_INDENT * 0.5, 0.);
                        let pts = if self.collapsed.contains(id) {
                            [vec2(-2., -4.), vec2(-2., 4.), vec2(2., 0.)]
                        } else {
                            [vec2(-4., -2.), vec2(4., -2.), vec2(0., 2.)]
                        };
                        ui.painter().add(egui::Shape::convex_polygon(
                            pts.map(|d| p + d).to_vec(),
                            Color32::from_gray(95),
                            Stroke::NONE,
                        ));
                    }
                    let glyph_x = r.left() + indent + NAV_INDENT + NAV_MARGIN;
                    let key = n.icon();
                    // Stock Virustotal art is 16x15. Keep its original aspect.
                    let glyph_height = if key == "Virustotal" { 15. } else { NAV_ICON };
                    let glyph = widgets::rect(
                        glyph_x,
                        (r.center().y - glyph_height * 0.5).floor(),
                        NAV_ICON,
                        glyph_height,
                    );
                    let has_icon = widgets::paint_icon(ui, key, glyph, ui.is_enabled());
                    let label_x = if has_icon {
                        glyph.right() + 2. * NAV_MARGIN
                    } else {
                        glyph_x
                    };
                    let title = widgets::elide(
                        ui,
                        &n.label,
                        &font,
                        (r.right() - label_x - NAV_MARGIN).max(0.),
                    );
                    widgets::text(
                        ui.painter(),
                        pos2(label_x, r.center().y),
                        Align2::LEFT_CENTER,
                        &title,
                        font.clone(),
                        if active {
                            Color32::WHITE
                        } else {
                            widgets::TEXT
                        },
                        bg,
                    );
                    if response.clicked() || response.double_clicked() {
                        focus_target.request_focus();
                        if let Some(id) = n.branch
                            && (response.double_clicked()
                                || response
                                    .interact_pointer_pos()
                                    .is_some_and(|p| p.x < r.left() + indent + NAV_INDENT))
                        {
                            if !self.collapsed.remove(id) {
                                self.collapsed.insert(id);
                            }
                        } else {
                            choice = Some(n.dialog);
                        }
                    }
                    response.on_hover_text(&n.label);
                }
            });
            if choice == Some(Dialog::Tab(Tab::Disassembly)) && choice != Some(dialog) {
                // In the native client entering Disasm transfers directional
                // keys to its address view, not to the navigation tree.
                focus_target.surrender_focus();
            }
        });
        choice
    }
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    pub(crate) fn structure_capture_state(&self) -> (bool, usize, bool, bool) {
        let header = &self.headers;
        if !header.visible {
            return (true, 0, false, false);
        }
        let s = &header.state;
        let preview = &s.preview;
        let ready = preview.strings && preview.search.region_ready();
        (
            header.pending.is_none() && (!preview.strings || ready),
            s.selected
                .or(s.table.selected)
                .map_or(0, |i| i + 1)
                .wrapping_add(s.pe.revision.wrapping_mul(65599)),
            preview.strings,
            ready,
        )
    }
}
struct FormatNode {
    label: String,
    depth: usize,
    dialog: Dialog,
    branch: Option<&'static str>,
}
impl FormatNode {
    /// FormatWidgets d18a01c / XOptions ece0c68. A caption is not an
    /// asset name: the Hex page is Binary.png, Visualization is Image.png
    /// and the DiE engine under Info is distinct from Signatures.
    fn icon(&self) -> &'static str {
        match self.dialog {
            Dialog::Info => "Info",
            Dialog::Tab(Tab::Signatures) => "DIE",
            Dialog::Tab(Tab::Yara) => "Yara",
            Dialog::Tab(Tab::Histogram) => "Image",
            Dialog::Tab(Tab::Hex) => "Binary",
            Dialog::Tab(Tab::Disassembly) => "Disasm",
            Dialog::Tab(Tab::Hashes) => "Hash",
            Dialog::Tab(Tab::Strings) => "String",
            Dialog::Tab(Tab::Entropy) => "Entropy",
            Dialog::MemoryMap => "MemoryMap",
            Dialog::Tab(Tab::Imports) if self.label == "Libraries" => "Library",
            Dialog::Tab(Tab::Imports) => "Import",
            Dialog::Tab(Tab::Sections) => "Section",
            _ => match self
                .label
                .split_once('[')
                .map_or(self.label.as_str(), |(name, _)| name)
            {
                "Info" | "LC_ENCRYPTION_INFO" | "LC_ENCRYPTION_INFO_64" => "Info",
                "Nauz File Detector (NFD)" => "NFD",
                "VirusTotal" => "Virustotal",
                "Signatures" => "Signature",
                "Search" => "Search",
                "Extractor" => "Extract",
                "Tools" => "Tool",
                "Header"
                | "IMAGE_DOS_HEADER"
                | "IMAGE_NT_HEADERS"
                | "IMAGE_FILE_HEADER"
                | "IMAGE_OPTIONAL_HEADER"
                | "DOS_HEADER"
                | "OS2_HEADER"
                | "VXD_HEADER"
                | "Elf_Ehdr"
                | "mach_header"
                | "mach_header_64" => "Header",
                "DOS stub" => "Code",
                "IMAGE_DIRECTORY_ENTRIES"
                | "Load config"
                | "LC_DYLD_INFO_ONLY"
                | "LC_UUID"
                | "LC_SYMTAB"
                | "Table of contents"
                | "Rebase"
                | "Binding"
                | "Weak binding"
                | "Lazy binding" => "Table",
                "Rich Signature"
                | "Commands"
                | "Map items"
                | "Objects"
                | "TYPE_ID_ITEM"
                | "PROTO_ID_ITEM"
                | "TYPE_FIELD_ID_ITEM"
                | "TYPE_METHOD_ID_ITEM"
                | "TYPE_CLASS_DEF_ITEM"
                | "Modules"
                | "LC_LOAD_DYLINKER"
                | "LC_RPATH"
                | "LC_FUNCTION_STARTS"
                | "Functions"
                | "LC_DYLD_CHAINED_FIXUPS" => "List",
                "Export" | "LC_DYLD_EXPORTS_TRIE" => "Export",
                "Import" | "Bound import" | "Delay import" | "IAT" => "Import",
                "Resources" => "Resource",
                "Version"
                | "LC_VERSION_MIN_MACOSX"
                | "LC_VERSION_MIN_IPHONEOS"
                | "LC_VERSION_MIN_TVOS"
                | "LC_VERSION_MIN_WATCHOS"
                | "LC_BUILD_VERSION"
                | "LC_SOURCE_VERSION" => "Version",
                "Manifest" => "Manifest",
                "Exceptions" => "Exception",
                "Certificate" => "Certificate",
                "Relocs" | "Relocations" | "External relocation" | "Local relocation" => "Reloc",
                "Debug" => "Debug",
                "TLS" => "TLS",
                ".NET" => "DotNet",
                "Streams" => "Metadata",
                "Overlay" => "Overlay",
                "Segments" | "Programs" => "Segment",
                "Libraries" | "LC_ID_DYLIB" | "LC_LOAD_DYLIB" | "LC_LOADFVMLIB" | "LC_IDFVMLIB"
                | "LC_LOAD_WEAK_DYLIB" => "Library",
                "String table" | "STRING_ID_ITEM" => "String",
                "Symbol table"
                | "Dynamic symbols"
                | "LC_DYSYMTAB"
                | "External references"
                | "Indirect symbols" => "Symbol",
                "Interpreter" | "Runpath" => "Path",
                "Notes" => "Note",
                "Architecture" | "Global pointer" | "LC_DATA_IN_CODE" | "Data in code" => "Data",
                "LC_MAIN"
                | "LC_UNIXTHREAD"
                | "x86_thread_state32_t"
                | "x86_thread_state64_t"
                | "arm_thread_state32_t"
                | "arm_thread_state64_t"
                | "m68k_thread_state32_t"
                | "ppc_thread_state32_t" => "Entry",
                // Default ICONTYPE_GENERIC, including Elf_DynamicArrayTags.
                _ => "BreakpointEnabled",
            },
        }
    }

    fn new(label: &str, depth: usize, dialog: Dialog, branch: Option<&'static str>) -> Self {
        // Keep the scanner's internal routes intact but use PEWidget's labels.
        let label = match dialog {
            Dialog::Metadata("Exception") => "Exceptions",
            Dialog::Metadata("Security") => "Certificate",
            Dialog::Metadata("Base relocations") => "Relocs",
            Dialog::Metadata("Load configuration") => "Load config",
            _ => label,
        };
        Self {
            label: label.to_owned(),
            depth,
            dialog,
            branch,
        }
    }
}

impl Inspector {
    /// Reload the inspected file into the existing dialog. Going through
    /// inspect() would discard the host viewport and shrink a resized child
    /// back to the default size. Qt instead restores the launch page and
    /// clears its history, while keeping the parent and geometry alive.
    fn reload_format_window(&mut self, ctx: &egui::Context, route: Dialog) {
        if self.job.is_some() {
            return;
        }
        let Some(report) = self.report.as_deref() else {
            return;
        };
        let path = report.path.clone();
        let mut flags = report.flags.clone();
        flags.cancel = Some(std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
            false,
        )));
        self.options.cancel = flags.cancel.clone();
        let settings = self.classic.preferences.worker_settings();
        if !settings.cache {
            self.metric_cache.clear();
        }
        let cache = self.metric_cache.clone();
        let initial = self
            .classic
            .original
            .history
            .first()
            .copied()
            .unwrap_or(route);
        self.classic.after_scan = None;
        self.classic.stopping = false;
        self.classic.original.reset_format_shell();
        self.show(initial);
        self.launch(ctx, "Reloading inspector", move || {
            Report::configured(path, flags, settings, cache)
                .map(Box::new)
                .map(Output::Scanned)
        });
        ctx.request_repaint_of(egui::ViewportId::ROOT);
    }

    pub(super) fn format_window(&mut self, ctx: &egui::Context, dialog: Dialog) {
        let mut open = true;
        let mut action = None;
        let mut choice = None;
        let mut reload = false;
        self.classic.original.hex_colons = self.classic.preferences.hex_colons;
        self.classic.original.hex_font = Some(self.classic.preferences.font(3));
        self.classic.original.tree_font = Some(self.classic.preferences.font(2));
        let dialog = self
            .report
            .as_deref()
            .map_or(dialog, |r| canonical_structure(dialog, r));
        self.classic.original.visit(dialog);
        let name = format_family(
            self.report
                .as_ref()
                .and_then(|r| r.value["format"]["format"].as_str())
                .unwrap_or("Binary"),
        )
        .to_owned();
        let binary = name == "Binary";
        let dialog = if name == "PE" && dialog == Dialog::Metadata("Import") {
            Dialog::Tab(Tab::Imports)
        } else {
            dialog
        };
        let pe_import = name == "PE"
            && matches!(
                dialog,
                Dialog::Tab(Tab::Imports) | Dialog::Metadata("Import_Info")
            );
        let hex_modal =
            dialog == Dialog::Tab(Tab::Hex) && self.classic.original.hex_modal_title().is_some();
        let aux_open = hex_modal || (name == "PE" && self.classic.original.imports.aux.is_open());
        let gated = dialog == Dialog::Tab(Tab::Yara) && self.classic.original.yara_modal_active();
        let size = if binary {
            vec2(815., 486.)
        } else {
            preferred_size(dialog)
        };
        dialog_shell(ctx, &name, size, &mut open, |ui| {
            if gated || aux_open {
                // Preserve the live owner behind its nested native dialogs.
                // Neither keyboard navigation nor queued actions may change it.
                ui.disable();
            }
            ui.spacing_mut().item_spacing = vec2(6., 6.);
            let Some(report) = self.report.as_deref() else {
                ui.spinner();
                return;
            };
            if !binary {
                self.classic.original.headers.prepare(ctx, report, dialog);
            }
            self.classic.original.headers.visible =
                !binary && !pe_import && self.classic.original.headers.handles(dialog);
            (choice, reload) = self.classic.original.toolbar(ui, self.job.is_some());
            let area = ui.available_rect_before_wrap();
            if area.width() < 200. || area.height() < 100. {
                return;
            }
            let (tree, pane) = self.classic.original.shell_layout(ui, area, &name);
            choice = self
                .classic
                .original
                .tree(ui, tree, dialog, report)
                .or(choice);
            if !gated
                && !aux_open
                && dialog != Dialog::Tab(Tab::Disassembly)
                && ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::F))
            {
                choice = Some(Dialog::Metadata("Search"));
            }
            if dialog == Dialog::Metadata("VirusTotal") {
                widgets::inside(ui, pane, "virus-total", |ui| self.virus_total_ui(ui));
            } else {
                widgets::inside(ui, pane, "format-view", |ui| {
                    ui.spacing_mut().item_spacing = vec2(6., 5.);
                    if pe_import {
                        self.classic.original.imports.draw(
                            ui,
                            report,
                            dialog == Dialog::Metadata("Import_Info"),
                        );
                        return;
                    }
                    if (binary && binary_pane(dialog))
                        || matches!(
                            dialog,
                            Dialog::Metadata("Extractor" | "Search") | Dialog::Tab(Tab::Histogram)
                        )
                    {
                        action = self.classic.original.binary.draw(
                            ui,
                            dialog,
                            report,
                            &self.icons,
                            &mut choice,
                        );
                        return;
                    }
                    if self.classic.original.headers.visible {
                        action = self.classic.original.headers.draw(
                            ui,
                            report,
                            dialog,
                            &self.icons,
                            self.classic.original.hex_colons,
                        );
                        if name == "PE" {
                            self.classic.original.forward_section_header();
                        }
                        if self.classic.original.forward_map_find(ui, report) {
                            choice = Some(Dialog::Metadata("Search"));
                        }
                        if let Some(offset) = self.classic.original.headers.take_disassembly() {
                            disasm::request_offset(ui.ctx(), report, offset);
                            choice = Some(Dialog::Tab(Tab::Disassembly));
                        }
                        return;
                    }
                    match dialog {
                        Dialog::Tab(tab @ (Tab::Yara | Tab::Hashes | Tab::Entropy)) => {
                            action = self.classic.original.draw(
                                ui,
                                tab,
                                report,
                                &self.options,
                                &self.icons,
                            );
                        }
                        Dialog::Tab(Tab::Strings) => {
                            let history = &self.classic.original.history;
                            let direct =
                                history.len() <= 1 && history.first().is_none_or(|d| d == &dialog);
                            self.classic.strings.set_direct_open(direct);
                            action = self.classic.strings.draw(ui, report, &self.icons);
                            if let Some(offset) = self.classic.strings.take_disassembly() {
                                disasm::request_offset(ui.ctx(), report, offset);
                                choice = Some(Dialog::Tab(Tab::Disassembly));
                            }
                        }
                        Dialog::Tab(Tab::Hex) => {
                            action = self.classic.original.hex_panel(
                                ui,
                                report,
                                &self.icons,
                                &mut self.view,
                                self.job.is_some(),
                                &mut choice,
                            )
                        }
                        Dialog::Metadata("Signatures") if binary => {
                            action = self.classic.original.binary_signatures.draw(
                                ui,
                                report,
                                &self.icons,
                            );
                        }
                        Dialog::Metadata("Signatures") => self.classic.catalog.draw(ui),
                        Dialog::Metadata("NFD") => {
                            action = self
                                .classic
                                .original
                                .binary_nfd
                                .draw(
                                    ui,
                                    report,
                                    &self.options,
                                    BinaryEngine::Nfd,
                                    (
                                        &self.classic.preferences,
                                        self.classic.format_results,
                                        self.classic.highlight,
                                        self.classic.hide_unknown,
                                        self.classic.sort_results,
                                    ),
                                )
                                .0;
                        }
                        Dialog::Tab(Tab::Signatures) => {
                            let (jump, editor) = self.classic.original.binary_die.draw(
                                ui,
                                report,
                                &self.options,
                                BinaryEngine::Die,
                                (
                                    &self.classic.preferences,
                                    self.classic.format_results,
                                    self.classic.highlight,
                                    self.classic.hide_unknown,
                                    self.classic.sort_results,
                                ),
                            );
                            action = jump;
                            if editor {
                                choice = Some(Dialog::Signatures);
                            }
                        }
                        Dialog::Tab(Tab::Disassembly) => {
                            action = disasm::draw(ui, report, &self.classic.preferences)
                        }
                        Dialog::Tab(tab) => {
                            self.view.set_tab(tab);
                            action = self.view.content(ui, report, self.job.is_some());
                        }
                        Dialog::Info => self.classic.original.info.draw(ui, report, &self.icons),
                        _ => {
                            ScrollArea::both()
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    action = report_detail(ui, report, dialog);
                                });
                        }
                    }
                });
            }
            ui.advance_cursor_after_rect(area);
        });
        if gated {
            return;
        }
        if name == "PE"
            && self.classic.original.imports.aux.is_open()
            && let Some(report) = self.report.as_deref()
        {
            action = self.classic.original.imports.aux.show(
                ctx,
                report,
                &self.icons,
                #[cfg(any(debug_assertions, feature = "gui-capture"))]
                &mut self.capture,
            );
            choice = None;
            reload = false;
        }
        if dialog == Dialog::Tab(Tab::Hex)
            && let Some(report) = self.report.as_deref()
        {
            if hex_modal {
                // Raw navigation shortcuts cannot move the owner while its
                // child is handling the event or returning a selected range.
                choice = None;
                reload = false;
                action = None;
            }
            if let Some(a) = self.classic.original.hex_tools.popup(
                ctx,
                report,
                &self.icons,
                &mut self.classic.strings,
                #[cfg(any(debug_assertions, feature = "gui-capture"))]
                &mut self.capture,
            ) {
                action = Some(a);
            }
        }
        if let Some(Action::OpenHex(at)) = &action {
            let size = match dialog {
                Dialog::Tab(Tab::Yara) => {
                    let y = &self.classic.original.yara;
                    y.report
                        .as_ref()
                        .and_then(|r| r.matches.get(y.selected?))
                        .and_then(|r| r.patterns.get(y.selected_match?))
                        .filter(|p| p.offset as u64 == *at)
                        .map(|p| p.length as u64)
                }
                Dialog::Tab(Tab::Strings | Tab::Hex) => self.classic.strings.follow_len(*at),
                Dialog::Metadata("Signatures") if binary => {
                    self.classic.original.binary_signatures.follow_len(*at)
                }
                route
                    if (binary && binary_pane(route))
                        || matches!(
                            route,
                            Dialog::Metadata("Extractor" | "Search") | Dialog::Tab(Tab::Histogram)
                        ) =>
                {
                    self.classic.original.binary.follow_len(*at)
                }
                _ => self
                    .classic
                    .original
                    .headers
                    .state
                    .next
                    .take()
                    .filter(|s| s.at as u64 == *at)
                    .map(|s| s.len as u64),
            };
            self.classic.original.hex_tools.next = size.map(|n| (*at, n));
        }
        if !open {
            self.classic.original.reset_format_shell();
            self.classic.dialog = None;
            return;
        }
        if let Some(target) = choice {
            self.classic.original.expose_branch(target);
            if !binary && target == Dialog::Metadata("Signatures") {
                self.classic
                    .catalog
                    .refresh(&self.options, self.report.as_deref());
            }
            self.show(target);
            ctx.request_repaint();
        }
        if reload {
            self.reload_format_window(ctx, dialog);
        } else if let Some(a) = action {
            self.action(ctx, a);
        }
    }
}

// End-to-end egui input tests for the shared native child, independent of the
// numerical scanners. Fixtures contain only the documented repeating byte ramp.
#[cfg(test)]
mod binary_shell_tests {
    use super::*;
    use egui::{Context, Event, PointerButton, RawInput, ViewportId};

    struct Harness {
        ctx: Context,
        shell: OriginalDialogs,
        page: Dialog,
        report: Report,
        size: egui::Vec2,
        glyphs: Vec<Rect>,
        _tmp: tempfile::TempDir,
    }
    impl Harness {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("binary.bin");
            std::fs::write(&path, (0..=255u8).cycle().take(1024).collect::<Vec<_>>()).unwrap();
            let report = Report::from_file(
                path,
                Flags {
                    analysis: false,
                    signatures: false,
                    nfd: false,
                    yara: false,
                    ..Default::default()
                },
            )
            .unwrap();
            let ctx = Context::default();
            widgets::configure(&ctx);
            Self {
                ctx,
                shell: OriginalDialogs::default(),
                page: Dialog::Tab(Tab::Hex),
                report,
                size: vec2(815., 486.),
                glyphs: Vec::new(),
                _tmp: tmp,
            }
        }

        fn frame(&mut self, events: Vec<Event>) -> (Rect, Rect) {
            let id = ViewportId::from_hash_of("isolated-binary-shell");
            let mut input = RawInput {
                viewport_id: id,
                screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, self.size)),
                events,
                ..Default::default()
            };
            input.viewports.insert(id, Default::default());
            let mut result = None;
            let mut next = None;
            self.shell.visit(self.page);
            let output = self.ctx.run(input, |ctx| {
                dialog_shell(ctx, "Binary", self.size, &mut true, |ui| {
                    ui.spacing_mut().item_spacing = vec2(6., 6.);
                    let (history, _) = self.shell.toolbar(ui, false);
                    let area = ui.available_rect_before_wrap();
                    let (left, right) = self.shell.shell_layout(ui, area, "Binary");
                    next = self
                        .shell
                        .tree(ui, left, self.page, &self.report)
                        .or(history);
                    result = Some((left, right));
                })
            });
            self.glyphs = output
                .shapes
                .iter()
                .filter_map(|s| {
                    let egui::Shape::Mesh(mesh) = &s.shape else {
                        return None;
                    };
                    let bounds = mesh.calc_bounds();
                    (mesh.texture_id != egui::TextureId::default()
                        && bounds.width() == 16.
                        && (bounds.height() == 16. || bounds.height() == 15.))
                        .then_some(bounds)
                })
                .collect();
            if let Some(page) = next {
                self.page = page;
                self.shell.expose_branch(page);
            }
            result.unwrap()
        }
        fn click(&mut self, x: f32, y: f32) {
            let pos = pos2(x, y);
            let button = |pressed| Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            };
            self.frame(vec![Event::PointerMoved(pos), button(true), button(false)]);
            self.frame(Vec::new());
        }
        fn key(&mut self, key: Key) {
            let event = |pressed| Event::Key {
                key,
                physical_key: Some(key),
                pressed,
                repeat: false,
                modifiers: Modifiers::NONE,
            };
            self.frame(vec![event(true), event(false)]);
            self.frame(Vec::new());
        }
    }

    #[test]
    fn fixed_split_reflow_and_default_toolbar() {
        let mut h = Harness::new();
        for size in [
            vec2(815., 486.),
            vec2(1363., 653.),
            vec2(600., 338.),
            vec2(815., 486.),
        ] {
            h.size = size;
            let (left, right) = h.frame(Vec::new());
            assert_eq!(
                left,
                Rect::from_min_max(pos2(11., 39.), pos2(235., size.y - 11.))
            );
            assert_eq!(
                right,
                Rect::from_min_max(pos2(239., 39.), pos2(size.x - 11., size.y - 11.))
            );
        }
        assert_eq!(format_family("MACHOFAT"), "Binary");
        assert_eq!(format_family("ZIP"), "Binary");
        assert_eq!(default_tree_width("PE"), 248.);
        assert_eq!(default_tree_width("ELF"), 207.);
        h.shell.tree_split = 287.;
        h.size = vec2(1363., 653.);
        assert_eq!(h.frame(Vec::new()).1.left(), 302.);
        h.shell.reset_format_shell();
        assert_eq!(h.frame(Vec::new()).1.left(), 239.);
    }

    #[test]
    fn distinct_info_and_binary_routes() {
        let mut h = Harness::new();
        let routes = [
            ("Info", Dialog::Info),
            ("Nauz File Detector (NFD)", Dialog::Metadata("NFD")),
            ("Detect It Easy (DiE)", Dialog::Tab(Tab::Signatures)),
            ("Yara rules", Dialog::Tab(Tab::Yara)),
            ("VirusTotal", Dialog::Metadata("VirusTotal")),
            ("Visualization", Dialog::Tab(Tab::Histogram)),
            ("Hex", Dialog::Tab(Tab::Hex)),
            ("Disasm", Dialog::Tab(Tab::Disassembly)),
            ("Hash", Dialog::Tab(Tab::Hashes)),
            ("Strings", Dialog::Tab(Tab::Strings)),
            ("Signatures", Dialog::Metadata("Signatures")),
            ("Memory map", Dialog::MemoryMap),
            ("Entropy", Dialog::Tab(Tab::Entropy)),
            ("Extractor", Dialog::Metadata("Extractor")),
            ("Search", Dialog::Metadata("Search")),
        ];
        let nodes = h.shell.nodes(&h.report);
        assert_eq!(nodes.len(), routes.len());
        h.frame(Vec::new());
        let keys = [
            "Info",
            "NFD",
            "DIE",
            "Yara",
            "Virustotal",
            "Image",
            "Binary",
            "Disasm",
            "Hash",
            "String",
            "Signature",
            "MemoryMap",
            "Entropy",
            "Extract",
            "Search",
        ];
        for (i, (label, page)) in routes.iter().enumerate() {
            assert_eq!((&*nodes[i].label, nodes[i].dialog), (*label, *page));
            assert_eq!(nodes[i].depth, usize::from((1..=4).contains(&i)));
            assert_eq!(nodes[i].icon(), keys[i]);
            let x = 43. + nodes[i].depth as f32 * 20.;
            let y = 49. + i as f32 * 18.;
            assert!(
                h.glyphs.iter().any(|g| g.contains(pos2(x, y))),
                "missing glyph for {label}"
            );
            h.click(x, y);
            assert_eq!(h.page, *page, "route {label}");
        }
        assert!(binary_pane(Dialog::Metadata("Search")));
        assert!(!binary_pane(Dialog::Metadata("Signatures")));
        h.click(22., 49.);
        assert!(h.shell.collapsed.contains("Info"));
        assert_eq!(h.shell.nodes(&h.report).len(), 11);
        h.click(45., 139.);
        assert_eq!(h.page, Dialog::Tab(Tab::Strings));
        h.shell.visit(Dialog::Tab(Tab::Yara));
        assert!(!h.shell.collapsed.contains("Info"));
    }

    #[test]
    fn structured_icon_roles_and_dex_navigation() {
        let mut h = Harness::new();
        h.report.value["format"]["format"] = "DEX".into();
        let dex = h.shell.nodes(&h.report);
        assert!(
            dex.iter()
                .all(|n| n.dialog != Dialog::Tab(Tab::Disassembly))
        );
        assert_eq!(dex[13].dialog, Dialog::Metadata("Search"));
        assert_eq!(dex[14].icon(), "Header");
        for (route, label, icon) in [
            (
                "IMAGE_DIRECTORY_ENTRIES",
                "IMAGE_DIRECTORY_ENTRIES",
                "Table",
            ),
            ("DOS stub", "DOS stub", "Code"),
            ("Section headers", "Info", "Info"),
            ("Security", "Certificate", "Certificate"),
            ("Exception", "Exceptions", "Exception"),
            ("Load configuration", "Load config", "Table"),
            ("Base relocations", "Relocs", "Reloc"),
            ("Bound import", "Bound import", "Import"),
            (".NET", ".NET", "DotNet"),
            ("Commands", "Commands", "List"),
            ("Programs", "Programs", "Segment"),
            ("Map items", "Map items", "List"),
        ] {
            let item = FormatNode::new(
                if route == "Section headers" {
                    label
                } else {
                    route
                },
                0,
                Dialog::Metadata(route),
                None,
            );
            assert_eq!(item.label, label);
            assert_eq!(item.icon(), icon);
            assert_eq!(item.dialog, Dialog::Metadata(route));
        }
        for (label, key) in [
            ("Notes[.note.info]", "Note"),
            ("Dynamic symbols[.dynsym]", "Symbol"),
            ("String table[.strtab]", "String"),
            ("Relocations[.rela.plt]", "Reloc"),
        ] {
            assert_eq!(
                FormatNode::new(label, 1, Dialog::Structure(1), None).icon(),
                key
            );
        }
    }

    #[test]
    fn import_opens_in_view_and_history_buttons_are_icon_only() {
        let mut h = Harness::new();
        h.report.value["format"]["format"] = "PE".into();
        h.report.value["format"]["sections"] = serde_json::json!([{}]);
        h.report.ribbon.pe_import_present = true;
        h.page = Dialog::Tab(Tab::Imports);
        h.size = vec2(1348., 485.);
        h.frame(Vec::new());
        h.frame(Vec::new());
        for x in [24., 99., 129.] {
            assert!(
                h.glyphs.iter().any(|g| g.contains(pos2(x, 22.))),
                "toolbar {x}"
            );
        }
        let nodes = h.shell.nodes(&h.report);
        assert_eq!(nodes[24].icon(), "Import");
        assert_eq!(nodes[25].icon(), "Info");
        // The last two items, not the top of the tree, are now visible.
        h.click(63., 465.);
        assert_eq!(h.page, Dialog::Metadata("Import_Info"));
        h.click(99., 22.);
        assert_eq!(h.page, Dialog::Tab(Tab::Imports));
        h.click(129., 22.);
        assert_eq!(h.page, Dialog::Metadata("Import_Info"));
    }

    #[test]
    fn in_place_reload_preserves_owner_and_initial_target() {
        let h = Harness::new();
        let mut app = Inspector::new(&h.ctx, None);
        app.report = Some(Box::new(h.report));
        let direct = Dialog::Tab(Tab::Strings);
        let current = Dialog::Tab(Tab::Hashes);
        app.classic.original.visit(direct);
        app.classic.original.visit(current);
        app.show(current);
        app.reload_format_window(&h.ctx, current);
        assert!(app.report.is_some(), "keep the live viewport while reading");
        assert_eq!(app.classic.dialog, Some(direct));
        assert!(
            app.classic.after_scan.is_none(),
            "closing during reload must not reopen a child"
        );
        assert!(app.classic.original.history.is_empty());
        let start = Instant::now();
        while app.job.is_some() {
            app.poll(&h.ctx);
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "reload timed out"
            );
            std::thread::yield_now();
        }
        assert!(app.error.is_none(), "{:?}", app.error);
        assert_eq!(app.classic.dialog, Some(direct));
        assert_eq!(app.report.as_ref().unwrap().stamp.len, 1024);
    }

    #[test]
    fn toolbar_history_keyboard_and_dismissal() {
        let mut h = Harness::new();
        h.frame(Vec::new());
        h.click(76., 211.);
        assert_eq!(h.page, Dialog::Tab(Tab::Strings));
        h.click(99., 22.);
        assert_eq!(h.page, Dialog::Tab(Tab::Hex));
        h.click(129., 22.);
        assert_eq!(h.page, Dialog::Tab(Tab::Strings));
        h.click(76., 211.);
        h.key(Key::ArrowDown);
        assert_eq!(h.page, Dialog::Metadata("Signatures"));
        h.key(Key::ArrowDown);
        assert_eq!(h.page, Dialog::MemoryMap);
        h.key(Key::Home);
        assert_eq!(h.page, Dialog::Info);
        h.key(Key::ArrowLeft);
        assert!(h.shell.collapsed.contains("Info"));
        h.key(Key::ArrowRight);
        assert!(!h.shell.collapsed.contains("Info"));
        h.key(Key::ArrowRight);
        assert_eq!(h.page, Dialog::Metadata("NFD"));
        h.key(Key::ArrowLeft);
        assert_eq!(h.page, Dialog::Info);
        h.key(Key::End);
        assert_eq!(h.page, Dialog::Metadata("Search"));
        h.click(99., 22.);
        h.click(43., 193.);
        assert_eq!(h.page, Dialog::Tab(Tab::Hashes));
        h.click(129., 22.);
        assert_eq!(
            h.page,
            Dialog::Tab(Tab::Hashes),
            "forward history must be truncated"
        );
        h.click(43., 193.);
        h.key(Key::ArrowUp);
        assert_eq!(h.page, Dialog::Tab(Tab::Disassembly));
        h.key(Key::End);
        assert_eq!(
            h.page,
            Dialog::Tab(Tab::Disassembly),
            "Disasm owns navigation after entry"
        );
        h.shell.reset_format_shell();
        assert_eq!(h.shell.cursor, 0);
        assert!(h.shell.history.is_empty());
    }
}
