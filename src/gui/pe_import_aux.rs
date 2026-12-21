//! Import's nested tools, derived from the pinned PESectionHeader and Demangle forms.
//! Descriptors are snapshots of a bounded parser. These tools never modify the
//! object under inspection or resolve libraries through the OS loader.
use super::{pe_import_model::Imports, *};

#[derive(Default)]
pub(super) struct ImportAux {
    popup: Option<Popup>,
    #[cfg(windows)]
    owner: strata_winui::PeModalOwner,
}

enum Popup {
    Header(Header),
    Demangle(Demangle),
}

const SECTION_FIELDS: [(&str, usize, usize); 10] = [
    ("Name", 0, 8),
    ("VirtualSize", 8, 4),
    ("VirtualAddress", 12, 4),
    ("SizeOfRawData", 16, 4),
    ("PointerToRawData", 20, 4),
    ("PointerToRelocations", 24, 4),
    ("PointerToLinenumbers", 28, 4),
    ("NumberOfRelocations", 32, 2),
    ("NumberOfLinenumbers", 34, 2),
    ("Characteristics", 36, 4),
];

pub(super) const DEBUG_FIELDS: [(&str, usize, usize); 8] = [
    ("Characteristics", 0, 4),
    ("TimeDateStamp", 4, 4),
    ("MajorVersion", 8, 2),
    ("MinorVersion", 10, 2),
    ("Type", 12, 4),
    ("SizeOfData", 16, 4),
    ("AddressOfRawData", 20, 4),
    ("PointerToRawData", 24, 4),
];

// XPE::_TABLE_XPE_DebugTypes, pinned Formats 1dd7191d. Show the data,
// including unknown numeric values, without modifying an on-disk header.
const DEBUG_TYPES: &[(u32, &str)] = &[
    (0, "UNKNOWN"),
    (1, "COFF"),
    (2, "CODEVIEW"),
    (3, "FPO"),
    (4, "MISC"),
    (5, "EXCEPTION"),
    (6, "FIXUP"),
    (7, "OMAP_TO_SRC"),
    (8, "OMAP_FROM_SRC"),
    (9, "BORLAND"),
    (10, "RESERVED10"),
    (11, "CLSID"),
    (12, "VC_FEATURE"),
    (13, "POGO"),
    (14, "ILTCG"),
    (15, "MPX"),
    (16, "REPRO"),
    (20, "EX_DLLCHARACTERISTICS"),
];

/// The nested PE inspector displays bytes from one on-disk descriptor.
/// Keep the variants disjoint: a section's raw data and a directory's
/// payload are *not* the byte ranges occupied by their header fields.
enum HeaderFields {
    Import {
        values: [u32; 5],
        targets: [Option<usize>; 5],
        library: String,
    },
    Section([String; 10]),
    Debug([String; 8]),
    Directory([String; 2]),
}

struct Header {
    fields: HeaderFields,
    offset: usize,
    selected: Option<usize>,
    active_row: bool,
    column: usize,
    default_hex: bool,
    byte: Option<usize>,
    next_byte: Option<usize>,
    split: Option<f32>,
    strings: bool,
    preview: strings::Strings,
}

struct Demangle {
    input: String,
    output: String,
    mode: usize,
    detected: &'static str,
}

impl Demangle {
    fn new(input: &str) -> Self {
        let mut this = Self {
            input: input.chars().take(4096).collect(),
            output: String::new(),
            mode: 0,
            detected: "Unknown",
        };
        this.refresh();
        this
    }

    fn refresh(&mut self) {
        if let Some((text, detected)) = undecorate(self.input.trim(), self.mode) {
            self.output = text;
            self.detected = detected;
        } else {
            self.output.clone_from(&self.input);
            self.detected = "Unknown";
        }
    }
}

const MODES: [&str; 23] = [
    "Automatic",
    "GNU V3",
    "GNU C++ for MacOS",
    "GNU C++ for Windows",
    "MSVC++",
    "MSVC++ 32",
    "MSVC++ 64",
    "MSVC++ ARM32",
    "MSVC++ ARM64",
    "GNU V2",
    "Borland 32",
    "Borland 64",
    "Java",
    "Rust",
    "GNAT",
    "DLANG",
    "Watcom",
    "Swift",
    "Go",
    "Haskell",
    "OCaml",
    "Tru64 C++",
    "SunPro C++",
];

fn undecorate(name: &str, mode: usize) -> Option<(String, &'static str)> {
    if name.is_empty() || name.len() > 4096 {
        return None;
    }
    let itanium = || {
        let symbol = name.strip_prefix("__Z").map_or(name, |_| &name[1..]);
        let text = cpp_demangle::Symbol::new(symbol.as_bytes())
            .ok()?
            .demangle()
            .ok()?;
        Some((text, "GNU V3"))
    };
    let rust = || {
        let symbol = rustc_demangle::try_demangle(name).ok()?;
        let text = format!("{symbol:#}");
        (text != name).then_some((text, "Rust"))
    };
    let microsoft = || {
        #[cfg(windows)]
        if name.starts_with('?') {
            return strata_winui::undecorate(name).map(|name| (name, "MSVC++"));
        }
        None
    };
    match mode {
        0 => microsoft().or_else(itanium).or_else(rust),
        1..=3 => itanium(),
        4..=8 => microsoft(),
        13 => rust(),
        _ => None,
    }
}

impl ImportAux {
    pub(super) fn open_header(&mut self, model: &Imports, descriptor: usize) {
        if let Some(lib) = model.libraries.get(descriptor) {
            let values = lib.fields();
            let targets = std::array::from_fn(|i| {
                // InvWidget displays a header target for image-base RVA
                // zero. The normal navigation mapper deliberately rejects
                // null pointers, so resolve this only for presentation.
                if !matches!(i, 0 | 3 | 4) {
                    None
                } else if values[i] == 0 {
                    Some(0)
                } else {
                    model.offset(values[i])
                }
            });
            self.open_fields(
                lib.offset,
                HeaderFields::Import {
                    values,
                    targets,
                    library: lib.name.clone(),
                },
            );
        }
    }

    fn open_fields(&mut self, offset: usize, fields: HeaderFields) {
        let default_hex = matches!(
            fields,
            HeaderFields::Import { .. } | HeaderFields::Section(_)
        );
        self.popup = Some(Popup::Header(Header {
            fields,
            offset,
            selected: None,
            active_row: false,
            column: 0,
            default_hex,
            byte: Some(0),
            next_byte: None,
            split: None,
            strings: false,
            preview: Default::default(),
        }));
    }

    pub(super) fn open_section(&mut self, offset: usize, values: [String; 10]) {
        self.open_fields(offset, HeaderFields::Section(values));
    }

    pub(super) fn open_debug(&mut self, offset: usize, values: [String; 8]) {
        self.open_fields(offset, HeaderFields::Debug(values));
    }

    pub(super) fn open_directory(&mut self, offset: usize, values: [String; 2]) {
        self.open_fields(offset, HeaderFields::Directory(values));
    }

    pub(super) fn open_demangle(&mut self, symbol: &str) {
        self.popup = Some(Popup::Demangle(Demangle::new(symbol)));
    }

    pub(super) fn dismiss(&mut self) -> bool {
        #[cfg(windows)]
        self.owner.reconcile(false);
        self.popup.take().is_some()
    }

    pub(super) fn is_open(&self) -> bool {
        self.popup.is_some()
    }

    pub(super) fn show(
        &mut self,
        ctx: &egui::Context,
        report: &Report,
        icons: &Icons,
        #[cfg(any(debug_assertions, feature = "gui-capture"))]
        capture: &mut crate::app::native::Capture,
    ) -> Option<Action> {
        let popup = self.popup.as_mut()?;
        let (title, size) = match popup {
            Popup::Header(h) => (h.title(), vec2(888., 609.)),
            Popup::Demangle(_) => ("Demangle", vec2(362., 275.)),
        };
        let min_width = ctx.input(|i| {
            i.viewport()
                .monitor_size
                .map_or(size.x, |screen| size.x.min((screen.x - 16.).max(256.)))
        });
        let mut vp = egui::ViewportBuilder::default()
            .with_title(title)
            .with_app_id("BinaryFacet")
            .with_inner_size(size)
            .with_min_inner_size(vec2(min_width, 275.))
            .with_taskbar(false)
            .with_minimize_button(false)
            .with_maximize_button(false)
            .with_drag_and_drop(false)
            .with_clamp_size_to_monitor_size(true);
        if let Some(r) = ctx.input(|i| i.viewport().outer_rect) {
            vp = vp.with_position(r.center() - (size + vec2(16., 39.)) * 0.5);
        }
        let mut close = false;
        let viewport = egui::ViewportId::from_hash_of(("import-child", title));
        ctx.show_viewport_immediate(viewport, vp, |child, class| {
            // The window manager normally respects WM_GETMINMAXINFO.
            // Programmatic restore/resize may bypass that minimum; Qt
            // still fits the full field table in that situation.
            if class != egui::ViewportClass::Embedded && matches!(popup, Popup::Header(_)) {
                let viewport = child.input(|i| (i.viewport().inner_rect, i.viewport().minimized));
                if let (Some(inner), minimized) = viewport
                    && minimized != Some(true)
                    && inner.is_positive()
                    && inner.width() + 0.75 < min_width
                {
                    child.send_viewport_cmd(egui::ViewportCommand::InnerSize(vec2(
                        min_width,
                        inner.height(),
                    )));
                }
            }
            let mut contents = |ui: &mut Ui| match popup {
                Popup::Header(h) => h.draw(ui, report, icons),
                Popup::Demangle(d) => close |= d.draw(ui),
            };
            if class == egui::ViewportClass::Embedded {
                egui::Modal::new(egui::Id::new(("import-modal", title))).show(child, |ui| {
                    ui.set_min_size(size);
                    ui.set_max_size(size);
                    contents(ui);
                });
            } else if child.input(|i| i.viewport().close_requested() || i.key_pressed(Key::Escape))
            {
                close = true;
            } else {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().fill(widgets::WINDOW).inner_margin(11))
                    .show(child, contents);
                #[cfg(any(debug_assertions, feature = "gui-capture"))]
                {
                    let key = match popup {
                        Popup::Header(h) => format!(
                            "pe-header-{}-{}-{}-{:?}-{:?}-{}-{}-{:?}-{:?}",
                            h.title(),
                            h.offset,
                            h.strings,
                            h.selected,
                            h.byte,
                            h.active_row,
                            h.default_hex,
                            (child.screen_rect().size(), h.column),
                            h.split
                        ),
                        Popup::Demangle(d) => {
                            format!("import-demangle-{}-{}", d.mode, d.input.len())
                        }
                    };
                    capture.tick(child, false, &key);
                }
            }
        });
        if close {
            self.dismiss();
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            ctx.request_repaint();
        } else {
            #[cfg(windows)]
            if ctx.viewport_id() != egui::ViewportId::ROOT {
                self.owner.reconcile(true);
            }
        }
        None
    }
}

fn line(ui: &Ui, r: Rect, s: &str, font: FontId, color: Color32, bg: Color32) {
    let p = ui.painter().with_clip_rect(r.intersect(ui.clip_rect()));
    widgets::text(
        &p,
        pos2(r.left() + 4., r.center().y),
        Align2::LEFT_CENTER,
        s,
        font,
        color,
        bg,
    );
}

/// PESectionHeaderWidget uses an 18px inline InvWidget, not the
/// standard 23px toolbar control. Only focus is connected in this form.
fn descriptor_hex_field(
    ui: &mut Ui,
    r: Rect,
    row: usize,
    primary: bool,
    initial: bool,
) -> egui::Response {
    let response = ui.interact(r, ui.id().with(("pe-inv-hex", row)), Sense::click());
    if response.clicked() {
        response.request_focus();
    }
    let focus = initial || response.has_focus();
    let p = ui.painter().with_clip_rect(r.intersect(ui.clip_rect()));
    let edge = if focus {
        Color32::from_rgb(65, 173, 255)
    } else if primary {
        Color32::from_gray(160)
    } else {
        Color32::from_gray(171)
    };
    let mut mesh = egui::epaint::Mesh::default();
    let normal = [
        253, 252, 251, 250, 249, 248, 247, 246, 245, 244, 243, 242, 240, 239, 238, 239,
    ];
    // Per-line Fusion highlights for 18px inline controls. The default
    // remains darker after keyboard focus moves to the tabs below it.
    let resting = [
        252, 251, 250, 248, 247, 246, 244, 243, 242, 240, 239, 238, 236, 235, 234, 235,
    ];
    let highlighted: [u32; 16] = [
        0xfcfcfd, 0xfafbfc, 0xf8fafb, 0xf7f8fa, 0xf5f7f9, 0xf3f6f8, 0xf2f4f7, 0xf0f3f6, 0xeef2f5,
        0xedf0f4, 0xebeff3, 0xe9eef2, 0xe8ecf0, 0xe6ebef, 0xe4eaee, 0xe6ebef,
    ];
    for (i, &shade) in normal.iter().enumerate() {
        let c = if response.is_pointer_button_down_on() {
            Color32::from_gray(218)
        } else if focus {
            let [_, red, green, blue] = highlighted[i].to_be_bytes();
            Color32::from_rgb(red, green, blue)
        } else if primary {
            Color32::from_gray(resting[i])
        } else {
            Color32::from_gray(shade)
        };
        mesh.add_colored_rect(
            widgets::rect(r.left() + 1., r.top() + 1. + i as f32, r.width() - 2., 1.),
            c,
        );
    }
    p.add(egui::Shape::mesh(mesh));
    p.rect_stroke(r, 2, Stroke::new(1.0_f32, edge), egui::StrokeKind::Inside);
    widgets::text(
        &p,
        r.center(),
        Align2::CENTER_CENTER,
        "Hex",
        FontId::monospace(13.),
        widgets::TEXT,
        Color32::from_gray(245),
    );
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), "Hex")
    });
    response
}

impl Header {
    fn select(&mut self, field: usize) {
        if field < self.field_count() {
            self.selected = Some(field);
            self.active_row = true;
            self.byte = Some(self.layout(field).1);
            self.next_byte = self.byte;
        }
    }

    fn title(&self) -> &'static str {
        match self.fields {
            HeaderFields::Import { .. } => "Import Header",
            HeaderFields::Section(_) => "Section Header",
            HeaderFields::Debug(_) => "Debug Header",
            // DiE 4.1.0 PEWidget::typeIdToString has no directory entry.
            // This is the actual title of the Address/Size descriptor.
            HeaderFields::Directory(_) => "Unknown",
        }
    }
    fn move_cell(&mut self, key: Key, control: bool) {
        let at = self.selected.unwrap_or_default();
        let last = self.field_count() - 1;
        match key {
            Key::ArrowUp => self.select(at.saturating_sub(1)),
            Key::ArrowDown => self.select((at + 1).min(last)),
            Key::ArrowLeft => self.column = self.column.saturating_sub(1),
            Key::ArrowRight => self.column = (self.column + 1).min(5),
            Key::PageUp => self.select(0),
            Key::PageDown => self.select(last),
            Key::Home => {
                self.column = 0;
                if control {
                    self.select(0);
                }
            }
            Key::End => {
                self.column = 5;
                if control {
                    self.select(last);
                }
            }
            _ => {}
        }
    }

    fn field_count(&self) -> usize {
        match &self.fields {
            HeaderFields::Import { values, .. } => values.len(),
            HeaderFields::Section(v) => v.len(),
            HeaderFields::Debug(v) => v.len(),
            HeaderFields::Directory(v) => v.len(),
        }
    }
    fn layout(&self, i: usize) -> (&'static str, usize, usize) {
        match self.fields {
            HeaderFields::Import { .. } => (super::pe_import_model::FIELD_NAMES[i], i * 4, 4),
            HeaderFields::Section(_) => SECTION_FIELDS[i],
            HeaderFields::Debug(_) => DEBUG_FIELDS[i],
            HeaderFields::Directory(_) => (["Address", "Size"][i], i * 4, 4),
        }
    }
    fn field_value(&self, i: usize) -> String {
        match &self.fields {
            HeaderFields::Import { values, .. } => format!("{:08x}", values[i]),
            HeaderFields::Section(v) => v[i].clone(),
            HeaderFields::Debug(v) => v[i].clone(),
            HeaderFields::Directory(v) => v[i].clone(),
        }
    }
    fn descriptor_len(&self) -> usize {
        let (_, at, len) = self.layout(self.field_count() - 1);
        at + len
    }
    fn import_comment(&self, field: usize, metadata: &serde_json::Value) -> String {
        let HeaderFields::Import {
            library, targets, ..
        } = &self.fields
        else {
            return String::new();
        };
        if field == 3 {
            return library.clone();
        }
        let Some(off) = targets[field].map(|n| n as u64) else {
            return String::new();
        };
        let sections = metadata["section_headers"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let section = sections.iter().enumerate().rev().find_map(|(i, s)| {
            let at = s["raw_offset"].as_u64()?;
            let len = s["raw_size"].as_u64()?;
            if off.checked_sub(at)? < len {
                let name = s["name"].as_str()?;
                Some(format!("Section ({}) [\"{name}\"]", i + 1))
            } else {
                None
            }
        });
        // Only offsets already validated by the PE mapper reach this
        // point. Other than section data its only region is the header.
        section.unwrap_or_else(|| "Header".to_owned())
    }
    #[cfg(test)]
    fn bytes(&self) -> [u8; 20] {
        let HeaderFields::Import { values, .. } = self.fields else {
            panic!("import descriptor required")
        };
        let mut bytes = [0; 20];
        for (out, value) in bytes.chunks_exact_mut(4).zip(values) {
            out.copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    fn draw(&mut self, ui: &mut Ui, report: &Report, icons: &Icons) {
        let area = ui.available_rect_before_wrap();
        let at = |x, y, w, h| widgets::rect(area.left() + x, area.top() + y, w, h);
        let width = area.width();
        let section = matches!(self.fields, HeaderFields::Section(_));
        let debug = matches!(self.fields, HeaderFields::Debug(_));
        let size = self.descriptor_len();
        let count = self.field_count();
        let mut readonly = true;
        widgets::checkbox(ui, at(width - 74., 0., 74., 22.), "Readonly", &mut readonly)
            .on_hover_text("Headers are inspected without changing the source file.");

        let table_top = 27.;
        let height = self.split.unwrap_or(area.height() - 231.).clamp(
            21. + 19. * count as f32,
            (area.height() - table_top - 70.).max(21. + 19. * count as f32),
        );
        let table = at(0., table_top, width, height);
        let grid = Color32::from_gray(200);
        let p = ui.painter().clone();
        p.rect(
            table,
            0,
            Color32::WHITE,
            Stroke::new(1.0_f32, Color32::from_gray(185)),
            egui::StrokeKind::Inside,
        );
        // Header columns are content-sized. Only the comment stretches;
        // scale down as a group when the dialog is narrowed.
        let cut = |x: f32| ((width / 866.).min(1.) * x).round();
        let cols = if matches!(self.fields, HeaderFields::Directory(_)) {
            [
                0.,
                cut(63.),
                cut(115.),
                cut(162.),
                cut(294.),
                cut(514.),
                width,
            ]
        } else if debug {
            [
                0.,
                cut(135.),
                cut(187.),
                cut(234.),
                cut(366.),
                cut(586.),
                width,
            ]
        } else if section {
            [
                0.,
                cut(167.),
                cut(219.),
                cut(282.),
                cut(414.),
                cut(634.),
                width,
            ]
        } else {
            [
                0.,
                cut(151.),
                cut(203.),
                cut(250.),
                cut(382.),
                cut(602.),
                width,
            ]
        };
        let mono = FontId::monospace(13.);
        let head = widgets::rect(table.left() + 1., table.top() + 1., width - 2., 20.);
        for (i, header) in ["Name", "Offset", "Type", "Value", "", ""]
            .into_iter()
            .enumerate()
        {
            let cell = widgets::rect(
                head.left() + cols[i],
                head.top(),
                cols[i + 1] - cols[i],
                20.,
            );
            crate::app::strings::surface::table_header(
                ui,
                cell.intersect(head),
                i,
                "",
                false,
                i == 5,
                None,
                &mono,
            );
            widgets::header_text(
                &p.with_clip_rect(cell),
                cell.center(),
                Align2::CENTER_CENTER,
                header,
                &mono,
                20.,
            );
        }
        let row_area = widgets::rect(
            table.left() + 1.,
            table.top() + 21.,
            width - 2.,
            19. * count as f32,
        );
        if ui.input(|i| {
            i.pointer.any_pressed()
                && i.pointer
                    .interact_pos()
                    .is_some_and(|p| !row_area.contains(p))
        }) {
            self.active_row = false;
            self.default_hex = false;
        }
        if self.active_row && !ui.memory(|m| m.any_popup_open()) {
            let at = self.selected.unwrap_or_default();
            if let Some((key, control)) = ui.input_mut(|input| {
                let control = input.modifiers.ctrl;
                let modifiers = if control {
                    Modifiers::CTRL
                } else {
                    Modifiers::NONE
                };
                [
                    Key::ArrowUp,
                    Key::ArrowDown,
                    Key::ArrowLeft,
                    Key::ArrowRight,
                    Key::PageUp,
                    Key::PageDown,
                    Key::Home,
                    Key::End,
                ]
                .into_iter()
                .find(|key| input.consume_key(modifiers, *key))
                .map(|key| (key, control))
            }) {
                self.move_cell(key, control);
                ui.ctx().request_repaint();
            }
            if ui.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy))) {
                ui.ctx().copy_text(self.field_value(at));
            }
        }
        for i in 0..count {
            let (label, rel, len) = self.layout(i);
            let y = table.top() + 21. + 19. * i as f32;
            let row = widgets::rect(table.left() + 1., y, table.width() - 2., 19.);
            let val = self.field_value(i);
            let resp = ui.interact(row, ui.id().with(("import-header-row", i)), Sense::click());
            if resp.clicked() || resp.secondary_clicked() {
                self.select(i);
                let x = resp
                    .interact_pointer_pos()
                    .map_or(0., |p| p.x - table.left());
                self.column = cols[1..].iter().position(|&end| x < end).unwrap_or(5);
                ui.ctx().request_repaint();
            }
            resp.context_menu(|ui| {
                if structure_menu_item(ui, "Copy", "Copy", true).clicked() {
                    ui.ctx().copy_text(val.clone());
                    ui.close_menu();
                }
            });
            let selected = self.selected == Some(i);
            let active = selected && self.active_row;
            let bg = if active {
                widgets::HIGHLIGHT
            } else if selected {
                widgets::WINDOW
            } else {
                Color32::WHITE
            };
            let fg = if active {
                Color32::WHITE
            } else {
                widgets::TEXT
            };
            if selected {
                p.rect_filled(row, 0, bg);
            }
            let cell = |index: usize| {
                widgets::rect(
                    table.left() + cols[index] + 1.,
                    y,
                    (cols[index + 1] - cols[index] - 1.).max(1.),
                    18.,
                )
            };
            if active {
                tree_highlight(&p, cell(self.column));
            }
            let print_cell = |ui: &Ui, index, name: &str| {
                line(
                    ui,
                    cell(index).translate(vec2(-1., 0.)),
                    name,
                    mono.clone(),
                    fg,
                    bg,
                )
            };
            print_cell(ui, 0, label);
            let offset = cell(1);
            widgets::text(
                &p.with_clip_rect(offset),
                pos2(offset.right() - 3., offset.center().y),
                Align2::RIGHT_CENTER,
                &format!("{rel:04x}"),
                mono.clone(),
                fg,
                bg,
            );
            print_cell(
                ui,
                2,
                match len {
                    8 => "BYTE[8]",
                    2 => "WORD",
                    _ => "DWORD",
                },
            );
            widgets::field(
                ui,
                cell(3),
                &val,
                len != 8 && u32::from_str_radix(&val, 16).is_ok_and(|v| v != 0),
            );
            let hex = match &self.fields {
                HeaderFields::Import { targets, .. } => {
                    targets[i].is_some_and(|off| (off as u64) < report.stamp.len)
                }
                HeaderFields::Section(_) => matches!(i, 2 | 4),
                HeaderFields::Debug(_) | HeaderFields::Directory(_) => false,
            };
            if hex {
                // In the pinned viewer, the InvWidget Hex signal for these
                // fields is not connected. Clicking focuses the button and
                // must not close the header or change the current file.
                let primary = i == if section { 2 } else { 0 };
                if descriptor_hex_field(ui, cell(4), i, primary, primary && self.default_hex)
                    .clicked()
                {
                    self.active_row = false;
                    self.default_hex = false;
                }
            }
            if section && i == 9 {
                let flags = u32::from_str_radix(&val, 16).unwrap_or_default();
                widgets::combo(ui, cell(4), "section-flags", "Flags", |ui| {
                    for (bit, title) in [
                        (0x20, "CODE"),
                        (0x40, "INITIALIZED_DATA"),
                        (0x80, "UNINITIALIZED_DATA"),
                        (0x2000000, "DISCARDABLE"),
                        (0x4000000, "NOT_CACHED"),
                        (0x8000000, "NOT_PAGED"),
                        (0x10000000, "SHARED"),
                        (0x20000000, "EXECUTE"),
                        (0x40000000, "READ"),
                        (0x80000000, "WRITE"),
                    ] {
                        let mut on = flags & bit != 0;
                        ui.add_enabled(
                            false,
                            egui::Checkbox::new(&mut on, format!("IMAGE_SCN_{title}")),
                        );
                    }
                });
            }
            if debug && i == 4 {
                let kind = u32::from_str_radix(&val, 16).unwrap_or_default();
                let label = DEBUG_TYPES
                    .iter()
                    .find(|&&(id, _)| id == kind)
                    .map(|p| p.1)
                    .unwrap_or("");
                widgets::combo(ui, cell(4), "debug-type", label, |ui| {
                    for &(id, name) in DEBUG_TYPES {
                        ui.add_enabled(false, egui::Button::new(name).selected(id == kind));
                    }
                });
            }
            let comment = self.import_comment(i, &report.value["pe_metadata"]);
            print_cell(ui, 5, &comment);
            p.hline(
                row.x_range(),
                row.bottom() - 0.5,
                Stroke::new(1.0_f32, grid),
            );
        }
        for x in cols[1..6]
            .iter()
            .map(|x| table.left() + x + 0.5)
            .chain(std::iter::once(table.right() - 1.5))
        {
            p.vline(
                x,
                (table.top() + 21.)..=(table.top() + 21. + count as f32 * 19.),
                Stroke::new(1.0_f32, grid),
            );
        }
        let grip = widgets::rect(area.left(), table.bottom(), width, 4.);
        let resp = ui
            .interact(grip, ui.id().with("import-header-split"), Sense::drag())
            .on_hover_cursor(egui::CursorIcon::ResizeVertical);
        if resp.dragged()
            && let Some(p) = resp.interact_pointer_pos()
        {
            self.split = Some(p.y - table.top());
        }
        for i in -2..=2 {
            let x = grip.center().x + i as f32 * 3.;
            p.rect_filled(
                widgets::rect(x, grip.center().y, 1., 1.),
                0,
                Color32::from_gray(155),
            );
        }
        let raw = pe_preview_tabs(
            ui,
            Rect::from_min_max(pos2(area.left(), grip.bottom()), area.max),
            &mut self.strings,
        );
        if !raw.is_positive() {
            ui.advance_cursor_after_rect(area);
            return;
        }
        if self.strings {
            widgets::inside(ui, raw, "import-header-strings", |ui| {
                self.preview.set_direct_open(false);
                self.preview
                    .draw_region(ui, report, icons, self.offset, size, None)
            });
        } else {
            let nav = self.next_byte.take().map(|pos| {
                (
                    (self.offset + pos) as u64,
                    self.selected.map_or(1, |i| self.layout(i).2) as u64,
                )
            });
            let (_, (selected, _)) = widgets::inside(ui, raw, "import-header-hex", |ui| {
                binary_hex_descriptor(ui, report, self.offset as u64, size as u64, nav)
            });
            self.byte = selected
                .checked_sub(self.offset as u64)
                .map(|pos| pos as usize);
        }
        ui.advance_cursor_after_rect(area);
    }
}

impl Demangle {
    fn draw(&mut self, ui: &mut Ui) -> bool {
        let area = ui.available_rect_before_wrap();
        let at = |x, y, w, h| widgets::rect(area.left() + x, area.top() + y, w, h);
        let width = area.width();
        let mut dirty = false;
        let font = widgets::controls(ui);
        line(
            ui,
            at(-4., 0., width, 16.),
            "Mode",
            font.clone(),
            widgets::TEXT,
            widgets::WINDOW,
        );
        widgets::border(ui, at(1., 18., width - 1., 30.));
        widgets::combo(
            ui,
            at(5., 21., width - 10., 22.),
            "import-demangle-mode",
            MODES[self.mode],
            |ui| {
                egui::ScrollArea::vertical()
                    .max_height(485.)
                    .show(ui, |ui| {
                        ui.set_min_width((width - 10.).max(100.));
                        for (i, label) in MODES.into_iter().enumerate() {
                            if ui.selectable_label(i == self.mode, label).clicked() {
                                self.mode = i;
                                dirty = true;
                                ui.close_menu();
                            }
                        }
                    });
            },
        );
        let content_h = ((area.height() - 107.) / 2.).max(29.);
        let edit = at(0., 54., width, content_h);
        let output = at(0., 79. + content_h, width, content_h);
        for (i, r) in [(0, edit), (1, output)] {
            if i == 1 {
                line(
                    ui,
                    at(-4., 58. + content_h, width, 17.),
                    self.detected,
                    font.clone(),
                    widgets::TEXT,
                    widgets::WINDOW,
                );
            }
            ui.painter().rect(
                r,
                0,
                Color32::WHITE,
                Stroke::new(1.0_f32, Color32::from_gray(171)),
                egui::StrokeKind::Inside,
            );
            widgets::inside(
                ui,
                r,
                if i == 0 {
                    "import-mangled"
                } else {
                    "import-demangled"
                },
                |ui| {
                    let mut readonly = self.output.as_str();
                    let box_text: &mut dyn egui::TextBuffer = if i == 0 {
                        &mut self.input
                    } else {
                        &mut readonly
                    };
                    let response = ui.add_sized(
                        r.size(),
                        egui::TextEdit::multiline(box_text)
                            .font(font.clone())
                            .frame(false)
                            .char_limit(4096),
                    );
                    dirty |= i == 0 && response.changed();
                },
            );
        }
        if dirty {
            self.refresh();
        }
        let r = at(width - 80., area.height() - 21., 80., 21.);
        let ok = widgets::button(ui, r, "OK", true);
        ui.painter().rect_stroke(
            r,
            3,
            Stroke::new(1.0_f32, Color32::from_rgb(52, 157, 255)),
            egui::StrokeKind::Inside,
        );
        ok.clicked()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_header_snapshot_serializes_exactly_20_bytes() {
        let h = Header {
            fields: HeaderFields::Import {
                values: [0x1122_3344, 0, 0, 5, 6],
                targets: [None; 5],
                library: String::new(),
            },
            offset: 0x210,
            selected: None,
            active_row: false,
            column: 0,
            default_hex: true,
            byte: None,
            next_byte: None,
            split: None,
            strings: false,
            preview: Default::default(),
        };
        assert_eq!(&h.bytes()[..4], &[0x44, 0x33, 0x22, 0x11]);
        assert_eq!(&h.bytes()[16..], &[6, 0, 0, 0]);
    }

    #[test]
    fn zero_original_thunk_is_a_header_comment_not_a_navigation_target() {
        let mut aux = ImportAux::default();
        aux.open_fields(
            0x200,
            HeaderFields::Import {
                values: [0, 0, 0, 0x1180, 0x1100],
                targets: [Some(0), None, None, Some(0x380), Some(0x300)],
                library: "ALPHA.dll".into(),
            },
        );
        let Some(Popup::Header(h)) = aux.popup.as_mut() else {
            panic!("no header")
        };
        let pe = serde_json::json!({"section_headers":[{"raw_offset":512,"raw_size":512,"name":".idata"}]});
        assert_eq!(h.descriptor_len(), 20);
        assert_eq!(h.import_comment(0, &pe), "Header");
        assert_eq!(h.import_comment(1, &pe), "");
        assert_eq!(h.import_comment(3, &pe), "ALPHA.dll");
        assert_eq!(h.import_comment(4, &pe), "Section (1) [\".idata\"]");
        h.select(3);
        assert_eq!(h.next_byte, Some(12));
        h.select(4);
        assert_eq!(h.next_byte, Some(16));
        h.move_cell(Key::ArrowUp, false);
        h.move_cell(Key::End, false);
        assert_eq!((h.selected, h.column), (Some(3), 5));
        assert_eq!(h.next_byte, Some(12));
        h.move_cell(Key::ArrowLeft, false);
        assert_eq!(h.column, 4);
        h.move_cell(Key::Home, true);
        assert_eq!((h.selected, h.column), (Some(0), 0));
    }

    #[test]
    fn directory_header_is_an_eight_byte_pair_of_dwords() {
        let mut aux = ImportAux::default();
        aux.open_directory(0x138, ["00002010".into(), "00000054".into()]);
        let Some(Popup::Header(h)) = aux.popup.as_mut() else {
            panic!("missing header")
        };
        assert_eq!(h.title(), "Unknown");
        assert_eq!(h.field_count(), 2);
        assert_eq!(h.layout(0), ("Address", 0, 4));
        assert_eq!(h.layout(1), ("Size", 4, 4));
        assert_eq!(h.field_value(1), "00000054");
        assert_eq!(h.descriptor_len(), 8);
        h.select(1);
        assert_eq!(h.next_byte, Some(4));
        assert!(aux.dismiss());
    }

    #[test]
    fn pe_import_section_header_is_distinct_from_raw_data() {
        let row = TableRow {
            offset: Some(0x600),
            size: 0x200,
            cells: [
                "1", ".rdata", "00000200", "00002000", "00000200", "00000600", "00000000",
                "00000000", "0000", "0000", "40000040",
            ]
            .map(str::to_owned)
            .to_vec(),
        };
        let (offset, columns) = section_descriptor(0x178, 1, 0x800, &row).unwrap();
        assert_eq!(offset, 0x1a0);
        assert!(section_descriptor(0x178, 1, 0x1c7, &row).is_none());
        assert!(section_descriptor(usize::MAX, 1, 0x800, &row).is_none());
        assert!(section_descriptor(0x178, usize::MAX, 0x800, &row).is_none());
        let mut aux = ImportAux::default();
        aux.open_section(offset, columns);
        let Some(Popup::Header(h)) = aux.popup.as_mut() else {
            panic!("no header")
        };
        assert_eq!(h.field_value(0), ".rdata");
        assert_eq!(h.field_count(), 10);
        assert_eq!(h.layout(0).2, 8);
        assert_eq!(h.field_value(4), "00000600");
        assert_eq!(h.layout(7).2, 2);
        h.select(9);
        assert_eq!(h.next_byte, Some(36));
        assert_eq!(h.layout(9).2, 4);
        h.select(usize::MAX);
        assert_eq!(h.selected, Some(9));
        assert!(aux.dismiss());
        assert!(!aux.is_open());
    }

    #[test]
    fn import_demangle_does_not_execute_symbols() {
        assert_eq!(
            undecorate("_Z3foov", 2).map(|v| v.0).as_deref(),
            Some("foo()")
        );
        assert!(undecorate("", 0).is_none());
        assert!(undecorate(&"?".repeat(4097), 0).is_none());
        #[cfg(windows)]
        assert!(
            undecorate("?square@@YAHH@Z", 4)
                .unwrap()
                .0
                .contains("square")
        );
    }
}
