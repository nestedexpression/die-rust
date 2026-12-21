use super::*;
const VALUE_TYPES: [&str; 14] = [
    "Hexadecimal byte (8-bit)",
    "Hexadecimal word (16-bit)",
    "Hexadecimal dword (32-bit)",
    "Hexadecimal qword (64-bit)",
    "Signed integer (8-bit)",
    "Unsigned integer (8-bit)",
    "Signed integer (16-bit)",
    "Unsigned integer (16-bit)",
    "Signed integer (32-bit)",
    "Unsigned integer (32-bit)",
    "Signed integer (64-bit)",
    "Unsigned integer (64-bit)",
    "Floating point (32-bit)",
    "Floating point (64-bit)",
];

pub(super) fn dialog(
    ctx: &egui::Context,
    q: &mut bp_data::Query,
    entries: &mut [String; 3],
    icons: &Icons,
    focus: &mut bool,
) -> Option<bool> {
    let id = egui::ViewportId::from_hash_of("binary-search-query");
    let size = vec2(520., 306.);
    let mut result = None;
    let mut builder = egui::ViewportBuilder::default()
        .with_title("Search")
        .with_app_id("BinaryFacet")
        .with_taskbar(false)
        .with_resizable(true)
        .with_min_inner_size(size)
        .with_maximize_button(false)
        .with_minimize_button(false)
        .with_inner_size(size)
        .with_drag_and_drop(false)
        .with_clamp_size_to_monitor_size(true);
    if let Some(parent) = ctx.input(|i| i.viewport().inner_rect) {
        builder = builder.with_position(parent.center() - (size + vec2(16., 39.)) * 0.5);
    }
    ctx.show_viewport_immediate(id, builder, |child, class| {
        if child.input(|i| i.viewport().close_requested() || i.key_pressed(Key::Escape)) {
            result = Some(false);
            return;
        }
        let draw = |ui: &mut Ui| {
            ui.set_min_size(size);
            if class == egui::ViewportClass::Embedded {
                ui.set_max_size(size);
            }
            result = editor(ui, q, entries, icons, focus);
        };
        if class == egui::ViewportClass::Embedded {
            egui::Modal::new(egui::Id::new("binary-search-modal")).show(child, draw);
        } else {
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(widgets::WINDOW))
                .show(child, draw);
        }
    });
    result
}

fn input(
    ui: &mut Ui,
    area: Rect,
    id: &str,
    text: &mut String,
    hint: &str,
    mono: bool,
    focus: &mut bool,
) {
    let font = if mono {
        FontId::monospace(13.)
    } else {
        widgets::controls(ui)
    };
    let numeric = id == "query-number";
    let response = crate::app::strings::surface::edit(
        ui,
        area,
        id,
        text,
        hint,
        true,
        font,
        if numeric { 32767 } else { 256 },
        false,
    );
    if !numeric && response.changed() {
        // QLineEdit::maxLength counts UTF-16 code units, not Rust chars.
        let mut units = 0;
        if let Some((cut, _)) = text.char_indices().find(|(_, ch)| {
            units += ch.len_utf16();
            units > 256
        }) {
            text.truncate(cut);
        }
    }
    if *focus {
        response.request_focus();
        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), response.id) {
            use egui::text::{CCursor, CCursorRange};
            state.cursor.set_char_range(Some(CCursorRange::two(
                CCursor::new(0),
                CCursor::new(text.chars().count()),
            )));
            state.store(ui.ctx(), response.id);
        }
        *focus = false;
    }
}

fn editor(
    ui: &mut Ui,
    q: &mut bp_data::Query,
    entries: &mut [String; 3],
    icons: &Icons,
    focus: &mut bool,
) -> Option<bool> {
    let origin = ui.max_rect().min;
    let dx = (ui.max_rect().width() - 520.).max(0.);
    let dy = (ui.max_rect().height() - 306.).max(0.);
    // The form's value column stretches; the actions stay bottom-right.
    let r = |x: f32, y: f32, w: f32, h: f32| {
        let right = ((y == 97. || y == 96.) && x > 300.) || y == 274.;
        let left = x + if right { dx } else { 0. };
        let top = y + if y > 220. { dy } else { 0. };
        let width = w + if w >= 395. { dx } else { 0. };
        let height = h + if y == 34. { dy } else { 0. };
        Rect::from_min_size(origin + vec2(left, top), vec2(width, height))
    };
    let box_area = r(11., 34., 498., 183.);
    ui.painter().rect(
        box_area,
        0,
        Color32::from_gray(250),
        Stroke::new(1.0_f32, widgets::EDGE),
        egui::StrokeKind::Inside,
    );
    for (i, (label, x, w)) in [
        ("String", 11., 52.),
        ("Signature", 63., 71.),
        ("Value", 134., 49.),
    ]
    .into_iter()
    .enumerate()
    {
        if bp_panels::tab(ui, r(x, 11., w, 24.), label, q.kind == i) {
            q.kind = i;
            *focus = true;
        }
    }
    let text = &mut entries[q.kind];
    if q.kind <= 1 {
        let sig = q.kind == 1;
        bp_label(
            ui,
            r(21., 42., 340., 21.),
            if sig {
                "Byte signature:"
            } else {
                "Text to find:"
            },
        );
        input(
            ui,
            r(22., 66., 476., 23.),
            "query-text",
            text,
            if sig {
                "e.g. 4D 5A ?? 00"
            } else {
                "Enter text to search for"
            },
            sig,
            focus,
        );
        if sig {
            bp_label(
                ui,
                r(21., 94., 470., 22.),
                "Enter hexadecimal byte pairs. Use ?? to match any byte.",
            );
        } else {
            bp_check(
                ui,
                r(22., 97., 130., 23.),
                "Match case",
                &mut q.case_sensitive,
            );
            bp_label(ui, r(302., 97., 56., 22.), "Encoding:");
            let enc = ["ANSI", "UTF-16 LE", "UTF-8"];
            widgets::combo(
                ui,
                r(358., 96., 140., 23.),
                "query-encoding",
                enc[q.encoding],
                |ui| {
                    for (i, name) in enc.iter().enumerate() {
                        ui.selectable_value(&mut q.encoding, i, *name);
                    }
                },
            );
        }
    } else {
        bp_label(ui, r(69., 46., 34., 22.), "Type:");
        widgets::combo(
            ui,
            r(103., 45., 395., 23.),
            "query-value-type",
            VALUE_TYPES[q.width],
            |ui| {
                for (i, name) in VALUE_TYPES.iter().enumerate() {
                    ui.selectable_value(&mut q.width, i, *name);
                }
            },
        );
        bp_label(ui, r(67., 74., 36., 22.), "Value:");
        let (example, hint) = match q.width {
            0 => ("00 to FF", "Enter 1 or 2 hexadecimal digits."),
            1 => ("0000 to FFFF", "Enter up to 4 hexadecimal digits."),
            2 => ("e.g. DEADBEEF", "Enter up to 8 hexadecimal digits."),
            3 => (
                "e.g. 0123456789ABCDEF",
                "Enter up to 16 hexadecimal digits.",
            ),
            4 | 6 | 8 | 10 => ("e.g. -42", "Enter a signed decimal integer."),
            5 | 7 | 9 | 11 => ("e.g. 255", "Enter an unsigned decimal integer."),
            _ => ("e.g. 3.14159", "Enter a finite decimal number."),
        };
        input(
            ui,
            r(103., 73., 395., 23.),
            "query-number",
            text,
            example,
            false,
            focus,
        );
        bp_label(ui, r(103., 104., 395., 22.), hint);
        ui.scope(|ui| {
            if matches!(q.width, 0 | 4 | 5) {
                ui.disable();
            }
            bp_label(ui, r(38., 134., 65., 22.), "Endianness:");
            widgets::combo(
                ui,
                r(103., 134., 395., 23.),
                "query-endian",
                if q.big { "BE" } else { "LE" },
                |ui| {
                    ui.selectable_value(&mut q.big, false, "LE");
                    ui.selectable_value(&mut q.big, true, "BE");
                },
            );
        });
        bp_label(ui, r(21., 162., 82., 22.), "Encoded bytes:");
    }
    q.text.clone_from(text);
    let parsed = q.pattern();
    if q.kind == 2 {
        let hex = parsed
            .as_ref()
            .map(|b| {
                b.iter()
                    .map(|(byte, _)| format!("{byte:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let area = r(103., 162., 395., 23.);
        widgets::edit_frame(ui, area, false);
        bp_label(ui, area.shrink(3.), &hex);
    }
    let message = q.status(&parsed);
    bp_label(ui, r(11., 236., 498., 22.), &message);
    if icons
        .button(ui, r(429., 274., 80., 21.), "", "Cancel", true)
        .clicked()
    {
        return Some(false);
    }
    let can_find = parsed.is_ok();
    let find = icons
        .button(ui, r(343., 274., 80., 21.), "", "Find", can_find)
        .clicked();
    if can_find && (find || ui.input(|i| i.key_pressed(Key::Enter))) {
        return Some(true);
    }
    None
}

// Resolve the same file-backed portions presented by the inspector.
// Sections are copied once on the UI thread; the worker never touches a UI.
pub(super) struct Locations {
    sections: Vec<(u64, u64, u64, String)>,
    base: u64,
    address_width: usize,
    text: bool,
    flat: bool,
}

impl Locations {
    pub(super) fn new(r: &Report, binary: bool) -> Self {
        let flat = binary || r.selector_label() == "Binary";
        let text = !flat && matches!(r.selector_label(), "Text" | "Unicode" | "UTF8");
        let base = r.value["pe_metadata"]["image_base"]
            .as_u64()
            .unwrap_or_default();
        let mut sections = Vec::new();
        if !flat
            && !text
            && let Some(all) = r.value["format"]["sections"].as_array()
        {
            for (i, s) in all.iter().take(u16::MAX as usize).enumerate() {
                let Some(start) = s["offset"].as_u64() else {
                    continue;
                };
                let size = s["size"].as_u64().unwrap_or_default();
                if start >= r.stamp.len || size == 0 {
                    continue;
                }
                let addr = s["address"].as_u64().unwrap_or(start);
                let address = if addr < base {
                    addr.saturating_add(base)
                } else {
                    addr
                };
                let title = s["name"].as_str().unwrap_or_default();
                sections.push((
                    start,
                    start.saturating_add(size),
                    address,
                    format!("Section ({}) [\"{title}\"]", i + 1),
                ));
            }
            sections.sort_by_key(|s| s.0);
        }
        let largest = sections
            .iter()
            .map(|(start, end, addr, _)| addr.saturating_add(end - start))
            .max()
            .unwrap_or_default()
            .max(base.saturating_add(r.stamp.len));
        Self {
            sections,
            base,
            address_width: bp_map::width_for(largest),
            text,
            flat,
        }
    }
    pub(super) fn apply(&self, rows: &mut [TableRow]) {
        if self.flat {
            return;
        }
        for row in rows {
            let Some(at) = row.offset.map(|v| v as u64) else {
                continue;
            };
            if self.text {
                row.cells[2].clear();
                row.cells[3] = "Text content".into();
            } else if !self.sections.is_empty() {
                let index = self.sections.partition_point(|s| s.0 <= at);
                let (address, region) = if let Some((start, _, address, title)) = index
                    .checked_sub(1)
                    .and_then(|i| self.sections.get(i))
                    .filter(|s| at < s.1)
                {
                    (address.saturating_add(at - start), title.as_str())
                } else {
                    (self.base.saturating_add(at), "Header")
                };
                row.cells[2] = format!("{address:0digits$x}", digits = self.address_width);
                row.cells[3] = region.into();
            }
        }
    }
}

pub(super) fn selectors(
    ui: &mut Ui,
    r: &Report,
    p: BpRect,
    kind: Rect,
    mode: Rect,
    binary: &mut bool,
) {
    let selected = r.selector_label();
    if selected.is_empty() || selected == "Binary" {
        p.type_fields(ui, r, kind, mode);
        return;
    }
    let label = if *binary { "Binary" } else { selected };
    widgets::combo(ui, kind, "query-type", label, |ui| {
        ui.selectable_value(binary, false, selected);
        ui.selectable_value(binary, true, "Binary");
    });
    let mode_label = if *binary {
        "Regions"
    } else if label == "MSDOS" {
        "Segments"
    } else if r.value["format"]["sections"]
        .as_array()
        .is_some_and(|a| !a.is_empty())
    {
        "Sections"
    } else {
        "Regions"
    };
    widgets::combo(ui, mode, "query-map", mode_label, |ui| {
        let _ = ui.selectable_label(true, mode_label);
    });
}
