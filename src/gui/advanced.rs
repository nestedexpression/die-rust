//! File-sensitive controls in FormatWidgets' advanced pages.
use super::*;
use crate::widgets::{border, field, rect};

fn group(ui: &Ui, r: Rect, title: &str) -> Rect {
    widgets::nested_group(ui, r, title, true)
}
use egui::Rect;

// XOptions::adjustToolButton uses a 16x16 QIcon and TextBesideIcon.
// Use the original text-only size hints as a floor; the left tool column
// stays pinned while the expanding spacer absorbs resizing before column 2.
const ICON_SPACE: f32 = 16. + 4.;
const TOOL_HINTS: [f32; 7] = [56., 86., 52., 41., 55., 69., 66.];
const TOOLS: [[(&str, &str); 7]; 2] = [
    [
        ("Info", "File info"),
        ("MemoryMap", "Memory map"),
        ("Disasm", "Disasm"),
        ("Binary", "Hex"),
        ("String", "Strings"),
        ("Signature", "Signatures"),
        ("Virustotal", "VirusTotal"),
    ],
    [
        ("Mime", "MIME"),
        ("Image", "Visualization"),
        ("Search", "Search"),
        ("Hash", "Hash"),
        ("Entropy", "Entropy"),
        ("Extract", "Extractor"),
        ("Yara", "YARA"),
    ],
];
const RESOURCES_WIDTH: f32 = 128. + 2. * ICON_SPACE;

/// Both rows share edges. Compact the six gaps at the minimum client size
/// instead of clipping the icon or the final letters of each caption.
fn tool_columns(panel: Rect) -> [(f32, f32); 7] {
    let widths = TOOL_HINTS.map(|w| w + ICON_SPACE);
    let room = (panel.width() - 6.).max(0.);
    let natural = widths.iter().sum::<f32>();
    let gap = ((room - natural) / 6.).floor().clamp(0., 6.);
    let scale = (room / natural).min(1.);
    let mut right = panel.right() - 3.;
    let mut columns = [(0., 0.); 7];
    for i in (0..7).rev() {
        let w = widths[i] * scale;
        let x = if i == 0 { panel.left() + 3. } else { right - w };
        columns[i] = (x.round(), (x + w).round() - x.round());
        right = x - gap;
    }
    columns
}

struct ArchiveStrip {
    name: Rect,
    jar: Option<Rect>,
    android: Option<Rect>,
    files: Rect,
    unpack: Rect,
}

/// formatswidget.ui horizontalLayout_23 keeps the title and both manifest
/// controls to the left of the expanding gap. The right pair stays fixed.
/// A long format/version caption can shrink, but never covers another tool.
fn archive_buttons(panel: Rect, name_width: f32, jar: bool, android: bool) -> ArchiveStrip {
    let top = panel.top() + 2.;
    let left = panel.left() + 3.;
    let right = panel.right() - 3.;
    let unpack = rect(right - 54. - ICON_SPACE, top, 54. + ICON_SPACE, 22.);
    let files = rect(
        unpack.left() - 6. - 37. - ICON_SPACE,
        top,
        37. + ICON_SPACE,
        22.,
    );
    let max =
        files.left() - 6. - left - if jar { 116. } else { 0. } - if android { 151. } else { 0. };
    let name = rect(left, top, name_width.min(max.max(47.)), 22.);
    let jar = jar.then(|| rect(name.right() + 6., top, 110., 22.));
    let android = android.then(|| rect(jar.unwrap_or(name).right() + 6., top, 145., 22.));
    ArchiveStrip {
        name,
        jar,
        android,
        files,
        unpack,
    }
}

/// The PE record list can legitimately be empty despite a backed directory.
/// Leave such headers accessible via the structure viewer's raw range. A
/// malformed non-file-backed span must not lead to an unusable action.
fn pe_directory(pe: &Value, index: u64) -> bool {
    items(&pe["directories"]).iter().any(|d| {
        d["index"].as_u64() == Some(index)
            && d["address"].as_u64().is_some_and(|v| v != 0)
            && d["size"].as_u64().is_some_and(|v| v != 0)
            && d["offset"].as_u64().is_some()
    })
}

/// formatswidget.ui horizontalLayout_6 divides the remaining space among the
/// three data groups and three spacers using the native size hints. At the
/// smallest client width the four-digit section counter can safely contract
/// before the timestamp and image size fields. Resources is sized independently.
fn pe_columns(width: f32, resources: f32) -> (f32, f32, f32) {
    let room = width - 6. - 18. - resources;
    let first = (room / 6.).max(171.).min((room - 160. - 135.).max(86.));
    let second = ((room - first) / 5.).max(160.);
    let third = ((room - first - second) / 4.).max(135.);
    let first_end = first.round();
    let second_end = (first + second).round();
    (
        first_end,
        second_end - first_end,
        (first + second + third).round() - second_end,
    )
}

pub(super) fn timestamp(seconds: u64) -> String {
    // PE COFF timestamps are unsigned UTC seconds. Use a Gregorian civil
    // calendar, including century leap-year exceptions, independent of locale.
    let mut days = seconds.min(u32::MAX as u64) / 86400;
    let leap = |y: u64| y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    let mut y = 1970;
    loop {
        let n = if leap(y) { 366 } else { 365 };
        if days < n {
            break;
        }
        days -= n;
        y += 1;
    }
    let mut month = 1;
    for n in [
        31,
        if leap(y) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ] {
        if days < n {
            break;
        }
        days -= n;
        month += 1;
    }
    format!(
        "{y:04}-{month:02}-{:02} {:02}:{:02}:{:02}",
        days + 1,
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    )
}

pub(super) fn local_timestamp(seconds: u64) -> String {
    let Ok(t) = time::OffsetDateTime::from_unix_timestamp(seconds as i64) else {
        return timestamp(seconds);
    };
    let Ok(offset) = time::UtcOffset::local_offset_at(t) else {
        return timestamp(seconds);
    };
    let local = t.to_offset(offset);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        local.year(),
        local.month() as u8,
        local.day(),
        local.hour(),
        local.minute(),
        local.second()
    )
}

impl Inspector {
    pub(super) fn advanced_tools(&mut self, _ctx: &egui::Context, ui: &mut Ui, r: Rect) {
        border(ui, Rect::from_min_max(r.min + vec2(1., 0.), r.max));
        let y = r.top() + 2.;
        let columns = tool_columns(r);
        let mut clicked = None;
        for (row, data) in TOOLS.iter().enumerate() {
            for (col, &(icon, label)) in data.iter().enumerate() {
                let (left, w) = columns[col];
                let enabled = self.report.is_some();
                let response = self.icons.button(
                    ui,
                    rect(left, y + row as f32 * 28., w, 22.),
                    icon,
                    label,
                    enabled,
                );
                if response.clicked() {
                    clicked = Some(label);
                }
                response.on_hover_text(label);
            }
        }
        let Some(label) = clicked else {
            return;
        };
        let dialog = match label {
            "File info" => Dialog::Info,
            "MIME" => Dialog::Mime,
            "Memory map" => Dialog::MemoryMap,
            "Visualization" => Dialog::Tab(Tab::Histogram),
            "Disasm" => Dialog::Tab(Tab::Disassembly),
            "Search" => Dialog::Metadata("Search"),
            "Hex" => Dialog::Tab(Tab::Hex),
            "Hash" => Dialog::Tab(Tab::Hashes),
            "Strings" => Dialog::Tab(Tab::Strings),
            "Entropy" => Dialog::Tab(Tab::Entropy),
            // The upper tool opens the format's signature inspector;
            // the lower scan button opens the separate rule editor.
            "Signatures" => Dialog::Metadata("Signatures"),
            "Extractor" => Dialog::Metadata("Extractor"),
            "YARA" => Dialog::Tab(Tab::Yara),
            "VirusTotal" => {
                self.classic.vt_confirmed = false;
                Dialog::Metadata("VirusTotal")
            }
            _ => return,
        };
        self.show(dialog);
    }

    pub(super) fn format_panel(&mut self, _ctx: &egui::Context, ui: &mut Ui, r: Rect) {
        border(ui, Rect::from_min_max(r.min + vec2(1., 0.), r.max));
        let v = self
            .report
            .as_ref()
            .map(|p| &p.value)
            .unwrap_or(&Value::Null);
        let fmt = &v["format"];
        let pe = &v["pe_metadata"];
        let sections = items(&fmt["sections"]);
        let family = fmt["format"].as_str().unwrap_or("Binary");
        let archive = v["archive"].is_object();
        let archive_label;
        // JAR and APK share the ZIP reader but have their own format buttons.
        // Keep the scanner's underlying ZIP matches separate from this label.
        let package = self
            .report
            .as_deref()
            .map(Report::selector_label)
            .filter(|name| matches!(*name, "APK" | "JAR"));
        let kind = if let Some(name) = package.filter(|_| archive) {
            name
        } else if archive {
            let name = v["archive"]["format"].as_str().unwrap_or(family);
            let mut shown = name.to_string();
            // The archive button uses the compact file format spelling,
            // not the prose version shown in the detection tree.
            if let Some(row) = model::matches(&v["signatures"]).iter().find(|row| {
                row["kind"]
                    .as_str()
                    .is_some_and(|k| k.eq_ignore_ascii_case("format"))
                    && row["name"]
                        .as_str()
                        .is_some_and(|n| n.eq_ignore_ascii_case(name))
            }) {
                if let Some(version) = row["version"].as_str().filter(|s| !s.is_empty()) {
                    shown.push_str(&format!("({version})"));
                }
                if let Some(options) = row["options"].as_str().filter(|s| !s.is_empty()) {
                    shown.push_str(&format!("[{options}]"));
                }
            }
            archive_label = shown;
            archive_label.as_str()
        } else {
            match family {
                "MACH" | "MACHOFAT" => "Mach-O",
                "PE" | "ELF" | "DEX" | "NE" | "LE" | "MSDOS" => family,
                _ => "Binary",
            }
        };
        let left = r.left() + 3.;
        let top = r.top() + 2.;
        let right = r.right() - 3.;
        let mut target = None;
        let archive_report = self.report.as_deref().filter(|_| archive);
        let width = ICON_SPACE
            + match kind {
                "PE" => 27.,
                "Binary" => 47.,
                "ELF" => 32.,
                "Mach-O" => 58.,
                "DEX" => 35.,
                "APK" => 36.,
                "JAR" => 33.,
                "MSDOS" => 54.,
                _ => (widgets::text_width(ui, kind, &widgets::controls(ui)).ceil() + 14.).max(27.),
            };
        let strip = archive_buttons(
            r,
            width,
            archive_report.is_some_and(super::archive_export::manifest_present),
            archive_report.is_some_and(super::archive_export::android_manifest_present),
        );
        let hint = if archive {
            "Archive"
        } else if family == "MACH" {
            "MACH"
        } else {
            kind
        };
        if self
            .icons
            .button(ui, strip.name, "Info", kind, true)
            .on_hover_text(hint)
            .clicked()
        {
            target = Some(match family {
                "PE" => Dialog::Metadata("IMAGE_FILE_HEADER"),
                "ELF" => Dialog::Metadata("Elf_Ehdr"),
                "MSDOS" => Dialog::Metadata("DOS_HEADER"),
                "MACH" => Dialog::Metadata("MACH"),
                "DEX" => Dialog::Metadata("Header"),
                "NE" | "LE" | "MACHOFAT" => Dialog::Info,
                _ => Dialog::Tab(Tab::Hex),
            });
        }
        if family == "MSDOS" {
            let end = sections
                .iter()
                .filter_map(|s| s["offset"].as_u64()?.checked_add(s["size"].as_u64()?))
                .max();
            let overlay = self
                .report
                .as_ref()
                .and_then(|r| r.ribbon.overlay)
                .or_else(|| end.filter(|&o| o < v["size"].as_u64().unwrap_or_default()));
            if self
                .icons
                .button(
                    ui,
                    rect(right - 54. - ICON_SPACE, top, 54. + ICON_SPACE, 22.),
                    "Overlay",
                    "Overlay",
                    overlay.is_some(),
                )
                .on_hover_text("Overlay")
                .clicked()
            {
                target = Some(Dialog::Metadata("Overlay"));
            }
        }
        if family == "PE" {
            let resources = pe_directory(pe, 2);
            let mut x = right;
            for (icon, label, w, enabled, dialog) in [
                (
                    "Overlay",
                    "Overlay",
                    54.,
                    pe["overlay"].is_object(),
                    Dialog::Metadata("Overlay"),
                ),
                (
                    "TLS",
                    "TLS",
                    33.,
                    pe_directory(pe, 9),
                    Dialog::Metadata("TLS"),
                ),
                (
                    "DotNet",
                    ".NET",
                    39.,
                    pe_directory(pe, 14),
                    Dialog::Metadata(".NET"),
                ),
                (
                    "Resource",
                    "Resources",
                    67.,
                    resources,
                    Dialog::Metadata("Resources"),
                ),
                (
                    "Import",
                    "Import",
                    50.,
                    self.report
                        .as_ref()
                        .is_some_and(|r| r.ribbon.pe_import_present),
                    Dialog::Tab(Tab::Imports),
                ),
                (
                    "Export",
                    "Export",
                    47.,
                    pe_directory(pe, 0),
                    Dialog::Metadata("Export"),
                ),
            ] {
                let w = w + ICON_SPACE;
                x -= w;
                if self
                    .icons
                    .button(ui, rect(x, top, w, 22.), icon, label, enabled)
                    .on_hover_text(label)
                    .clicked()
                {
                    target = Some(dialog);
                }
                x -= 6.;
            }
            let y = top + 29.;
            let (section_w, stamp_w, size_w) = pe_columns(r.width(), RESOURCES_WIDTH);
            let sections_frame = group(ui, rect(left, y, section_w, 50.), "Sections");
            field(
                ui,
                rect(
                    sections_frame.left(),
                    sections_frame.top(),
                    sections_frame.width() - 36.,
                    23.,
                ),
                &format!("{:04x}", sections.len()),
                true,
            );
            if self
                .icons
                .button(
                    ui,
                    rect(sections_frame.right() - 30., sections_frame.top(), 30., 22.),
                    "Entry",
                    "",
                    !sections.is_empty(),
                )
                .on_hover_text("Sections")
                .clicked()
            {
                target = Some(Dialog::Tab(Tab::Sections));
            }
            let date = pe["timestamp"]
                .as_u64()
                .map(local_timestamp)
                .unwrap_or_default();
            let stamp = group(
                ui,
                rect(left + section_w + 6., y, stamp_w, 50.),
                "Time date stamp",
            );
            field(ui, stamp, &date, false);
            let image_size = pe["size_of_image"]
                .as_u64()
                .map(|n| format!("{n:08x}"))
                .unwrap_or_default();
            let size = group(
                ui,
                rect(left + section_w + stamp_w + 12., y, size_w, 50.),
                "Size of image",
            );
            field(ui, size, &image_size, true);
            let resource = widgets::nested_group(
                ui,
                rect(right - RESOURCES_WIDTH, y, RESOURCES_WIDTH, 50.),
                "Resources",
                resources,
            );
            for (i, key) in ["Manifest", "Version"].into_iter().enumerate() {
                let field_name = if key == "Manifest" {
                    "manifest"
                } else {
                    "version"
                };
                if self
                    .icons
                    .button(
                        ui,
                        rect(
                            resource.left() + i as f32 * (66. + ICON_SPACE),
                            resource.top(),
                            ICON_SPACE + if i == 0 { 60. } else { 52. },
                            22.,
                        ),
                        key,
                        key,
                        resources && !pe[field_name].is_null(),
                    )
                    .on_hover_text(key)
                    .clicked()
                {
                    target = Some(Dialog::Metadata(key));
                }
            }
        } else if archive {
            if let Some(area) = strip.jar
                && self
                    .icons
                    .button(ui, area, "Manifest", "MANIFEST.MF", true)
                    .on_hover_text("META-INF/MANIFEST.MF")
                    .clicked()
            {
                target = Some(Dialog::ArchiveManifest);
            }
            if let Some(area) = strip.android
                && self
                    .icons
                    .button(ui, area, "Manifest", "AndroidManifest.xml", true)
                    .on_hover_text("AndroidManifest.xml")
                    .clicked()
            {
                target = Some(Dialog::ArchiveAndroidManifest);
            }
            if self
                .icons
                .button(ui, strip.files, "File", "Files", true)
                .on_hover_text("Files")
                .clicked()
            {
                target = Some(Dialog::Tab(Tab::Archive));
            }
            let can_unpack = self
                .report
                .as_deref()
                .is_some_and(super::archive_export::supports);
            let unpack_button =
                self.icons
                    .button(ui, strip.unpack, "Extract", "Unpack", can_unpack);
            if unpack_button.clicked() {
                target = Some(Dialog::ArchiveUnpack);
            } else if !can_unpack {
                unpack_button.on_hover_text(
                    "Unpack is available for supported ZIP archives within the extraction limits.",
                );
            }
        } else if matches!(family, "ELF" | "MACH")
            && let Some(report) = self.report.as_ref()
        {
            let counts = &report.ribbon;
            let fields: &[(&str, u16, Dialog)] = if family == "ELF" {
                &[
                    ("Programs", counts.programs, Dialog::Metadata("Programs")),
                    ("Sections", counts.sections, Dialog::Tab(Tab::Sections)),
                ]
            } else {
                &[
                    ("Commands", counts.commands, Dialog::Metadata("Commands")),
                    ("Segments", counts.segments, Dialog::Metadata("Segments")),
                    ("Sections", counts.sections, Dialog::Tab(Tab::Sections)),
                    ("Libraries", counts.libraries, Dialog::Tab(Tab::Imports)),
                ]
            };
            for (i, &(label, count, destination)) in fields.iter().enumerate() {
                let elf = family == "ELF";
                let group_w = if elf { 133. } else { 126. };
                let x = if label == "Libraries" {
                    right - group_w
                } else {
                    left + i as f32 * (group_w + 6.)
                };
                let inner = group(ui, rect(x, top + 29., group_w, 50.), label);
                let inset = if elf { 2. } else { 0. };
                ui.add_enabled_ui(count != 0, |ui| {
                    field(
                        ui,
                        rect(inner.left() + inset, inner.top(), 80., 23.),
                        &format!("{count:04x}"),
                        count != 0,
                    );
                });
                if self
                    .icons
                    .button(
                        ui,
                        rect(inner.left() + 86. + inset * 2., inner.top(), 30., 22.),
                        "Entry",
                        "",
                        true,
                    )
                    .on_hover_text(label)
                    .clicked()
                {
                    target = Some(destination);
                }
            }
        }
        if let Some(dialog) = target {
            self.show(dialog);
        }
    }
}

#[cfg(test)]
mod column_tests {
    #[test]
    fn native_pe_group_edges() {
        for (client, observed) in [
            (942., (171., 160., 135.)),
            (1024., (171., 160., 135.)),
            (1280., (171., 165., 165.)),
            (1536., (209., 208., 209.)),
        ] {
            assert_eq!(super::pe_columns(client - 132., 128.), observed);
        }
    }

    #[test]
    fn icon_geometry_at_minimum_default_and_wide_clients() {
        use super::*;
        for client in [720., 744., 804., 942., 1024., 1280., 1536., 1920.] {
            let area = rect(9., 123., client - 132., 55.);
            let columns = tool_columns(area);
            assert_eq!(columns[0].0, 12.);
            assert_eq!(columns[6].0 + columns[6].1, area.right() - 3.);
            for (i, &(left, w)) in columns.iter().enumerate() {
                assert!(w >= TOOL_HINTS[i] + ICON_SPACE);
                if i > 0 {
                    assert!(left >= columns[i - 1].0 + columns[i - 1].1 + 2.);
                }
            }
            let (s, t, z) = pe_columns(area.width(), RESOURCES_WIDTH);
            assert!(s >= 101. && t >= 160. && z >= 135.);
            assert!(s + t + z + 24. + RESOURCES_WIDTH <= area.width());
        }
        let area = rect(9., 123., 810., 55.);
        assert_eq!(
            tool_columns(area),
            [
                (12., 76.),
                (297., 106.),
                (409., 72.),
                (487., 61.),
                (554., 75.),
                (635., 89.),
                (730., 86.)
            ]
        );
        assert_eq!(TOOLS[0][3], ("Binary", "Hex"));
        assert_eq!(TOOLS[1][1], ("Image", "Visualization"));
        assert_eq!(TOOLS[1][5], ("Extract", "Extractor"));
    }

    #[test]
    fn archive_actions_reserve_space_for_long_names() {
        use super::*;
        for width in [588., 672., 810., 1148.] {
            for jar in [false, true] {
                for android in [false, true] {
                    let panel = rect(9., 188., width, 84.);
                    let strip = archive_buttons(panel, 2048., jar, android);
                    assert_eq!(strip.name.left(), 12.);
                    assert_eq!(strip.files.right() + 6., strip.unpack.left());
                    assert_eq!(strip.unpack.right(), panel.right() - 3.);
                    assert_eq!(strip.jar.is_some(), jar);
                    assert_eq!(strip.android.is_some(), android);
                    let mut edge = strip.name.right();
                    for area in [strip.jar, strip.android, Some(strip.files)]
                        .into_iter()
                        .flatten()
                    {
                        assert!(area.left() >= edge + 6.);
                        edge = area.right();
                    }
                }
            }
        }
    }

    #[test]
    fn pe_controls_are_backed_by_file_ranges_not_by_record_count() {
        let pe = serde_json::json!({"directories":[
          {"index":0,"address":2048,"offset":128,"size":40},
          {"index":2,"address":4096,"offset":null,"size":1000},
          {"index":9,"address":0,"offset":0,"size":24},
          {"index":14,"address":520,"offset":8,"size":0}
        ],"exports":[]});
        assert!(super::pe_directory(&pe, 0));
        for n in [2, 3, 9, 14] {
            assert!(!super::pe_directory(&pe, n));
        }
    }
}
