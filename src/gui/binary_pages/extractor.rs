//! Extractor controls shared by flat Binary and the PE dialog. The mode,
//! checkbox defaults, table models and resize behavior follow
//! XExtractorWidget 86eb7e78 and XExtractor 3ea2bd1c from the 4.1 release.
use super::*;
use widgets::{TEXT, WINDOW, inside, rect, text};

#[path = "extractor/grid.rs"]
pub(super) mod grid;
#[path = "extractor/output.rs"]
mod output;
#[path = "extractor/popup.rs"]
mod popup;
#[path = "extractor/scan.rs"]
mod scan;
#[cfg(test)]
#[path = "extractor/tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
enum Kind {
    Binary,
    Ne,
    Le,
    Pe,
    Elf,
    Mach,
    Amiga,
    Seven,
    Cab,
    Dex,
    Gif,
    Bmp,
    Jpeg,
    Fat,
    Pdf,
    Png,
    Rar,
    Tiff,
    Zip,
    Gzip,
    Zlib,
    Lha,
    Icon,
    Mp3,
    Mp4,
    Riff,
    Java,
    Djvu,
    Szdd,
    Bzip,
}
const COUNT: usize = 30;
use Kind::*;
// Some 4.1.0 labels are empty (no extension description in XFormats).
// Preserve these rows, including their check state; clarify by tooltip.
const OPTIONS: [(Kind, &str, &str, bool); COUNT] = [
    (Binary, "", "Binary", false),
    (Ne, "ne", "NE", false),
    (Le, "LE(vxd lx)", "LE", false),
    (Pe, "PE(exe, dll, sys)", "PE", true),
    (Elf, "ELF(elf, so)", "ELF", true),
    (Mach, "macho, dylib, o, bundle", "Mach-O", true),
    (
        Amiga,
        "Amiga Hunk Files (*.hunk *.o *.library *.a)",
        "Amiga Hunk",
        false,
    ),
    (Seven, "", "7z", true),
    (Cab, "", "CAB", true),
    (Dex, "DEX(dex)", "DEX", true),
    (Gif, "gif", "GIF", true),
    (Bmp, "BMP (*.bmp)", "BMP", true),
    (Jpeg, "JPEG (*.jpeg *.jpg)", "JPEG", true),
    (Fat, "Universal Mach-O (fat) (*.fat)", "Mach-O FAT", true),
    (Pdf, "PDF (*.pdf)", "PDF", true),
    (Png, "PNG (*.png)", "PNG", true),
    (Rar, "", "RAR", true),
    (Tiff, "TIFF (*.tiff *.tif)", "TIFF", false),
    (Zip, "zip,apk,apks,jar,ipa", "ZIP", true),
    (Gzip, "GZIP (*.gz)", "GZIP", true),
    (Zlib, "", "Zlib", true),
    (Lha, "", "LHA", false),
    (Icon, "Icons, cursors (*.ico *.cur)", "ICO", false),
    (Mp3, "MP3", "MP3", true),
    (Mp4, "MP4", "MP4", true),
    (
        Riff,
        "RIFF (*.riff *.wav *.avi *.aiff *.aifc *.aif *.aifx *.rmi *.rmf *.rmv)",
        "RIFF",
        true,
    ),
    (Java, "Java Class (*.class)", "Java Class", false),
    (Djvu, "DjVu (*.djvu *.djv)", "DjVu", false),
    (Szdd, "", "SZDD", false),
    (Bzip, "", "BZIP2", false),
];
const COLUMNS: [(&str, f32); 9] = [
    ("#", -34.),
    ("Offset", -74.),
    ("Address", -82.),
    ("Region", 74.),
    ("Size", -73.),
    ("Method", 89.),
    ("Type", 89.),
    ("Info", 89.),
    ("Name", 89.),
];

#[derive(Clone, Copy)]
struct Settings {
    selected: [bool; COUNT],
    all: bool,
    deep: bool,
    mode: usize, // Heuristic, Format, Raw
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            selected: OPTIONS.map(|v| v.3),
            all: false,
            deep: true,
            mode: 0,
        }
    }
}
fn can_format(label: &str) -> bool {
    matches!(
        label,
        "PE32" | "PE64" | "ZIP" | "APK" | "APKS" | "JAR" | "PDF" | "TAR" | "tar"
    )
}
impl Settings {
    fn enabled(self, k: Kind) -> bool {
        self.all || self.selected[k as usize]
    }
    fn structured(self, label: &str) -> bool {
        self.mode != 2 && can_format(label)
    }
}

#[derive(Default)]
pub(super) struct State {
    settings: Settings,
    selected_type: usize,
    grid: grid::Grid,
    menu: Option<popup::Menu>,
    fraction: f32,
    result_format: bool,
    result_label: String,
    sequence: u64,
}

fn policy(label: &str) -> (&str, Vec<&str>) {
    match label {
        "PE32" | "PE64" => ("Sections", vec![label, "Binary", "MSDOS"]),
        "ELF32" | "ELF64" | "Mach-O32" | "Mach-O64" => ("Segments", vec![label, "Binary"]),
        "ZIP" | "APK" | "APKS" | "JAR" | "PDF" | "TAR" | "tar" => ("Data", vec![label, "Binary"]),
        "Binary" | "" => ("Regions", vec!["Binary"]),
        _ => ("Regions", vec![label, "Binary"]),
    }
}

fn split(p: Rect, ratio: f32) -> (Rect, Rect) {
    let room = (p.height() - 62.).max(1.);
    let height = (room * ratio)
        .round()
        .clamp(72_f32.min(room), (room - 64.).max(72.).min(room));
    let table = rect(p.left(), p.top() + 58., p.width(), height);
    let preview = Rect::from_min_max(table.left_bottom() + vec2(0., 4.), p.max);
    (table, preview)
}
fn layout(ui: &mut Ui, p: Rect, ratio: &mut f32) -> (Rect, Rect) {
    if *ratio <= 0. {
        *ratio = 0.6111111;
    }
    let (table, _) = split(p, *ratio);
    let bar = Rect::from_min_size(table.left_bottom(), vec2(p.width(), 4.));
    let hit = ui
        .interact(bar, ui.make_persistent_id("extractor-split"), Sense::drag())
        .on_hover_cursor(egui::CursorIcon::ResizeVertical);
    if hit.dragged()
        && let Some(at) = hit.interact_pointer_pos()
    {
        *ratio = ((at.y - p.top() - 60.) / (p.height() - 62.).max(1.)).clamp(0.01, 0.99);
    }
    if hit.double_clicked() {
        *ratio = 0.6111111;
    }
    let (table, preview) = split(p, *ratio);
    for dx in (-7..=7).step_by(2) {
        let x = p.center().x.floor() + dx as f32;
        ui.painter().rect_filled(
            rect(x, table.bottom() + 1., 1., 1.),
            0,
            Color32::from_gray(202),
        );
    }
    (table, preview)
}
impl BinaryPages {
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    pub(super) fn extractor_revision(&self) -> u64 {
        let e = &self.extraction;
        let s = &e.settings;
        let flags = s
            .selected
            .iter()
            .fold(0u64, |acc, &v| acc << 1 | u64::from(v));
        // native.rs reserves bit 0 for an in-flight worker.
        let state = (flags << 32)
            ^ (self.extractor.rows.len() as u64) << 17
            ^ (s.mode as u64) << 14
            ^ (s.all as u64) << 13
            ^ (s.deep as u64) << 12
            ^ e.sequence.rotate_left(26)
            ^ self.extractor.table.selected.map_or(0, |i| i as u64 + 1);
        state << 1 | u64::from(self.extractor.pending.is_some())
    }

    pub(super) fn extract(
        &mut self,
        ui: &mut Ui,
        p: BpRect,
        r: &Report,
        _icons: &Icons,
    ) -> Option<Action> {
        let e = &mut self.extraction;
        let (map, labels) = policy(&r.raw_label);
        let label = labels.get(e.selected_type).copied().unwrap_or(labels[0]);
        let current_map = match label {
            "Binary" => "Regions",
            "MSDOS" => "Segments",
            _ => map,
        };
        let idle = self.extractor.pending.is_none();
        let size = bp_data::hex(r.stamp.len as usize);
        let room = if p.0.width() >= 526. {
            p.0.width() - 469.
        } else {
            p.0.width() - 342.
        };
        let size_rect = p.at(252., 0., room.clamp(1., 100.), 23.);
        let shown = widgets::elide(ui, &size, &widgets::controls(ui), size_rect.width());
        text(
            ui.painter(),
            size_rect.right_center(),
            Align2::RIGHT_CENTER,
            &shown,
            widgets::controls(ui),
            TEXT,
            WINDOW,
        );
        ui.interact(
            size_rect,
            ui.make_persistent_id("extractor-size"),
            Sense::hover(),
        )
        .on_hover_text(format!("Size: {size}"));
        let [dump, save, scan] = bp_map::tools_at_right(
            ui,
            p.0,
            315.,
            [
                ("Download", "Dump all", 82., idle),
                ("Save", "Save", 58., idle),
                ("Search", "Scan", 59., idle),
            ],
        );
        bp_check(ui, p.at(126., 31., 45., 21.), "All", &mut e.settings.all);
        bp_check(
            ui,
            p.end(0., 31., 79., 21.),
            "Deep scan",
            &mut e.settings.deep,
        );
        if ui.rect_contains_pointer(p.end(0., 31., 79., 21.)) {
            ui.interact(
                p.end(0., 31., 79., 21.),
                ui.make_persistent_id("extractor-deep-hint"),
                Sense::hover(),
            )
            .on_hover_text("Deep scan");
        }
        let mut next_type = e.selected_type;
        popup::combos(ui, p, e, &labels, &mut next_type, label, current_map);
        if next_type != e.selected_type {
            e.selected_type = next_type;
            e.sequence = e.sequence.wrapping_add(1);
        }
        let label = labels[e.selected_type];
        // XExtractorWidget is constructed with bAuto for the file viewer.
        // On changes to mode/flags the old model remains until Scan.
        // Type changes, unlike flag toggles, reload immediately. If a
        // previous worker is finishing, run the latest type on its next idle frame.
        if (scan || !self.extractor.ran || e.result_label != label) && idle {
            let flags = e.settings;
            e.result_format = flags.structured(label);
            e.result_label = label.to_owned();
            let for_job = e.result_label.clone();
            e.sequence = e.sequence.wrapping_add(1);
            e.grid = Default::default();
            self.extractor.table = Default::default();
            self.error = self
                .extractor
                .start(ui, r, move |b| scan::run(b, flags, &for_job))
                .err();
            if self.error.is_some() {
                self.extractor.ran = true;
            }
        }

        let (area, preview) = layout(ui, p.0, &mut e.fraction);
        let count = if e.result_format { 9 } else { 8 };
        let cols = &COLUMNS[..count];
        let rows = &self.extractor.rows;
        let table = &mut self.extractor.table;
        let response = e.grid.draw(ui, area, table, rows, cols, &e.result_label);
        if save {
            let data = table.export(cols, rows);
            self.error = save_new(r, "Extract", "txt", data.as_bytes()).err();
        }
        if dump || response.dump.is_some() {
            let indices = response
                .dump
                .map_or_else(|| table.order.clone(), |i| vec![i]);
            self.error = output::review(r, rows, &indices, dump).err();
        }
        let selected = table.selected.and_then(|i| rows.get(i));
        let nav = selected.and_then(|row| Some((row.offset? as u64, row.size as u64)));
        let selection = response.changed.then_some(nav).flatten();
        if response.changed {
            e.sequence = e.sequence.wrapping_add(1);
        }
        let double = inside(ui, preview, "extractor-preview", |ui| {
            binary_hex_control(ui, r, 0, r.stamp.len, selection).0
        });
        double.or(response.follow).map(Action::OpenHex)
    }
}
