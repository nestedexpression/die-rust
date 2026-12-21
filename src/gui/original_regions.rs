const METHODS: [&str; 7] = ["MD4", "MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512"];
const HASH_COLUMNS: [(&str, f32); 4] = [
    ("Name", 150.),
    ("Offset", -88.),
    ("Size", -88.),
    ("Hash", 0.),
];
const ENTROPY_COLUMNS: [(&str, f32); 5] = [
    ("Offset", -88.),
    ("Size", -88.),
    ("Entropy", -100.),
    ("Status", 100.),
    ("Name", 0.),
];
const BYTE_COLUMNS: [(&str, f32); 3] = [("Byte", -50.), ("Count", -50.), ("%", 0.)];

fn digest(bytes: &[u8], method: usize) -> String {
    match method {
        0 => analysis::md4(bytes),
        1 => analysis::md5(bytes),
        2 => analysis::sha1(bytes),
        3 => analysis::sha224(bytes),
        4 => analysis::sha256(bytes),
        5 => analysis::sha384(bytes),
        _ => analysis::sha512(bytes),
    }
}
fn map_name(report: &Report) -> &'static str {
    match report.value["format"]["format"].as_str() {
        Some("PE" | "MACH") => "Sections",
        Some("ELF" | "MSDOS") => "Segments",
        _ => "Regions",
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Calculation {
    hash: bool,
    method: usize,
    parts: usize,
    whole: bool,
}
struct RegionReport {
    hash: String,
    status: String,
    total: f64,
    rows: Vec<TableRow>,
    frequencies: Vec<TableRow>,
    curve: Vec<(usize, f64)>,
    counts: Vec<(usize, f64)>,
}
impl RegionReport {
    fn calculate(bytes: &[u8], path: &Path, request: Calculation) -> Result<Self, String> {
        Self::calculate_mapped(bytes, path, request, false)
    }
    fn calculate_mapped(
        bytes: &[u8],
        path: &Path,
        request: Calculation,
        dos: bool,
    ) -> Result<Self, String> {
        let mut info = formats::inspect_path(bytes, path);
        if dos && info.format == "PE" {
            info.format = "MSDOS".into();
            info.bitness = Some(16);
        }
        let mut native = analysis::native_entropy(bytes, &info);
        if request.whole {
            native.records.clear();
            native.records.push(analysis::EntropyRegion {
                entropy: native.total,
                name: "Data".to_owned(),
                offset: 0,
                size: bytes.len(),
                status: native.status,
            });
        }
        let hash = if request.hash {
            digest(bytes, request.method)
        } else {
            String::new()
        };
        let mut rows = Vec::new();
        let width = if info.bitness == Some(64) && !request.whole {
            16
        } else {
            8
        };
        for section in native.records {
            let at = section.offset;
            let size = section.size;
            let Some(data) = bytes.get(at..at.saturating_add(size)) else {
                continue;
            };
            let encode = |n: usize| {
                if request.whole {
                    bp_data::hex(n)
                } else {
                    format!("{n:0width$x}")
                }
            };
            let offset = encode(at);
            let length = encode(size);
            let cells = if request.hash {
                let value = if at == 0 && size == bytes.len() {
                    hash.clone()
                } else {
                    digest(data, request.method)
                };
                vec![section.name, offset, length, value]
            } else {
                vec![
                    offset,
                    length,
                    format!("{:.5}", section.entropy),
                    section.status.to_owned(),
                    section.name,
                ]
            };
            rows.push(TableRow {
                cells,
                offset: Some(at),
                size,
            });
        }
        if request.hash && !request.whole && info.format == "PE" {
            // XHashWidget uses XPE import CRCs, not the normalized script matcher.
            let model = pe_import_model::Imports::parse(bytes);
            let (crc32, crc64) = (model.hash32, model.hash64);
            let mut add = |name: String, sum: String| {
                rows.push(TableRow {
                    cells: vec![name, String::new(), String::new(), sum],
                    offset: None,
                    size: 0,
                })
            };
            add("Import 32(CRC)".into(), format!("{crc32:08x}"));
            add("Import 64(CRC)".into(), format!("{crc64:016x}"));
            for lib in model.libraries {
                let (i, name, crc) = (lib.index, lib.name, lib.hash);
                add(format!("Import({i})(CRC)['{name}']"), format!("{crc:08x}"));
            }
        }
        let mut curve = Vec::new();
        let mut counts = Vec::new();
        let mut frequencies = Vec::new();
        if !request.hash {
            let parts = request.parts.clamp(1, 1000);
            let block = bytes.len() / parts;
            if block != 0 {
                for (i, chunk) in bytes.chunks_exact(block).take(parts).enumerate() {
                    curve.push((i * block, analysis::entropy(chunk)));
                }
                if let Some(&(_, last)) = curve.last() {
                    curve.push((bytes.len(), last));
                }
            }
            let mut freq = [0usize; 256];
            for &b in bytes {
                freq[usize::from(b)] += 1;
            }
            for (b, n) in freq.into_iter().enumerate() {
                counts.push((b, n as f64));
                let percent = (n as f64 * 100.) / bytes.len().max(1) as f64;
                frequencies.push(TableRow {
                    cells: vec![format!("0x{b:02x}"), n.to_string(), format!("{percent:.4}")],
                    offset: None,
                    size: 0,
                });
            }
        }
        Ok(Self {
            hash,
            status: native.status.into(),
            total: native.total,
            rows,
            frequencies,
            curve,
            counts,
        })
    }
    fn plot(&self, bytes: bool, grid: bool, len: usize) -> Plot<'_> {
        if bytes {
            let high = self.counts.iter().map(|p| p.1).fold(1., f64::max);
            let (y_max, y_step) = region_axis(high, 8);
            Plot {
                points: &self.counts,
                x_max: 256.,
                x_step: 32.,
                y_max,
                y_step,
                histogram: true,
                grid: false,
            }
        } else {
            let (x_max, x_step) = region_axis(
                if self.curve.is_empty() {
                    1000.
                } else {
                    len as f64
                },
                7,
            );
            Plot {
                points: &self.curve,
                x_max,
                x_step,
                y_max: 8.,
                y_step: 1.,
                histogram: false,
                grid,
            }
        }
    }
}

struct RegionDialog {
    method: usize,
    parts: usize,
    binary: bool,
    dos: bool,
    calculated_dos: bool,
    count_text: String,
    regions_view: bp_extract::grid::Grid,
    bytes_view: bp_extract::grid::Grid,
    revision: u64,
    computed: Option<Calculation>,
    pending: Option<Pending<RegionReport>>,
    report: Option<RegionReport>,
    table: DataGrid,
    frequencies: DataGrid,
    error: Option<String>,
    show_bytes: bool,
    grid: bool,
    split_y: f32,
    split_x: f32,
}
impl Default for RegionDialog {
    fn default() -> Self {
        Self {
            method: 1,
            parts: 0,
            binary: false,
            dos: false,
            calculated_dos: false,
            count_text: String::new(),
            regions_view: Default::default(),
            bytes_view: Default::default(),
            revision: 0,
            computed: None,
            pending: None,
            report: None,
            table: DataGrid::default(),
            frequencies: DataGrid::default(),
            error: None,
            show_bytes: false,
            grid: false,
            split_y: 0.462,
            split_x: 0.392,
        }
    }
}
impl RegionDialog {
    fn launch(&mut self, ctx: &egui::Context, report: &Report, q: Calculation) {
        self.computed = Some(q);
        let dos = self.dos;
        self.calculated_dos = dos;
        self.revision = self.revision.wrapping_add(1);
        self.error = None;
        self.report = None;
        self.table.reset();
        self.frequencies.reset();
        let path = report.path.clone();
        match Pending::start(ctx, report, move |bytes| {
            if dos {
                RegionReport::calculate_mapped(bytes, &path, q, true)
            } else {
                RegionReport::calculate(bytes, &path, q)
            }
        }) {
            Ok(p) => self.pending = Some(p),
            Err(e) => self.error = Some(e),
        }
    }
    fn draw(&mut self, ui: &mut Ui, report: &Report, hash: bool, icons: &Icons) -> Option<Action> {
        let rect = ui.available_rect_before_wrap();
        let mut error = self.error.take();
        let action = bp_stats::draw_mapped(
            self,
            ui,
            BpRect(rect),
            report,
            icons,
            hash,
            &mut error,
            true,
        );
        show_error(ui, &mut error);
        self.error = error;
        action
    }
}
#[cfg(any(debug_assertions, feature = "gui-capture"))]
impl OriginalDialogs {
    pub(crate) fn region_capture(&self, hash: bool, binary: bool) -> (bool, u64) {
        use std::hash::{Hash, Hasher};
        let pane = match (hash, binary) {
            (true, true) => &self.binary.hash,
            (false, true) => &self.binary.entropy,
            (true, false) => &self.hash,
            (false, false) => &self.entropy,
        };
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (
            pane.parts,
            pane.method,
            pane.binary,
            pane.dos,
            pane.grid,
            pane.show_bytes,
            pane.revision,
            pane.split_x.to_bits(),
            pane.split_y.to_bits(),
        )
            .hash(&mut h);
        for grid in [&pane.table, &pane.frequencies] {
            (grid.selected, grid.sort, &grid.filters).hash(&mut h);
        }
        (
            pane.pending.is_some() || pane.computed.is_none(),
            h.finish(),
        )
    }
}
