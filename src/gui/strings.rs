//! SearchStringsWidget / MultiSearch: the GUI's ANSI and Unicode scanners
//! are deliberately distinct from the report's text/UTF-8 preview. DiE 4.1
//! limits each record to 256 code units, but consumes the entire source run.
//! Rows are eight-byte spans over a checked, immutable snapshot. The table
//! decodes only visible rows; filters, sorting and export apply to every row.
use super::dialogs::original_dialogs::{DataGrid, choose_new};
#[path = "strings_surface.rs"]
pub(crate) mod surface;
use super::*;
use std::borrow::Cow;
use std::cmp::Ordering;
use std::io::{BufWriter, Read, Write};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering::Relaxed},
};

const MAX_STRING: usize = 256;
const MAX_RECORDS: usize = 0x0fff_ffff;
const COLS: [(&str, f32); 7] = [
    ("#", -34.),
    ("Offset", -74.),
    ("Address", -82.),
    ("Region", 264.),
    ("Size", -58.),
    ("Info", 73.),
    ("String", 0.),
];
const WIDE: u16 = 0x8000;
#[derive(Clone, Debug, PartialEq, Eq)]
struct Query {
    ansi: bool,
    unicode: bool,
    terminated: bool,
    links: bool,
    min: usize,
    mask: String,
    binary: bool,
    whole: bool,
}
impl Default for Query {
    fn default() -> Self {
        Self {
            ansi: true,
            unicode: true,
            terminated: false,
            links: false,
            min: 5,
            mask: String::new(),
            binary: false,
            whole: false,
        }
    }
}
fn regex_mask(text: &str) -> Result<Option<regex::Regex>, String> {
    let s = text.trim();
    if s.is_empty() {
        return Ok(None);
    }
    regex::RegexBuilder::new(s)
        .size_limit(1024 * 1024)
        .dfa_size_limit(2 * 1024 * 1024)
        .build()
        .map(Some)
        .map_err(|e| e.to_string())
}
fn link(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    ["http://", "https://", "www.", "mailto:"]
        .iter()
        .any(|needle| l.contains(needle))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span {
    offset: u32,
    count: u16,
    region: u16,
}
impl Span {
    fn wide(self) -> bool {
        self.count & WIDE != 0
    }
    fn size(self) -> usize {
        (self.count & !WIDE) as usize
    }
    fn label(self) -> &'static str {
        if self.wide() { "U" } else { "A" }
    }
    fn bytes(self, data: &[u8]) -> &[u8] {
        let at = self.offset as usize;
        &data[at..at + self.size()]
    }
    fn text(self, data: &[u8]) -> Cow<'_, str> {
        let b = self.bytes(data);
        if self.wide() {
            Cow::Owned(
                b.chunks_exact(2)
                    .map(|p| {
                        char::from_u32(u16::from_le_bytes([p[0], p[1]]) as u32)
                            .unwrap_or('\u{fffd}')
                    })
                    .collect(),
            )
        } else {
            // The ANSI scanner admits exactly 0x20 through 0x7f.
            String::from_utf8_lossy(b)
        }
    }
    fn chars(self, data: &[u8]) -> impl Iterator<Item = u16> + '_ {
        let n = if self.wide() { 2 } else { 1 };
        self.bytes(data).chunks_exact(n).map(|b| {
            if b.len() == 1 {
                b[0] as u16
            } else {
                u16::from_le_bytes([b[0], b[1]])
            }
        })
    }
}
#[derive(Clone, Debug)]
struct Region {
    start: u64,
    end: u64,
    base: u64,
    name: String,
}
#[derive(Clone, Debug)]
struct Layout {
    regions: Vec<Region>,
    order: Vec<u16>,
    offset_digits: usize,
    address_digits: usize,
}
impl Layout {
    fn new(report: &Report, q: &Query) -> Self {
        let sections = items(&report.value["format"]["sections"]);
        let base = if q.binary {
            0
        } else {
            report.value["pe_metadata"]["image_base"]
                .as_u64()
                .unwrap_or_default()
        };
        let sections_enabled = !sections.is_empty() && !q.binary && !q.whole;
        let text_view = !q.binary && matches!(report.selector_label(), "Text" | "UTF8" | "Unicode");
        let mut regions = vec![Region {
            start: 0,
            end: report.stamp.len,
            base,
            name: if sections_enabled {
                "Header"
            } else if text_view {
                "Text content"
            } else {
                "Data"
            }
            .into(),
        }];
        if sections_enabled {
            for (i, s) in sections.iter().take(u16::MAX as usize).enumerate() {
                let Some(start) = s["offset"].as_u64() else {
                    continue;
                };
                let size = s["size"].as_u64().unwrap_or_default();
                if size == 0 || start >= report.stamp.len {
                    continue;
                }
                let address = s["address"].as_u64().unwrap_or(start);
                regions.push(Region {
                    start,
                    end: start.saturating_add(size),
                    base: if address < base {
                        address.saturating_add(base)
                    } else {
                        address
                    },
                    name: format!("Section ({}) [\"{}\"]", i + 1, string(&s["name"])),
                });
            }
        }
        let mut order = (1..regions.len()).map(|n| n as u16).collect::<Vec<_>>();
        order.sort_by_key(|&n| regions[n as usize].start);
        let offset_digits = match report.stamp.len {
            0..=0xff => 2,
            0x100..=0xffff => 4,
            0x1_0000..=0xffff_ffff => 8,
            _ => 16,
        };
        let address_digits = if text_view {
            0
        } else if q.binary || report.raw_label == "Binary" {
            offset_digits
        } else if report.raw_label.contains("64") || base > u32::MAX as u64 {
            16
        } else {
            8
        };
        Self {
            regions,
            order,
            offset_digits,
            address_digits,
        }
    }
    fn locate(&self, at: u64) -> u16 {
        let n = self
            .order
            .partition_point(|&idx| self.regions[idx as usize].start <= at);
        if n > 0 {
            let idx = self.order[n - 1];
            if at < self.regions[idx as usize].end {
                return idx;
            }
        }
        0
    }
    fn addr(&self, s: Span) -> u64 {
        let r = &self.regions[s.region as usize];
        r.base.saturating_add(s.offset as u64 - r.start)
    }
}
/// Two independent little-endian lanes are necessary: unaligned strings
/// count, and Cyrillic text can validly overlap the other lane.
struct Lane {
    pos: usize,
    step: usize,
    enabled: bool,
}
impl Lane {
    fn next(&mut self, bytes: &[u8], q: &Query, cancel: &AtomicBool) -> Option<Span> {
        if !self.enabled {
            return None;
        }
        let wide = self.step == 2;
        while self.pos + self.step <= bytes.len() {
            let at = self.pos;
            while self.pos + self.step <= bytes.len() {
                if self.pos & 0x3fff < 2 && cancel.load(Relaxed) {
                    return None;
                }
                let c = bytes[self.pos];
                let valid = if wide {
                    let hi = bytes[self.pos + 1];
                    (hi == 0 && c >= 0x20) || hi == 4
                } else {
                    (0x20..0x80).contains(&c)
                };
                if !valid {
                    break;
                }
                self.pos += self.step;
            }
            let bytes_in_run = self.pos - at;
            let terminated = !q.terminated
                || bytes
                    .get(self.pos..self.pos + self.step)
                    .is_some_and(|s| s.iter().all(|&b| b == 0));
            self.pos += self.step;
            if terminated && bytes_in_run >= q.min * self.step {
                let size = bytes_in_run.min(MAX_STRING * self.step);
                return Some(Span {
                    offset: at as u32,
                    count: size as u16 | if wide { WIDE } else { 0 },
                    region: 0,
                });
            }
        }
        None
    }
}
#[derive(Debug)]
struct Index {
    data: Arc<Vec<u8>>,
    spans: Vec<Span>,
    layout: Layout,
}
impl Index {
    fn search(
        data: Arc<Vec<u8>>,
        layout: Layout,
        q: &Query,
        cancel: &AtomicBool,
    ) -> Result<Self, String> {
        if data.len() > u32::MAX as usize {
            return Err("The indexed Strings view supports inputs smaller than 4 GiB.".into());
        }
        if !(2..=MAX_STRING).contains(&q.min) {
            return Err("Minimum string length is outside 2–256.".into());
        }
        if !q.ansi && !q.unicode {
            return Err("Choose ANSI or Unicode.".into());
        }
        let regex = regex_mask(&q.mask)?;
        let mut spans = Vec::new();
        let mut lanes = [
            Lane {
                pos: 0,
                step: 1,
                enabled: q.ansi,
            },
            Lane {
                pos: 0,
                step: 2,
                enabled: q.unicode,
            },
            Lane {
                pos: 1,
                step: 2,
                enabled: q.unicode,
            },
        ];
        let mut top = [None; 3];
        for (i, lane) in lanes.iter_mut().enumerate() {
            top[i] = lane.next(&data, q, cancel);
        }
        let mut ordered = true;
        let mut last_region = 0;
        while let Some((i, mut span)) = top
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.map(|r| (i, r)))
            .min_by_key(|(_, s)| (s.offset, s.wide()))
        {
            if cancel.load(Relaxed) {
                return Err("Search cancelled.".into());
            }
            top[i] = lanes[i].next(&data, q, cancel);
            if q.links || regex.is_some() {
                let text = span.text(&data);
                if (q.links && !link(&text)) || regex.as_ref().is_some_and(|re| !re.is_match(&text))
                {
                    continue;
                }
            }
            span.region = layout.locate(span.offset as u64);
            ordered &= last_region <= span.region;
            last_region = span.region;
            if spans.len() == MAX_RECORDS {
                return Err(format!("Maximum: {MAX_RECORDS}"));
            }
            spans.try_reserve(1).map_err(|e| e.to_string())?;
            spans.push(span);
        }
        if cancel.load(Relaxed) {
            return Err("Search cancelled.".into());
        }
        if !ordered {
            spans.sort_unstable_by_key(|s| (s.region, s.offset, s.wide(), s.size()));
        }
        Ok(Self {
            data,
            spans,
            layout,
        })
    }
    fn cells(&self, i: usize) -> [String; 7] {
        let s = self.spans[i];
        [
            i.to_string(),
            format!("{:0w$x}", s.offset, w = self.layout.offset_digits),
            if self.layout.address_digits == 0 {
                String::new()
            } else {
                format!(
                    "{:0w$x}",
                    self.layout.addr(s),
                    w = self.layout.address_digits
                )
            },
            self.layout.regions[s.region as usize].name.clone(),
            format!("{:x}", s.size()),
            s.label().into(),
            s.text(&self.data).into_owned(),
        ]
    }
    fn cmp(&self, i: u32, j: u32, col: usize) -> Ordering {
        let a = self.spans[i as usize];
        let b = self.spans[j as usize];
        match col {
            0 => i.cmp(&j),
            1 => a.offset.cmp(&b.offset),
            2 => self.layout.addr(a).cmp(&self.layout.addr(b)),
            3 => self.layout.regions[a.region as usize]
                .name
                .cmp(&self.layout.regions[b.region as usize].name),
            4 => a.size().cmp(&b.size()),
            5 => a.wide().cmp(&b.wide()),
            _ => {
                if !a.wide() && !b.wide() {
                    a.bytes(&self.data).cmp(b.bytes(&self.data))
                } else {
                    a.chars(&self.data).cmp(b.chars(&self.data))
                }
            }
        }
    }
}

#[derive(Default, Clone)]
struct Order(Option<Arc<Vec<u32>>>);
impl Order {
    fn len(&self, index: &Index) -> usize {
        self.0.as_ref().map_or(index.spans.len(), |o| o.len())
    }
    fn at(&self, n: usize) -> usize {
        self.0.as_ref().map_or(n, |o| o[n] as usize)
    }
    fn build(
        index: &Index,
        filters: &[String],
        sort: Option<(usize, bool)>,
        cancel: &AtomicBool,
    ) -> Result<Self, String> {
        let filters = filters
            .iter()
            .enumerate()
            .filter(|(_, f)| !f.is_empty())
            .map(|(i, f)| (i, f.to_lowercase()))
            .collect::<Vec<_>>();
        if filters.is_empty() && matches!(sort, None | Some((0, false))) {
            return Ok(Self::default());
        }
        let mut rows = Vec::new();
        if filters.is_empty() {
            rows.try_reserve_exact(index.spans.len())
                .map_err(|e| e.to_string())?;
        }
        for (i, s) in index.spans.iter().copied().enumerate() {
            if i & 0xfff == 0 && cancel.load(Relaxed) {
                return Err("Filtering cancelled.".into());
            }
            let ok = if filters.is_empty() {
                true
            } else if let [(6, needle)] = filters.as_slice() {
                s.text(&index.data).to_lowercase().contains(needle)
            } else {
                let c = index.cells(i);
                filters
                    .iter()
                    .all(|(column, needle)| c[*column].to_lowercase().contains(needle))
            };
            if ok {
                rows.try_reserve(1).map_err(|e| e.to_string())?;
                rows.push(i as u32);
            }
        }
        if let Some((col, rev)) = sort {
            if col == 0 {
                if rev {
                    rows.reverse();
                }
            } else {
                rows.sort_unstable_by(|&a, &b| {
                    let cmp = index.cmp(a, b, col);
                    (if rev { cmp.reverse() } else { cmp }).then(a.cmp(&b))
                });
            }
        }
        Ok(Self(Some(Arc::new(rows))))
    }
    fn export(&self, idx: &Index, w: impl Write) -> Result<(), String> {
        let mut out = BufWriter::new(w);
        let write = |w: &mut BufWriter<_>, cells: &[String]| {
            w.write_all(cells.join("\t").as_bytes())
                .and_then(|_| w.write_all(b"\r\n"))
                .map_err(|e| e.to_string())
        };
        write(&mut out, &COLS.map(|(s, _)| s.to_owned()))?;
        for i in 0..self.len(idx) {
            write(&mut out, &idx.cells(self.at(i)))?;
        }
        out.flush().map_err(|e| e.to_string())
    }
    fn status(&self, index: &Index) -> String {
        let n = self.len(index);
        let total = index.spans.len();
        if n == total {
            format!("{n} strings found")
        } else {
            format!("{n} / {total} strings")
        }
    }
}
enum Reply {
    Found(Arc<Index>),
    Ordered(Order),
    Saved,
}
struct Worker {
    rx: Receiver<Result<Reply, String>>,
    cancel: Arc<AtomicBool>,
    label: &'static str,
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.cancel.store(true, Relaxed);
    }
}
/// Header/section panes report offsets relative to their own region, but
/// opening a match in the full hex window must use the absolute file offset.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RegionKey {
    path: PathBuf,
    stamp: model::Stamp,
    start: u64,
    size: u64,
    base: Option<u64>,
}
impl RegionKey {
    fn digits(value: u64) -> usize {
        match value {
            0..=0xff => 2,
            0x100..=0xffff => 4,
            0x1_0000..=0xffff_ffff => 8,
            _ => 16,
        }
    }

    fn layout(&self) -> Layout {
        Layout {
            regions: vec![Region {
                start: 0,
                end: self.size,
                base: self.base.unwrap_or_default(),
                name: "Data".to_owned(),
            }],
            order: Vec::new(),
            // Subdevices use widths derived from their own extent and
            // displayed address range, not their parent file's bitness.
            offset_digits: Self::digits(self.size),
            address_digits: Self::digits(self.base.unwrap_or_default().saturating_add(self.size)),
        }
    }
}

#[derive(Default)]
pub(super) struct Strings {
    scope: Option<RegionKey>,
    query: Query,
    regex: bool,
    invalid_mask: Option<String>,
    index: Option<Arc<Index>>,
    order: Order,
    table: DataGrid,
    worker: Option<Worker>,
    error: Option<String>,
    started: bool,
    reset_scroll: bool,
    pending_filter: Option<Instant>,
    follow: Option<Span>,
    disasm_at: Option<u64>,
    surface: surface::Surface,
    stage: u64,
}
fn read_checked(
    path: &std::path::Path,
    stamp: model::Stamp,
    limit: u64,
) -> Result<Arc<Vec<u8>>, String> {
    read_span(path, stamp, limit, 0, stamp.len)
}
fn read_span(
    path: &std::path::Path,
    stamp: model::Stamp,
    limit: u64,
    start: u64,
    size: u64,
) -> Result<Arc<Vec<u8>>, String> {
    use std::io::{Seek, SeekFrom};
    if start > stamp.len || size > stamp.len - start {
        return Err("Region is outside the file.".into());
    }
    if stamp.len > limit || size > u32::MAX as u64 {
        return Err("Input exceeds the configured Strings size limit.".into());
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size as usize)
        .map_err(|e| e.to_string())?;
    let mut file = stamp.checked_file(path)?;
    if start != 0 {
        file.seek(SeekFrom::Start(start))
            .map_err(|e| e.to_string())?;
    }
    file.take(size)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 != size || model::Stamp::from_path(path)? != stamp {
        return Err("File changed. Rescan before reading strings.".into());
    }
    Ok(Arc::new(bytes))
}
impl Strings {
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    pub(super) fn region_ready(&self) -> bool {
        self.started && self.worker.is_none()
    }
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    pub(super) fn capture_state(&self) -> (bool, u64) {
        (
            !self.started
                || self.worker.is_some()
                || self.pending_filter.is_some()
                || self.table.dirty,
            self.stage.max(1),
        )
    }
    /// A preloaded standalone Strings dialog uses the native blue completion
    /// bar, while navigation from another inspector page shows a neutral bar.
    pub(super) fn set_direct_open(&mut self, direct: bool) {
        if !direct {
            self.surface.mark_indirect();
        }
    }

    pub(super) fn take_disassembly(&mut self) -> Option<u64> {
        self.disasm_at.take()
    }
    pub(super) fn follow_len(&self, offset: u64) -> Option<u64> {
        self.follow
            .filter(|s| {
                self.scope
                    .as_ref()
                    .map_or(0, |r| r.start)
                    .checked_add(s.offset as u64)
                    == Some(offset)
            })
            .map(|s| s.size() as u64)
    }
    fn spawn(
        &mut self,
        ctx: &egui::Context,
        label: &'static str,
        task: impl FnOnce(&AtomicBool) -> Result<Reply, String> + Send + 'static,
    ) {
        if self.worker.is_some() {
            return;
        }
        self.error = None;
        let (tx, rx) = mpsc::channel();
        let wake = ctx.clone();
        let id = ctx.viewport_id();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancelled = cancel.clone();
        let worker = std::thread::Builder::new()
            .name("index-strings".into())
            .spawn(move || {
                let _ = tx.send(task(&cancelled));
                wake.request_repaint_of(id);
            });
        match worker {
            Ok(_) => self.worker = Some(Worker { rx, cancel, label }),
            Err(e) => self.error = Some(e.to_string()),
        }
    }
    fn search(&mut self, ctx: &egui::Context, r: &Report) {
        let q = self.query.clone();
        let scope = self.scope.clone();
        let layout = scope
            .as_ref()
            .map_or_else(|| Layout::new(r, &q), RegionKey::layout);
        let path = r.path.clone();
        let stamp = r.stamp;
        let limit = r.flags.max_bytes;
        let cache = self.index.as_ref().map(|idx| idx.data.clone());
        self.started = true;
        self.spawn(ctx, "Searching...", move |cancel| {
            let bytes = if let Some(cached) = cache {
                if model::Stamp::from_path(&path)? != stamp {
                    return Err("File changed. Rescan before reading strings.".into());
                }
                cached
            } else if let Some(region) = scope {
                read_span(&path, stamp, limit, region.start, region.size)?
            } else {
                read_checked(&path, stamp, limit)?
            };
            Index::search(bytes, layout, &q, cancel).map(|index| Reply::Found(Arc::new(index)))
        });
    }
    fn set_index(&mut self, index: Arc<Index>) {
        self.surface.auto = surface::metrics(&index);
        self.surface.reset(true);
        self.index = Some(index);
        self.order = Order::default();
        self.table.reset();
        self.table.filters = vec![String::new(); COLS.len()];
        self.table.sort = None;
        self.table.dirty = false;
        self.pending_filter = None;
        self.follow = None;
        self.reset_scroll = true;
        self.started = true;
    }
    fn poll(&mut self, ctx: &egui::Context) {
        let Some(worker) = &self.worker else {
            return;
        };
        let result = match worker.rx.try_recv() {
            Ok(v) => v,
            Err(TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(100));
                return;
            }
            Err(TryRecvError::Disconnected) => Err("String reader stopped.".into()),
        };
        self.worker = None;
        self.stage = self.stage.saturating_add(1);
        match result {
            Err(e) => self.error = Some(e),
            Ok(Reply::Found(index)) => self.set_index(index),
            Ok(Reply::Ordered(order)) => {
                self.order = order;
                self.surface.reset(false);
                self.table.selected = None;
                self.reset_scroll = true;
            }
            Ok(Reply::Saved) => {}
        }
    }
    fn apply_filters(&mut self, ctx: &egui::Context) {
        if self.table.dirty {
            self.pending_filter = Some(Instant::now());
            self.table.dirty = false;
        }
        if let Some(last) = self.pending_filter
            && self.worker.is_none()
        {
            if last.elapsed() < Duration::from_millis(90) {
                ctx.request_repaint_after(Duration::from_millis(95).saturating_sub(last.elapsed()));
                return;
            }
            self.pending_filter = None;
            let Some(idx) = self.index.clone() else {
                return;
            };
            let filters = self.table.filters.clone();
            let sort = self.table.sort;
            self.spawn(ctx, "Filtering...", move |cancel| {
                Order::build(&idx, &filters, sort, cancel).map(Reply::Ordered)
            });
        }
    }
    #[cfg(test)]
    pub(crate) fn load_fixture(&mut self, r: &Report) {
        let bytes = read_checked(&r.path, r.stamp, r.flags.max_bytes).unwrap();
        let idx = Index::search(
            bytes,
            Layout::new(r, &self.query),
            &self.query,
            &AtomicBool::new(false),
        )
        .unwrap();
        self.set_index(Arc::new(idx));
    }

    pub(super) fn draw_region(
        &mut self,
        ui: &mut Ui,
        r: &Report,
        icons: &Icons,
        start: usize,
        len: usize,
        base: Option<u64>,
    ) -> Option<Action> {
        let key = RegionKey {
            path: r.path.clone(),
            stamp: r.stamp,
            start: start as u64,
            size: len as u64,
            base,
        };
        if self.scope.as_ref() != Some(&key) {
            // Dropping the old worker also sets its cancellation flag. A late
            // result can never replace the next selection's query or index.
            let query = self.query.clone();
            let regex = self.regex;
            *self = Self {
                scope: Some(key),
                query,
                regex,
                ..Default::default()
            };
        }
        self.draw(ui, r, icons)
    }

    pub fn draw(&mut self, ui: &mut Ui, r: &Report, _icons: &Icons) -> Option<Action> {
        self.pane(ui, r)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(bytes: &[u8], q: Query) -> Index {
        let layout = Layout {
            regions: vec![Region {
                start: 0,
                end: bytes.len() as u64,
                base: 0,
                name: "Data".into(),
            }],
            order: vec![],
            offset_digits: 4,
            address_digits: 8,
        };
        Index::search(
            Arc::new(bytes.to_vec()),
            layout,
            &q,
            &AtomicBool::new(false),
        )
        .unwrap()
    }
    #[test]
    fn inspector_region_is_bounded_and_keeps_absolute_navigation() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("document.bin");
        std::fs::write(&p, b"skip!\x00data fixture\x00discard").unwrap();
        let stamp = model::Stamp::from_path(&p).unwrap();
        let key = RegionKey {
            path: p.clone(),
            stamp,
            start: 5,
            size: 14,
            base: Some(0x401000),
        };
        let debug = RegionKey {
            size: 46,
            base: Some(0x2080),
            ..key.clone()
        };
        assert_eq!(debug.layout().offset_digits, 2);
        assert_eq!(debug.layout().address_digits, 4);
        let bytes = read_span(&p, stamp, stamp.len, 5, 14).unwrap();
        let idx = Index::search(
            bytes,
            key.layout(),
            &Query::default(),
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(
            idx.cells(0),
            ["0", "01", "00401001", "Data", "c", "A", "data fixture"]
        );
        let panel = Strings {
            scope: Some(key),
            follow: Some(idx.spans[0]),
            ..Default::default()
        };
        assert_eq!(panel.follow_len(6), Some(12));
        assert_eq!(panel.follow_len(1), None);
        assert!(read_span(&p, stamp, stamp.len, 22, 10).is_err());
        assert!(read_span(&p, stamp, stamp.len, u64::MAX, 1).is_err());
    }
    #[test]
    fn search_index_full_table_and_filtered_export() {
        assert_eq!(std::mem::size_of::<Span>(), 8);
        let mut b = Vec::new();
        for n in 0..1300 {
            b.extend_from_slice(format!("record-{n:04}\0").as_bytes());
        }
        let idx = fixture(
            &b,
            Query {
                unicode: false,
                ..Default::default()
            },
        );
        assert_eq!(idx.spans.len(), 1300);
        let mut f = vec![String::new(); 7];
        f[6] = "RECORD-129".into();
        let ord = Order::build(&idx, &f, Some((6, true)), &AtomicBool::new(false)).unwrap();
        assert_eq!(ord.status(&idx), "10 / 1300 strings");
        assert_eq!(ord.at(0), 1299);
        let mut txt = Vec::new();
        ord.export(&idx, &mut txt).unwrap();
        assert_eq!(String::from_utf8(txt).unwrap().lines().count(), 11);
    }
    #[test]
    fn pinned_gui_ansi_runs_terminators_and_links() {
        let mut bytes = vec![b'a'; 520];
        bytes.extend_from_slice(b"\0hello\x7f\0no-term\nwww.EXAMPLE\0x@y.com\0MAILTO:foo\0at-end");
        let q = Query {
            unicode: false,
            terminated: true,
            ..Default::default()
        };
        let idx = fixture(&bytes, q.clone());
        assert_eq!(idx.spans.len(), 5);
        assert_eq!(idx.spans[0].size(), 256);
        assert_eq!(idx.cells(1)[6], "hello\x7f");
        let idx = fixture(
            &bytes,
            Query {
                links: true,
                ..q.clone()
            },
        );
        assert_eq!(idx.spans.len(), 2);
        let idx = fixture(
            &bytes,
            Query {
                mask: "^MAIL".into(),
                ..q
            },
        );
        assert_eq!(idx.spans.len(), 1);
        assert!(regex_mask("[").is_err());
    }
    #[test]
    fn pinned_gui_unicode_odd_alignment_and_null() {
        let mut bytes = vec![0xff];
        for c in "Опция".encode_utf16() {
            bytes.extend_from_slice(&c.to_le_bytes());
        }
        let q = Query {
            ansi: false,
            terminated: true,
            ..Default::default()
        };
        assert!(fixture(&bytes, q.clone()).spans.is_empty());
        bytes.extend_from_slice(&[0, 0]);
        let idx = fixture(&bytes, q);
        assert_eq!(idx.spans[0].offset, 1);
        assert_eq!(idx.spans[0].size(), 10);
        assert_eq!(idx.cells(0)[6], "Опция");
    }
    #[test]
    fn page_reads_a_real_file_without_altering_it() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let stamp = model::Stamp::from_path(&path).unwrap();
        let bytes = read_checked(&path, stamp, stamp.len).unwrap();
        let idx = fixture(&bytes, Query::default());
        assert!(
            idx.spans
                .iter()
                .any(|s| s.text(&bytes).contains("[package]"))
        );
        assert_eq!(stamp, model::Stamp::from_path(&path).unwrap());
    }
}
