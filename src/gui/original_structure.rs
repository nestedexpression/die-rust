// Read-only source of truth for the formats tree, header tables and previews.
// Offsets in the table are relative to the structure. Every line of the
// preview and every jump into the full hex viewer uses absolute file offsets.
const INSPECT_ROWS: usize = 8192;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Extent {
    at: usize,
    len: usize,
}
impl Extent {
    fn new(at: usize, len: usize, total: usize) -> Option<Self> {
        (at <= total && len <= total - at).then_some(Self { at, len })
    }
    fn end(self) -> usize {
        self.at.saturating_add(self.len)
    }
    fn of(row: &TableRow) -> Option<Self> {
        Some(Self {
            at: row.offset?,
            len: row.size,
        })
    }
}
#[derive(Clone, Copy)]
struct InspectorBytes<'a> {
    data: &'a [u8],
    be: bool,
}
impl InspectorBytes<'_> {
    fn get(self, at: usize, n: usize) -> Option<u64> {
        let v = self.data.get(at..at.checked_add(n)?)?;
        let mut b = [0u8; 8];
        if self.be {
            b.get_mut(8usize.checked_sub(n)?..)?.copy_from_slice(v);
            Some(u64::from_be_bytes(b))
        } else {
            b.get_mut(..n)?.copy_from_slice(v);
            Some(u64::from_le_bytes(b))
        }
    }
    fn number(self, at: usize, n: usize) -> usize {
        self.get(at, n)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or_default()
    }
    fn string(self, at: usize, n: usize) -> String {
        let Some(b) = self.data.get(at..at.saturating_add(n)) else {
            return String::new();
        };
        b.iter()
            .take(256)
            .take_while(|&&c| c != 0)
            .map(|&c| {
                if c.is_ascii_graphic() || c == 32 {
                    char::from(c)
                } else {
                    '.'
                }
            })
            .collect()
    }
    fn span(self, at: usize, n: usize) -> Option<Extent> {
        Extent::new(at, n, self.data.len())
    }
    fn array(
        self,
        at: usize,
        step: usize,
        count: usize,
        minimum: usize,
    ) -> impl Iterator<Item = usize> {
        let usable = if at == 0 || step < minimum || step == 0 {
            0
        } else {
            self.data.len().saturating_sub(at) / step
        };
        (0..count.min(usable).min(INSPECT_ROWS)).map(move |i| at + i * step)
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum StructureMode {
    Fields,
    Table,
    Directories,
    Info,
    Raw,
    Stub,
    Tools,
}
struct HeaderField {
    offset: usize,
    size: usize,
    name: String,
    value: String,
    ty: String,
    meaning: String,
    note: String,
    target: Option<usize>,
}
struct StructurePage {
    route: Dialog,
    title: String,
    parent: Option<&'static str>,
    mode: StructureMode,
    span: Extent,
    fields: Vec<HeaderField>,
    columns: Vec<(&'static str, f32)>,
    rows: Vec<TableRow>,
}
impl StructurePage {
    fn new(key: &'static str, span: Extent, mode: StructureMode) -> Self {
        let route = match key {
            "Sections" => Dialog::Tab(Tab::Sections),
            "Import" | "Libraries" => Dialog::Tab(Tab::Imports),
            _ => Dialog::Metadata(key),
        };
        Self {
            route,
            title: key.to_owned(),
            parent: None,
            mode,
            span,
            fields: vec![],
            columns: vec![],
            rows: vec![],
        }
    }
    fn child(mut self, parent: &'static str) -> Self {
        self.parent = Some(parent);
        self
    }
    fn field(
        &mut self,
        source: InspectorBytes<'_>,
        at: usize,
        n: usize,
        name: &str,
        ty: &str,
        meaning: &str,
    ) {
        if at < self.span.at || at.saturating_add(n) > self.span.end() {
            return;
        }
        let Some(v) = source.get(at, n) else { return };
        self.fields.push(HeaderField {
            offset: at,
            size: n,
            name: name.into(),
            value: format!("{v:0width$x}", width = n * 2),
            ty: ty.into(),
            meaning: meaning.into(),
            note: String::new(),
            target: None,
        });
    }
    fn win(&mut self, source: InspectorBytes<'_>, at: usize, n: usize, name: &str) {
        let ty = match n {
            1 => "BYTE",
            2 => "WORD",
            4 => "DWORD",
            8 => "QWORD",
            _ => "DATA",
        };
        self.field(source, at, n, name, ty, "");
    }
    fn row(&mut self, cells: Vec<String>, span: Option<Extent>) {
        if self.rows.len() < INSPECT_ROWS {
            self.rows.push(TableRow {
                cells,
                offset: span.map(|s| s.at),
                size: span.map_or(0, |s| s.len),
            });
        }
    }
}
#[derive(Clone, Debug)]
struct InspectorRegion {
    title: String,
    file: Option<usize>,
    address: Option<u64>,
    len: usize,
}
#[derive(Default)]
struct StructureBook {
    pages: Vec<StructurePage>,
    regions: Vec<InspectorRegion>,
    base: u64,
    limited: bool,
}
impl StructureBook {
    fn push(&mut self, page: StructurePage) {
        if self.pages.len() < INSPECT_ROWS {
            self.pages.push(page);
        } else {
            self.limited = true;
        }
    }
    fn find(&self, target: Dialog) -> Option<&StructurePage> {
        self.pages.iter().find(|p| p.route == target)
    }
    fn region(&mut self, title: &str, file: Option<Extent>, address: Option<u64>, mapped: usize) {
        let len = file.map_or(0, |f| f.len);
        if let Some(span) = file.filter(|f| f.len > 0) {
            self.regions.push(InspectorRegion {
                title: title.into(),
                file: Some(span.at),
                address,
                len: span.len,
            });
        }
        if mapped > len
            && let Some(base) = address.and_then(|a| a.checked_add(len as u64))
        {
            self.regions.push(InspectorRegion {
                title: format!("{title} (virtual)"),
                file: None,
                address: Some(base),
                len: mapped - len,
            });
        }
    }
    fn translate(&self, n: u64, mode: usize, total: usize) -> Option<usize> {
        if mode == 0 {
            return usize::try_from(n).ok().filter(|&off| off < total);
        }
        let addr = if mode == 2 {
            self.base.checked_add(n)?
        } else {
            n
        };
        self.regions.iter().find_map(|r| {
            let delta = usize::try_from(addr.checked_sub(r.address?)?).ok()?;
            if delta >= r.len {
                return None;
            }
            r.file?.checked_add(delta).filter(|&off| off < total)
        })
    }
    fn address(&self, off: usize) -> Option<u64> {
        self.regions.iter().find_map(|r| {
            let d = off.checked_sub(r.file?)?;
            if d >= r.len {
                return None;
            }
            r.address?.checked_add(d as u64)
        })
    }
    fn parse(data: &[u8], family: &str) -> Result<Self, String> {
        let mut book = Self::default();
        let source = InspectorBytes { data, be: false };
        match family {
            "PE" | "MSDOS" | "NE" | "LE" | "LX" => book.dos(source, family)?,
            "ELF" => book.elf(source)?,
            "MACH" => book.mach(source)?,
            "DEX" => book.dex(source)?,
            _ => {}
        }
        if book.regions.is_empty() {
            let elf = family == "ELF";
            book.region(
                if elf { "Overlay" } else { "Data" },
                source.span(0, data.len()),
                (!elf).then_some(0),
                0,
            );
        }
        Ok(book)
    }
}
#[cfg(test)]
fn header_fields(bytes: &[u8]) -> Result<Vec<HeaderField>, String> {
    Ok(StructureBook::parse(bytes, "PE")?
        .pages
        .into_iter()
        .flat_map(|p| p.fields)
        .collect())
}

include!("original_structure_pe.rs");
include!("original_structure_unix.rs");
include!("original_structure_view.rs");
include!("original_structure_map.rs");
include!("original_structure_tests.rs");
