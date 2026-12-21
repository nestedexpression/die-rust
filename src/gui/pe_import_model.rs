//! Read-only PE Import inspector model. This deliberately does not round-trip the
//! scanner's normalized library list: the Qt view includes repeated descriptors,
//! positions, hints and the original spelling, and excludes delay imports.
//!
//! Reference: horsicq/FormatWidgets d18a01c7 PE/peprocessdata.cpp (373–405,
//! 467–551), horsicq/Formats 1dd7191d exec/xpe.cpp (2581–2740, 2808–2849,
//! 2926–3024, 3128–3346) and xbinary.cpp (6379–6400, 19288–19314).

pub const FIELD_NAMES: [&str; 5] = [
    "OriginalFirstThunk",
    "TimeDateStamp",
    "ForwarderChain",
    "Name",
    "FirstThunk",
];
pub const LIBRARY_HEADERS: [&str; 8] = [
    "#",
    FIELD_NAMES[0],
    FIELD_NAMES[1],
    FIELD_NAMES[2],
    FIELD_NAMES[3],
    FIELD_NAMES[4],
    "Hash",
    "Name",
];
pub const FUNCTION_HEADERS: [&str; 5] = ["#", "Thunk", "Ordinal", "Hint", "Name"];
pub const INFO_HEADERS: [&str; 4] = ["#", "Name", "Tags", "Description"];

// The first four bounds are XPE's. The aggregate text budget additionally
// protects this in-memory model against heavily aliased, repeated names.
const MAX_SECTIONS: usize = 0x60;
const MAX_LIBRARIES: usize = 4096;
const MAX_PER_DLL: usize = 16384;
const MAX_FUNCTIONS: usize = 65536;
const MAX_TEXT: usize = 16 * 1024 * 1024;
const NAME_LIMIT: usize = 2048;
const RECORD_LIMIT: usize = 256;
const DESCRIPTOR_SIZE: usize = 20;

#[derive(Clone, Debug, Default)]
pub struct Imports {
    pub wide: bool,
    pub image_base: u64,
    pub directory_rva: u32,
    pub directory_size: u32,
    pub directory_offset: Option<usize>,
    pub hash32: u32,
    pub hash64: u64,
    pub libraries: Vec<Library>,
    /// A configured budget was reached. End markers and truncated input are
    /// separate conditions and don't set this flag.
    pub limited: bool,
    regions: Vec<Region>,
}

#[derive(Clone, Debug, Default)]
pub struct Library {
    pub index: usize,
    /// File offset of the complete IMAGE_IMPORT_DESCRIPTOR, not its DLL name.
    pub offset: usize,
    pub original_first_thunk: u32,
    pub timestamp: u32,
    pub forwarder_chain: u32,
    pub name_rva: u32,
    pub first_thunk: u32,
    pub name: String,
    pub hash: u32,
    pub functions: Vec<Function>,
}

#[derive(Clone, Debug, Default)]
pub struct Function {
    pub index: usize,
    /// File offset of the lookup slot (INT, or IAT when OriginalFirstThunk=0).
    pub offset: usize,
    /// Independently mapped address-table slot, which may be absent from disk.
    pub iat_offset: Option<usize>,
    /// First name byte, two bytes AFTER the IMAGE_IMPORT_BY_NAME hint.
    pub name_offset: Option<usize>,
    /// Full file value. On ordinal imports this includes the high flag bit.
    pub thunk: u64,
    pub ordinal: u64,
    pub hint: u16,
    pub name: String,
}

impl Library {
    pub fn fields(&self) -> [u32; 5] {
        [
            self.original_first_thunk,
            self.timestamp,
            self.forwarder_chain,
            self.name_rva,
            self.first_thunk,
        ]
    }

    pub fn cells(&self) -> [String; 8] {
        let [oft, stamp, chain, name, first] = self.fields().map(|v| format!("{v:08x}"));
        [
            self.index.to_string(),
            oft,
            stamp,
            chain,
            name,
            first,
            format!("{:08x}", self.hash),
            record_name(&self.name).into(),
        ]
    }

    pub fn info_cells(&self) -> [String; 4] {
        // PEProcessData::TYPE_IMPORT_INFO creates a default STRRECORD per DLL.
        [
            self.index.to_string(),
            self.name.clone(),
            String::new(),
            String::new(),
        ]
    }
}

impl Function {
    pub fn cells(&self, wide: bool) -> [String; 5] {
        let n = if wide { 16 } else { 8 };
        let mut row = [
            self.index.to_string(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ];
        if self.ordinal != 0 {
            row[2] = format!("{:0n$x}", self.ordinal);
        } else {
            row[1] = format!("{:0n$x}", self.thunk);
            row[3] = format!("{:04x}", self.hint);
            row[4] = self.name.clone();
        }
        row
    }
}

#[derive(Clone, Debug)]
struct Region {
    rva: u32,
    offset: usize,
    len: usize,
}

fn word<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    data.get(at..)?.get(..N)?.try_into().ok()
}
fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(word(data, at)?))
}
fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(word(data, at)?))
}
fn slot(data: &[u8], at: usize, wide: bool) -> Option<u64> {
    if wide {
        Some(u64::from_le_bytes(word(data, at)?))
    } else {
        u32_at(data, at).map(u64::from)
    }
}

struct Headers<'a> {
    wide: bool,
    optional: &'a [u8],
    section_table: &'a [u8],
    count: usize,
    directory_rva: u32,
    directory_size: u32,
}

impl<'a> Headers<'a> {
    fn read(data: &'a [u8]) -> Option<Self> {
        if data.get(..2)? != b"MZ" {
            return None;
        }
        let pe = data.get(u32_at(data, 0x3c)? as usize..)?;
        if pe.get(..4)? != b"PE\0\0" {
            return None;
        }
        let count = usize::from(u16_at(pe, 6)?);
        let optional_size = usize::from(u16_at(pe, 20)?);
        let rest = pe.get(24..)?;
        let optional = rest.get(..optional_size)?;
        let wide = match u16_at(optional, 0)? {
            0x10b => false,
            0x20b => true,
            _ => return None,
        };
        let import = if wide { 112 + 8 } else { 96 + 8 };
        // getOptionalHeader_DataDirectory deliberately ignores a stale
        // NumberOfRvaAndSizes. Still require the bytes in the optional header.
        let directory_rva = u32_at(optional, import)?;
        let directory_size = u32_at(optional, import + 4)?;
        Some(Self {
            wide,
            optional,
            section_table: rest.get(optional_size..)?,
            count,
            directory_rva,
            directory_size,
        })
    }
}

impl Imports {
    /// Mirrors XPE::isImportPresent, including a nonzero RVA with Size=0.
    /// No section scan or table allocation on the navigation path.
    pub fn present(data: &[u8]) -> bool {
        Headers::read(data).is_some_and(|h| h.directory_rva != 0)
    }

    pub fn parse(data: &[u8]) -> Self {
        let Some(h) = Headers::read(data) else {
            return Self::default();
        };
        let mut m = Self {
            wide: h.wide,
            image_base: slot(h.optional, if h.wide { 24 } else { 28 }, h.wide).unwrap_or_default(),
            directory_rva: h.directory_rva,
            directory_size: h.directory_size,
            // XBinary::getStringCustomCRC32("") = !0.
            hash32: !0,
            limited: h.count > MAX_SECTIONS,
            ..Self::default()
        };
        m.map_regions(&h, data.len());
        m.directory_offset = m.offset(m.directory_rva);
        if let Some(start) = m.directory_offset {
            m.scan(data, start);
            m.hashes();
        }
        m
    }

    fn map_regions(&mut self, h: &Headers<'_>, file_len: usize) {
        let header_len = (u32_at(h.optional, 60).unwrap_or(0) as usize).min(file_len);
        if header_len != 0 {
            self.regions.push(Region {
                rva: 0,
                offset: 0,
                len: header_len,
            });
        }
        let alignment = match u32_at(h.optional, 36).unwrap_or(1) as usize {
            0 => 1,
            v if v > 0x10000 => 0x200,
            v => v,
        };
        for s in h
            .section_table
            .chunks_exact(40)
            .take(h.count.min(MAX_SECTIONS))
        {
            let rva = u32_at(s, 12).unwrap();
            let raw = u32_at(s, 20).unwrap() as usize;
            let size = u32_at(s, 16).unwrap() as usize;
            if raw >= file_len || size == 0 {
                continue;
            }
            // XPE::getFileParts rounds down each raw start; only the bytes
            // physically present count. Never synthesize a zero-filled tail.
            let offset = raw & !(alignment - 1);
            let end = raw + size.min(file_len - raw);
            self.regions.push(Region {
                rva,
                offset,
                len: end - offset,
            });
        }
        self.regions.sort_by_key(|s| s.rva);
    }

    /// Map an actual, non-null, file-backed RVA for a navigation action.
    pub fn offset(&self, rva: u32) -> Option<usize> {
        if rva == 0 || self.image_base.checked_add(u64::from(rva))? == u64::MAX {
            return None;
        }
        // XBinary resolves overlapping physical mappings in reverse order.
        let end = self.regions.partition_point(|s| s.rva <= rva);
        self.regions[..end].iter().rev().find_map(|s| {
            let delta = (rva - s.rva) as usize;
            (delta < s.len).then(|| s.offset + delta)
        })
    }

    fn span(&self, rva: u32, width: usize) -> Option<usize> {
        let at = self.offset(rva)?;
        let end = self.offset(rva.checked_add((width - 1) as u32)?)?;
        (at.checked_add(width - 1)? == end).then_some(at)
    }

    fn scan(&mut self, data: &[u8], start: usize) {
        let mut total = 0;
        let mut text_left = MAX_TEXT;
        for index in 0..MAX_LIBRARIES {
            let delta = DESCRIPTOR_SIZE * index;
            let Some(rva) = self.directory_rva.checked_add(delta as u32) else {
                break;
            };
            let Some(offset) = self.span(rva, DESCRIPTOR_SIZE) else {
                break;
            };
            if Some(offset) != start.checked_add(delta) {
                break;
            }
            let Some(bytes) = data.get(offset..).and_then(|b| b.get(..DESCRIPTOR_SIZE)) else {
                break;
            };
            let [
                original_first_thunk,
                timestamp,
                forwarder_chain,
                name_rva,
                first_thunk,
            ] = std::array::from_fn(|i| u32_at(bytes, 4 * i).unwrap());
            // The upstream walk terminates on Characteristics and Name, not
            // on the declared directory size or an all-five-field comparison.
            if original_first_thunk == 0 && name_rva == 0 {
                break;
            }
            let Some(name) = self.offset(name_rva).and_then(|at| string_at(data, at)) else {
                break;
            };
            if name.len() > text_left {
                self.limited = true;
                break;
            }
            text_left -= name.len();
            let mut library = Library {
                index,
                offset,
                original_first_thunk,
                timestamp,
                forwarder_chain,
                name_rva,
                first_thunk,
                name,
                hash: !0,
                functions: Vec::new(),
            };
            let lookup = if original_first_thunk != 0 {
                original_first_thunk
            } else {
                first_thunk
            };
            let Some(lookup_offset) = self.offset(lookup) else {
                // Keep the readable descriptor. XPE::getImportRecords stops
                // the stream here rather than guessing a different thunk table.
                self.libraries.push(library);
                break;
            };
            let width = if self.wide { 8 } else { 4 };
            let flag = if self.wide { 1u64 << 63 } else { 1u64 << 31 };
            let cap = MAX_PER_DLL.min(MAX_FUNCTIONS - total);
            for j in 0..cap {
                let step = width * j;
                let Some(at) = lookup
                    .checked_add(step as u32)
                    .and_then(|r| self.span(r, width))
                else {
                    break;
                };
                if Some(at) != lookup_offset.checked_add(step) {
                    break;
                }
                let Some(thunk) = slot(data, at, self.wide).filter(|v| *v != 0) else {
                    break;
                };
                let iat_offset = if first_thunk == 0 {
                    None
                } else {
                    first_thunk
                        .checked_add(step as u32)
                        .and_then(|r| self.span(r, width))
                };
                let mut function = Function {
                    index: j,
                    offset: at,
                    iat_offset,
                    thunk,
                    ..Function::default()
                };
                if thunk & flag != 0 {
                    function.ordinal = thunk & !flag;
                } else {
                    // A broken hint/name ends this DLL. Do not silently drop it
                    // and then renumber the later thunks as valid imports.
                    let Some(record) = u32::try_from(thunk).ok().and_then(|r| self.offset(r))
                    else {
                        break;
                    };
                    let Some(hint) = u16_at(data, record) else {
                        break;
                    };
                    let Some(pos) = record.checked_add(2) else {
                        break;
                    };
                    let Some(name) = string_at(data, pos) else {
                        break;
                    };
                    if name.len() > text_left {
                        self.limited = true;
                        break;
                    }
                    text_left -= name.len();
                    function.name_offset = Some(pos);
                    function.hint = hint;
                    function.name = name;
                }
                library.functions.push(function);
            }
            total += library.functions.len();
            if library.functions.len() == cap {
                self.limited = true;
            }
            self.libraries.push(library);
            if total == MAX_FUNCTIONS || text_left == 0 {
                self.limited = true;
                break;
            }
        }
        self.limited |= self.libraries.len() == MAX_LIBRARIES;
    }

    fn hashes(&mut self) {
        // Qt hashes UTF-8 bytes but uses QString::size() for the byte count.
        // Our values are Latin-1, so char count == UTF-16 code-unit count.
        // Compute these lengths first to stream the CRC without materializing
        // repeated library names (and preserve Qt's non-ASCII truncation).
        let global_len = self
            .libraries
            .iter()
            .map(|lib| {
                let dll_len = lib.name.chars().count().min(RECORD_LIMIT);
                lib.functions
                    .iter()
                    .map(|f| dll_len + f.symbol().chars().count().min(RECORD_LIMIT))
                    .sum::<usize>()
            })
            .sum();
        let mut all = QtCrc::new(global_len);
        let mut sum = 0u64;
        for lib in &mut self.libraries {
            let dll = record_name(&lib.name);
            let dll_len = dll.chars().count();
            let local_len = lib
                .functions
                .iter()
                .map(|f| {
                    if f.ordinal == 0 {
                        f.name.chars().count()
                    } else {
                        f.symbol().len()
                    }
                })
                .sum();
            let mut local = QtCrc::new(local_len);
            for f in &lib.functions {
                let full = f.symbol();
                // XPE's position string for a zero ordinal is empty, while
                // getImportRecords uses the decimal string "0" for that slot.
                if f.ordinal != 0 || !f.name.is_empty() {
                    local.add(&full);
                }
                let name = record_name(&full);
                all.add(dll);
                all.add(name);
                let mut one = QtCrc::new(dll_len + 1 + name.chars().count());
                one.add(dll);
                one.add(" ");
                one.add(name);
                sum = sum.wrapping_add(u64::from(one.finish()));
            }
            lib.hash = local.finish();
        }
        self.hash32 = all.finish();
        self.hash64 = sum;
    }
}

impl Function {
    fn symbol(&self) -> std::borrow::Cow<'_, str> {
        if self.name_offset.is_some() {
            std::borrow::Cow::Borrowed(&self.name)
        } else {
            std::borrow::Cow::Owned(self.ordinal.to_string())
        }
    }
}

fn string_at(data: &[u8], start: usize) -> Option<String> {
    let tail = data.get(start..)?;
    let bytes = &tail[..tail.len().min(NAME_LIMIT)];
    let n = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if n == 0 {
        return None;
    }
    Some(bytes[..n].iter().copied().map(char::from).collect())
}

/// XPE::getImportRecords and getImportDescriptorsEx use read_ansiString's
/// default 256 characters. Position names and the Info tree use up to 2048.
fn record_name(s: &str) -> &str {
    if s.len() <= RECORD_LIMIT {
        return s;
    }
    s.char_indices()
        .nth(RECORD_LIMIT)
        .map_or(s, |(n, _)| &s[..n])
}

// Reflected Castagnoli CRC, initial value *zero* (not !0), complemented at
// the end. DiE's import hashes are not the standard imphash or CRC32C.
const CRC_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            c = (c >> 1) ^ if c & 1 != 0 { 0x82f6_3b78 } else { 0 };
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

struct QtCrc {
    state: u32,
    left: usize,
}
impl QtCrc {
    fn new(left: usize) -> Self {
        Self { state: 0, left }
    }
    fn add(&mut self, s: &str) {
        let n = s.len().min(self.left);
        for &b in &s.as_bytes()[..n] {
            self.state = (self.state >> 8) ^ CRC_TABLE[((self.state as u8) ^ b) as usize];
        }
        self.left -= n;
    }
    fn finish(self) -> u32 {
        !self.state
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put(bytes: &mut [u8], at: usize, n: u32) {
        bytes[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }

    /// Data-only .idata, no entry or machine code. Layout shared with the
    /// imp32/imp64 capture fixtures in tools/pe_import_fixture.py.
    fn example(wide: bool, oft: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x600];
        b[..2].copy_from_slice(b"MZ");
        put(&mut b, 0x3c, 0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        put(&mut b, 0x84, if wide { 0x18664 } else { 0x1014c });
        let optional = if wide { 240 } else { 224 };
        put(&mut b, 0x94, optional);
        put(&mut b, 0x98, if wide { 0x20b } else { 0x10b });
        if wide {
            b[0xb0..0xb8].copy_from_slice(&0x140000000u64.to_le_bytes());
        } else {
            put(&mut b, 0xb4, 0x400000);
        }
        put(&mut b, 0xbc, 512);
        put(&mut b, 0xd4, 512);
        let dir = if wide { 0x108 } else { 0xf8 };
        put(&mut b, dir - 4, 16);
        put(&mut b, dir + 8, 0x1000);
        put(&mut b, dir + 12, 60);
        let section = 0x98 + optional as usize;
        for (i, n) in [1024, 0x1000, 1024, 512].into_iter().enumerate() {
            put(&mut b, section + 8 + i * 4, n);
        }
        let width = if wide { 8 } else { 4 };
        for (i, dll) in ["ALPHA.dll", "BetaCase.DLL"].into_iter().enumerate() {
            let at = 0x200 + 20 * i;
            let delta = (4 * i * width) as u32;
            if oft {
                put(&mut b, at, 0x1080 + delta);
            }
            put(&mut b, at + 12, 0x1180 + 32 * i as u32);
            put(&mut b, at + 16, 0x1100 + delta);
            let name = 0x380 + i * 32;
            b[name..name + dll.len()].copy_from_slice(dll.as_bytes());
        }
        for (i, name, v) in [
            (0, "AlphaTitle", 0u16),
            (1, "", 42),
            (2, "AlphaVersion", 291),
            (4, "BetaFormat", 7),
            (5, "BetaSize", 59),
            (6, "", 513),
        ] {
            let n = if name.is_empty() {
                1u64 << (width * 8 - 1) | u64::from(v)
            } else {
                let p = 0x400 + i * 32;
                b[p..p + 2].copy_from_slice(&v.to_le_bytes());
                b[p + 2..p + 2 + name.len()].copy_from_slice(name.as_bytes());
                (0x1200 + i * 32) as u64
            };
            for at in [0x280, 0x300] {
                if at == 0x280 && !oft {
                    continue;
                }
                let p = at + i * width;
                b[p..p + width].copy_from_slice(&n.to_le_bytes()[..width]);
            }
        }
        b
    }

    #[test]
    fn pe_import_model_native_tables_and_hashes() {
        for wide in [false, true] {
            for oft in [false, true] {
                let bytes = example(wide, oft);
                let m = Imports::parse(&bytes);
                assert!(Imports::present(&bytes));
                assert_eq!(m.hash64, 0x0000_0003_0c88_cc4e);
                assert_eq!(m.hash32, 0x8c27_5f7c);
                assert_eq!(m.directory_offset, Some(512));
                assert_eq!(m.directory_size, 60);
                assert_eq!(m.libraries.len(), 2);
                let first = &m.libraries[0];
                assert_eq!(first.hash, 0x325a4a7a);
                assert_eq!(m.libraries[1].hash, 0xd0308d6a);
                assert_eq!(
                    first.cells(),
                    [
                        "0",
                        if oft { "00001080" } else { "00000000" },
                        "00000000",
                        "00000000",
                        "00001180",
                        "00001100",
                        "325a4a7a",
                        "ALPHA.dll"
                    ]
                );
                assert_eq!(first.info_cells(), ["0", "ALPHA.dll", "", ""]);
                assert_eq!(first.functions[0].offset, if oft { 0x280 } else { 0x300 });
                assert_eq!(first.functions[0].iat_offset, Some(0x300));
                assert_eq!(first.functions[0].name_offset, Some(0x402));
                assert_eq!(
                    first.functions[1].cells(wide),
                    [
                        "1",
                        "",
                        if wide { "000000000000002a" } else { "0000002a" },
                        "",
                        ""
                    ]
                );
                assert_eq!(
                    first.functions[2].cells(wide),
                    [
                        "2",
                        if wide { "0000000000001240" } else { "00001240" },
                        "",
                        "0123",
                        "AlphaVersion"
                    ]
                );
                assert!(!m.limited);
            }
        }
    }

    #[test]
    fn pe_import_model_incomplete_hint_stops_before_later_ordinal() {
        let b = example(false, true);
        let m = Imports::parse(&b[..0x481]);
        assert_eq!(m.hash64, 0x144b14588);
        assert_eq!(m.hash32, 0xa89ffbfb);
        assert_eq!(m.libraries[1].name, "BetaCase.DLL");
        assert_eq!(m.libraries[1].hash, !0u32);
        assert!(m.libraries[1].functions.is_empty());
    }

    #[test]
    fn pe_import_model_directory_presence_repeated_names_and_missing_oft() {
        let mut b = example(false, false);
        put(&mut b, 0xf4, 0); // stale NumberOfRvaAndSizes
        put(&mut b, 0x104, 0); // stale directory size
        put(&mut b, 0x220, 0x1180); // repeated descriptor name
        put(&mut b, 0x204, 0x12345678);
        put(&mut b, 0x208, 0xffff_ffff);
        assert!(Imports::present(&b));
        let m = Imports::parse(&b);
        assert_eq!(m.libraries.len(), 2);
        assert_eq!(m.libraries[1].name, "ALPHA.dll");
        assert_eq!(
            m.libraries[0].fields(),
            [0, 0x12345678, 0xffff_ffff, 0x1180, 0x1100]
        );
        assert_eq!(m.libraries[1].offset, 0x214);
        assert_eq!(m.offset(0x1180), Some(0x380));
        assert_eq!(m.offset(0), None);
        assert_eq!(m.offset(0x1400), None);
        put(&mut b, 0x100, 0);
        assert!(!Imports::present(&b));
        assert!(Imports::parse(&b).libraries.is_empty());
    }

    #[test]
    fn pe_import_model_bounds_never_navigate_past_eof() {
        for wide in [false, true] {
            let mut b = example(wide, true);
            for end in 0..=b.len() {
                let m = Imports::parse(&b[..end]);
                for lib in &m.libraries {
                    assert!(lib.offset + 20 <= end);
                    for f in &lib.functions {
                        let width = if m.wide { 8 } else { 4 };
                        assert!(f.offset + width <= end);
                        assert!(f.iat_offset.is_none_or(|p| p + width <= end));
                        assert!(f.name_offset.is_none_or(|p| p < end));
                    }
                }
            }
            put(&mut b, 0x3c, u32::MAX);
            assert!(!Imports::present(&b));
            assert!(Imports::parse(&b).libraries.is_empty());
        }
    }
}
