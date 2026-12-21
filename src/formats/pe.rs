//! Windows PE/COFF, DOS and legacy segmented images.
//! Layout: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
use super::{FileInfo, Libraries, MAX_LIBS, MAX_SECTIONS, View, text};

pub(super) fn machine(id: u16) -> Option<String> {
    Some(
        match id {
            0x014c => "x86",
            0x8664 => "x86-64",
            0x01c0 | 0x01c2 | 0x01c4 => "ARM",
            0xaa64 => "ARM64",
            0xa641 => "ARM64EC",
            0xa64e => "ARM64X",
            0x0200 => "IA-64",
            0x0162 | 0x0166 | 0x0168 | 0x0169 | 0x0266 | 0x0366 | 0x0466 => "MIPS",
            0x0184 | 0x0284 => "Alpha",
            0x01a2 | 0x01a3 | 0x01a6 | 0x01a8 => "SuperH",
            0x01f0 | 0x01f1 => "PowerPC",
            0x5032 => "RISC-V32",
            0x5064 => "RISC-V64",
            0x5128 => "RISC-V128",
            0x6232 => "LoongArch32",
            0x6264 => "LoongArch64",
            0x0ebc => "EFI bytecode",
            0x9041 => "M32R",
            _ => return None,
        }
        .into(),
    )
}

pub(super) fn dos(v: View<'_>) -> FileInfo {
    if let Some(ext) = v.u32(0x3c).and_then(|off| v.at(off as usize)) {
        if ext.bytes.starts_with(b"PE\0\0") {
            return pe(v, ext);
        }
        match ext.bytes.get(..2) {
            Some(b"NE") => return ne(v, ext),
            // Linear executables require both byte and word ordering fields.
            Some(b"LE") if ext.u16(2)==Some(0) => return linear(v, ext, false),
            Some(b"LX") if ext.u16(2)==Some(0) => return linear(v, ext, true),
            _ => {}
        }
    }
    let mut info = FileInfo::new("MSDOS");
    info.architecture = Some("x86".into());
    info.bitness = Some(16);
    if let (Some(paras), Some(ip), Some(cs)) = (v.u16(8), v.u16(20), v.u16(22)) {
        // DOS permits a negative initial CS relative to the image's base.
        let pos = (i64::from(paras) + i64::from(cs as i16)) * 16 + i64::from(ip);
        info.entry_offset = usize::try_from(pos).ok().filter(|&p| p < v.len());
        let header = usize::from(paras) * 16;
        if header >= 28 && header < v.len() {
            let last = usize::from(v.u16(2).unwrap_or_default());
            let pages = usize::from(v.u16(4).unwrap_or_default());
            let end = if pages > 0 && last <= 512 {
                (pages - 1) * 512 + if last == 0 { 512 } else { last }
            } else {
                v.len()
            };
            info.section(
                v.bytes,
                "Load module".into(),
                header as u64,
                end.saturating_sub(header) as u64,
                0,
            );
            let next = v.at(end).map(|p| p.bytes).unwrap_or_default();
            if next.starts_with(b"BW") {
                info.format = "DOS16M".into();
            }
            if next.starts_with(b"DOS/4G") {
                info.format = "DOS4G".into();
            }
        }
    }
    info
}

/// A PE directory. The address is an RVA except for index 4 (certificates),
/// where the PE specification stores a file offset. The offset is available
/// only when the entire declared range is backed by bytes in the file.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PeDirectory {
    pub index: usize,
    pub name: String,
    pub address: u32,
    pub size: u32,
    pub offset: Option<usize>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PeImportSymbol {
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    pub hint: Option<u16>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PeImport {
    pub library: String,
    pub delayed: bool,
    pub symbols: Vec<PeImportSymbol>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PeExport {
    pub name: Option<String>,
    pub ordinal: u32,
    pub rva: u32,
    pub forwarder: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PeRange {
    pub offset: usize,
    pub size: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PeMetadata {
    pub image_base: u64,
    /// Optional-header SizeOfImage, including loader alignment.
    pub size_of_image: u32,
    pub timestamp: u32,
    pub characteristics: u16,
    pub subsystem: u16,
    pub subsystem_name: String,
    pub dll_characteristics: u16,
    pub is_dll: bool,
    /// File-backed CLR runtime header, not a verdict about the assembly.
    pub has_clr: bool,
    /// Presence only. No cryptographic or certificate-chain validation.
    pub has_security_directory: bool,
    pub section_headers: Vec<PeSectionHeader>,
    pub debug: Vec<PeDebugRecord>,
    pub tls: Option<PeTls>,
    pub clr: Option<ClrMetadata>,
    pub directories: Vec<PeDirectory>,
    pub imports: Vec<PeImport>,
    pub export_base: Option<u32>,
    pub exports: Vec<PeExport>,
    /// All bytes after headers and section data. The certificate table, if
    /// present after those bytes, falls within this range.
    pub overlay: Option<PeRange>,
    pub limits_reached: bool,
}

const DIRECTORY_NAMES: [&str; 16] = [
    "Export",
    "Import",
    "Resource",
    "Exception",
    "Security",
    "Base relocation",
    "Debug",
    "Architecture",
    "Global pointer",
    "TLS",
    "Load configuration",
    "Bound import",
    "Import address table",
    "Delay import",
    "CLR runtime",
    "Reserved",
];
const MAX_SYMBOLS: usize = 32768;
const MAX_SYMBOL_TEXT: usize = 8 * 1024 * 1024;

struct Image<'a> {
    file: View<'a>,
    header: View<'a>,
    optional: View<'a>,
    table: View<'a>,
    count: usize,
    base: u64,
    wide: bool,
    headers: usize,
    regions: Vec<(u32, usize, usize)>,
}

struct Descriptor<'a> {
    name: String,
    delayed: bool,
    is_va: bool,
    thunks: Option<View<'a>>,
}

impl<'a> Image<'a> {
    fn new(file: View<'a>, header: View<'a>) -> Option<Self> {
        let optional_len = usize::from(header.u16(20)?);
        let optional = header.get(24, optional_len)?;
        let wide = match optional.u16(0)? {
            0x010b => false,
            0x020b => true,
            _ => return None,
        };
        let base = optional.word(if wide { 24 } else { 28 }, wide)?;
        let count = usize::from(header.u16(6)?);
        let table = header.at(24 + optional_len)?;
        let mut regions = Vec::new();
        for row in table.rows(40, count.min(MAX_SECTIONS)) {
            let rva = row.u32(12)?;
            let len = row.u32(16)? as usize;
            let pos = row.u32(20)? as usize;
            if len > 0 && pos > 0 && pos < file.len() {
                regions.push((rva, pos, len.min(file.len() - pos)));
            }
        }
        regions.sort_by_key(|s| s.0);
        let headers = (optional.u32(60).unwrap_or_default() as usize).min(file.len());
        Some(Self {
            file,
            header,
            optional,
            table,
            count,
            base,
            wide,
            headers,
            regions,
        })
    }

    fn map(&self, rva: u32) -> Option<(usize, View<'a>)> {
        if rva == 0 {
            return None;
        }
        if (rva as usize) < self.headers {
            return Some((
                rva as usize,
                self.file.get(rva as usize, self.headers - rva as usize)?,
            ));
        }
        let i = self
            .regions
            .partition_point(|s| s.0 <= rva)
            .checked_sub(1)?;
        let (start, pos, len) = self.regions[i];
        let delta = rva.checked_sub(start)? as usize;
        if delta >= len {
            return None;
        }
        Some((pos + delta, self.file.get(pos + delta, len - delta)?))
    }

    fn region(&self, rva: u32) -> Option<View<'a>> {
        self.map(rva).map(|p| p.1)
    }

    fn directory(&self, index: usize) -> Option<(u32, u32)> {
        let dir = if self.wide { 112 } else { 96 };
        if index >= self.optional.u32(dir - 4)? as usize {
            return None;
        }
        let slot = self.optional.get(dir + index * 8, 8)?;
        let address = slot.u32(0)?;
        (address != 0).then_some((address, slot.u32(4)?))
    }

    fn descriptors(&self, mut visit: impl FnMut(Descriptor<'a>)) -> bool {
        let mut limited = false;
        for (index, stride, name_pos) in [(1usize, 20usize, 12usize), (13, 32, 4)] {
            let Some((rva, size)) = self.directory(index) else {
                continue;
            };
            let Some(block) = self.region(rva) else {
                continue;
            };
            let count = if size == 0 {
                block.len() / stride
            } else {
                (size as usize) / stride
            };
            for (i, desc) in block.rows(stride, count.min(MAX_LIBS + 1)).enumerate() {
                if desc.bytes.iter().all(|&b| b == 0) {
                    break;
                }
                if i == MAX_LIBS {
                    limited = true;
                    break;
                }
                let delayed = index == 13;
                let is_va = delayed && desc.u32(0).unwrap() & 1 == 0;
                let convert = |p: usize| {
                    let address = u64::from(desc.u32(p)?);
                    if address == 0 {
                        return None;
                    }
                    let rva = if is_va {
                        address.checked_sub(self.base)?
                    } else {
                        address
                    };
                    self.region(u32::try_from(rva).ok()?)
                };
                let Some(name) = convert(name_pos).and_then(|v| v.string(0)) else {
                    continue;
                };
                let thunks = if delayed {
                    convert(16).or_else(|| convert(12))
                } else {
                    convert(0).or_else(|| convert(16))
                };
                visit(Descriptor {
                    name,
                    delayed,
                    is_va,
                    thunks,
                });
            }
        }
        limited
    }

    fn overlay(&self) -> Option<PeRange> {
        if self.count > MAX_SECTIONS || self.table.len() / 40 < self.count {
            return None;
        }
        let table_start = self.file.len() - self.table.len();
        let mut end = self.headers.max(table_start.checked_add(self.count * 40)?);
        for row in self.table.rows(40, self.count) {
            let offset = row.u32(20)? as usize;
            let len = row.u32(16)? as usize;
            if len > 0 && offset > 0 {
                end = end.max(offset.checked_add(len)?);
            }
        }
        (end < self.file.len()).then(|| PeRange {
            offset: end,
            size: self.file.len() - end,
        })
    }

    fn imports(&self) -> (Vec<PeImport>, bool) {
        let mut imports = Vec::new();
        let mut budget = MAX_SYMBOLS;
        let mut text_left = MAX_SYMBOL_TEXT;
        let mut clipped = false;
        let width = if self.wide { 8 } else { 4 };
        let flag = if self.wide { 1u64 << 63 } else { 1u64 << 31 };
        let limit = self.descriptors(|desc| {
            let mut symbols = Vec::new();
            if let Some(table) = desc.thunks {
                for row in table.rows(width, budget + 1) {
                    let Some(address) = row.word(0, self.wide).filter(|&n| n != 0) else {
                        break;
                    };
                    if budget == 0 {
                        clipped = true;
                        break;
                    }
                    budget -= 1;
                    if address & flag != 0 {
                        symbols.push(PeImportSymbol {
                            ordinal: Some(address as u16),
                            ..Default::default()
                        });
                        continue;
                    }
                    let addr = if desc.is_va {
                        address.checked_sub(self.base)
                    } else {
                        Some(address)
                    };
                    let Some(record) = addr
                        .and_then(|n| u32::try_from(n).ok())
                        .and_then(|rva| self.region(rva))
                    else {
                        continue;
                    };
                    let Some(name) = record.string(2) else {
                        continue;
                    };
                    if name.len() > text_left {
                        clipped = true;
                        budget = 0;
                        break;
                    }
                    text_left -= name.len();
                    symbols.push(PeImportSymbol {
                        name: Some(name),
                        hint: record.u16(0),
                        ordinal: None,
                    });
                }
            }
            imports.push(PeImport {
                library: desc.name,
                delayed: desc.delayed,
                symbols,
            });
        });
        (imports, limit || clipped)
    }

    fn exports(&self) -> Option<(Vec<PeExport>, bool)> {
        let (dir_rva, dir_len) = self.directory(0)?;
        if dir_len < 40 {
            return None;
        }
        let d = self.region(dir_rva)?.get(0, 40)?;
        let base = d.u32(16)?;
        let functions = d.u32(20)? as usize;
        let count = d.u32(24)? as usize;
        let addresses = self.region(d.u32(28)?)?;
        let mut clipped = functions > MAX_SYMBOLS || count > MAX_SYMBOLS;
        let mut text_left = MAX_SYMBOL_TEXT;
        let mut labels = std::collections::BTreeMap::<usize, Vec<String>>::new();
        if let (Some(names), Some(ords)) = (self.region(d.u32(32)?), self.region(d.u32(36)?)) {
            for i in 0..count.min(MAX_SYMBOLS) {
                let (Some(idx), Some(rva)) = (ords.u16(2 * i), names.u32(4 * i)) else {
                    break;
                };
                let idx = usize::from(idx);
                if idx >= functions || idx >= MAX_SYMBOLS {
                    continue;
                }
                let Some(name) = self.region(rva).and_then(|v| v.string(0)) else {
                    continue;
                };
                if name.len() > text_left {
                    clipped = true;
                    break;
                }
                text_left -= name.len();
                labels.entry(idx).or_default().push(name);
            }
        }
        let mut exports = Vec::new();
        for (i, row) in addresses.rows(4, functions.min(MAX_SYMBOLS)).enumerate() {
            let rva = row.u32(0)?;
            if rva == 0 {
                continue;
            }
            let Some(ordinal) = base.checked_add(i as u32) else {
                break;
            };
            let forwarder = rva
                .checked_sub(dir_rva)
                .filter(|&delta| delta < dir_len)
                .and_then(|delta| {
                    let s = self.region(rva)?;
                    s.get(0, s.len().min((dir_len - delta) as usize))?.string(0)
                });
            let names = labels.remove(&i).unwrap_or_default();
            let unnamed = names.is_empty().then_some(None);
            for name in names.into_iter().map(Some).chain(unnamed) {
                let cost = forwarder.as_ref().map_or(0, String::len);
                if exports.len() >= MAX_SYMBOLS || cost > text_left {
                    return Some((exports, true));
                }
                text_left -= cost;
                exports.push(PeExport {
                    name,
                    ordinal,
                    rva,
                    forwarder: forwarder.clone(),
                });
            }
        }
        Some((exports, clipped))
    }
}

fn pe(v: View<'_>, h: View<'_>) -> FileInfo {
    let mut info = FileInfo::new("PE");
    let code = h.u16(4).unwrap_or_default();
    info.architecture = machine(code);
    // DiE labels the image by COFF Machine. The optional-header magic, not
    // this display width, still determines how pointers are read on disk.
    info.bitness = Some(
        if matches!(code, 0x8664 | 0xaa64 | 0x0200 | 0x5064 | 0x6264 | 0x0284) {
            64
        } else {
            32
        },
    );
    let Some(img) = Image::new(v, h) else {
        return info;
    };
    for row in img.table.rows(40, img.count.min(MAX_SECTIONS)) {
        let rva = row.u32(12).unwrap();
        let off = row.u32(20).unwrap();
        let size = if off == 0 { 0 } else { row.u32(16).unwrap() };
        let Some(address) = img.base.checked_add(u64::from(rva)) else {
            continue;
        };
        info.section(v.bytes, row.fixed(0, 8), off.into(), size.into(), address);
    }
    if let Some(rva) = img.optional.u32(16).filter(|&n| n != 0) {
        info.entry_address = img.base.checked_add(rva.into());
        let code_rva = if info.architecture.as_deref() == Some("ARM") {
            rva & !1
        } else {
            rva
        };
        info.entry_offset = img.map(code_rva).map(|p| p.0);
    }
    let mut libs = Libraries::default();
    img.descriptors(|desc| libs.push(Some(desc.name), true));
    info.imports = libs.names;
    info
}

/// Inspect the PE's on-disk directories and declared symbols. No libraries
/// are loaded and no symbol addresses are resolved through the OS.
pub fn pe_metadata(data: &[u8]) -> Option<PeMetadata> {
    let file = View::le(data);
    if !data.starts_with(b"MZ") && !data.starts_with(b"ZM") {
        return None;
    }
    let h = file.at(file.u32(0x3c)? as usize)?;
    if !h.bytes.starts_with(b"PE\0\0") {
        return None;
    }
    let img = Image::new(file, h)?;
    let subsystem = img.optional.u16(68)?;
    let characteristics = img.header.u16(22)?;
    let dirs = DIRECTORY_NAMES
        .iter()
        .enumerate()
        .filter_map(|(index, name)| {
            let (address, size) = img.directory(index)?;
            let offset = if index == 4 {
                file.get(address as usize, size as usize)
                    .map(|_| address as usize)
            } else {
                img.map(address)
                    .filter(|(_, r)| r.len() >= size as usize)
                    .map(|(p, _)| p)
            };
            Some(PeDirectory {
                index,
                name: (*name).into(),
                address,
                size,
                offset,
            })
        })
        .collect::<Vec<_>>();
    let present = |i: usize, len: u32| {
        dirs.iter()
            .any(|d| d.index == i && d.size >= len && d.offset.is_some())
    };
    let (imports, import_limit) = img.imports();
    let (exports, export_limit) = img.exports().unwrap_or_default();
    let (debug, debug_limit) = img.debug_records();
    let (clr, clr_limit) = img
        .clr()
        .map_or((None, false), |(c, limit)| (Some(c), limit));
    Some(PeMetadata {
        section_headers: img.section_headers(),
        debug,
        tls: img.tls(),
        clr,
        image_base: img.base,
        size_of_image: img.optional.u32(56)?,
        timestamp: h.u32(8)?,
        characteristics,
        subsystem,
        subsystem_name: match subsystem {
            1 => "Native",
            2 => "Windows GUI",
            3 => "Windows console",
            5 => "OS/2 console",
            7 => "POSIX console",
            8 => "Native Windows",
            9 => "Windows CE GUI",
            10 => "EFI application",
            11 => "EFI boot service driver",
            12 => "EFI runtime driver",
            13 => "EFI ROM",
            14 => "Xbox",
            16 => "Windows boot application",
            _ => "Unknown",
        }
        .into(),
        dll_characteristics: img.optional.u16(70)?,
        is_dll: characteristics & 0x2000 != 0,
        has_clr: present(14, 72),
        has_security_directory: present(4, 8),
        export_base: img
            .directory(0)
            .filter(|(_, n)| *n >= 40)
            .and_then(|(rva, _)| img.region(rva)?.u32(16)),
        directories: dirs,
        imports,
        exports,
        overlay: img.overlay(),
        limits_reached: img.count > MAX_SECTIONS
            || import_limit
            || export_limit
            || debug_limit
            || clr_limit,
    })
}

fn ne(v: View<'_>, h: View<'_>) -> FileInfo {
    let mut info = FileInfo::new("NE");
    info.architecture = Some("x86".into());
    info.bitness = Some(16);
    let Some(header) = h.get(0, 64) else {
        return info;
    };
    let align = match header.u16(0x32).unwrap() {
        0 => 9,
        n if n <= 31 => n,
        _ => return info,
    };
    let cs = usize::from(header.u16(0x16).unwrap());
    let ip = usize::from(header.u16(0x14).unwrap());
    let Some(table) = h.at(usize::from(header.u16(0x22).unwrap())) else {
        return info;
    };
    for (idx, row) in table
        .rows(8, usize::from(header.u16(0x1c).unwrap()).min(MAX_SECTIONS))
        .enumerate()
    {
        let off = u64::from(row.u16(0).unwrap()) << align;
        let len = match row.u16(2).unwrap() {
            _ if off == 0 => 0,
            0 => 65536,
            n => u64::from(n),
        };
        let kind = if row.u16(4).unwrap() & 1 == 0 {
            "CODE"
        } else {
            "DATA"
        };
        let addr = ((idx + 1) as u64) << 16;
        info.section(v.bytes, format!("{kind}{}", idx + 1), off, len, addr);
        if idx + 1 == cs {
            let s = &info.sections[idx];
            info.entry_address = Some(addr + ip as u64);
            info.entry_offset = (ip < s.size).then(|| s.offset + ip);
        }
    }
    if let (Some(modules), Some(names)) = (
        h.at(usize::from(header.u16(0x28).unwrap())),
        h.at(usize::from(header.u16(0x2a).unwrap())),
    ) {
        let mut libs = Libraries::default();
        for row in modules.rows(2, usize::from(header.u16(0x1e).unwrap()).min(MAX_LIBS)) {
            let Some(name) = names.at(usize::from(row.u16(0).unwrap())) else {
                continue;
            };
            if let Some(&size) = name.bytes.first() {
                libs.push(name.get(1, size.into()).map(|r| text(r.bytes)), true);
            }
        }
        info.imports = libs.names;
    }
    info
}

fn linear(v: View<'_>, h: View<'_>, lx: bool) -> FileInfo {
    let mut info = FileInfo::new(if lx { "LX" } else { "LE" });
    info.architecture = Some("x86".into());
    info.bitness = Some(32);
    let Some(hdr) = h.get(0, 0x88) else {
        return info;
    };
    let object = hdr.u32(0x18).unwrap() as usize;
    let ip = hdr.u32(0x1c).unwrap();
    let page_size = hdr.u32(0x28).unwrap();
    let shift = hdr.u32(0x2c).unwrap();
    let pages = hdr.u32(0x14).unwrap();
    let data_start = u64::from(hdr.u32(0x80).unwrap());
    let Some(objects) = h.at(hdr.u32(0x40).unwrap() as usize) else {
        return info;
    };
    let Some(map) = h.at(hdr.u32(0x48).unwrap() as usize) else {
        return info;
    };
    if page_size == 0 || (lx && shift >= 32) {
        return info;
    }
    let page_at = |index: u32| -> Option<(u64, u64)> {
        if index == 0 || index > pages {
            return None;
        }
        let stride = if lx { 8 } else { 4 };
        let row = map.get(((index - 1) as usize).checked_mul(stride)?, stride)?;
        if lx {
            if row.u16(6)? != 0 {
                return None;
            }
            let offset = data_start.checked_add(u64::from(row.u32(0)?) << shift)?;
            let len = row.u16(4)?;
            Some((
                offset,
                if len == 0 {
                    page_size.into()
                } else {
                    len.into()
                },
            ))
        } else {
            if row.bytes[3] != 0 {
                return None;
            }
            let n = u32::from_be_bytes([0, row.bytes[0], row.bytes[1], row.bytes[2]]);
            if n == 0 || n > pages {
                return None;
            }
            let offset = data_start.checked_add(u64::from(n - 1) * u64::from(page_size))?;
            let len = if n == pages && shift != 0 {
                shift
            } else {
                page_size
            };
            Some((offset, len.into()))
        }
    };
    // Report the contiguous file-backed prefix of each object. Iterated and
    // zero-filled pages are not direct on-disk bytes.
    let mut page_budget = 65536usize;
    for (idx, row) in objects
        .rows(24, (hdr.u32(0x44).unwrap() as usize).min(MAX_SECTIONS))
        .enumerate()
    {
        let base = u64::from(row.u32(4).unwrap());
        let start = row.u32(12).unwrap();
        let count = row.u32(16).unwrap();
        let offset = page_at(start).map(|p| p.0).unwrap_or(0);
        let mut size = 0u64;
        for i in 0..(count as usize).min(page_budget) {
            page_budget -= 1;
            let Some((p, len)) = start.checked_add(i as u32).and_then(page_at) else {
                break;
            };
            if Some(p) != offset.checked_add(size) {
                break;
            }
            size += len;
        }
        info.section(
            v.bytes,
            format!("Object {}", idx + 1),
            offset,
            size.min(u64::from(row.u32(0).unwrap())),
            base,
        );
        if object == idx + 1 {
            info.entry_address = base.checked_add(u64::from(ip));
            if ip / page_size < count
                && let Some((p, len)) = start.checked_add(ip / page_size).and_then(page_at)
            {
                let delta = u64::from(ip % page_size);
                if delta < len {
                    info.entry_offset = p
                        .checked_add(delta)
                        .and_then(|off| usize::try_from(off).ok())
                        .filter(|&p| p < v.len());
                }
            }
        }
    }
    info
}
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PeSectionHeader {
    pub name: String,
    pub rva: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
    pub executable: bool,
    pub readable: bool,
    pub writable: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PeDebugRecord {
    pub kind: u32,
    pub timestamp: u32,
    pub size: u32,
    pub offset: Option<usize>,
    /// Basename only. A complete build path may expose personal information.
    pub pdb_name: Option<String>,
    pub pdb_age: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PeTls {
    pub initialized_size: u64,
    pub zero_fill: u32,
    pub characteristics: u32,
    pub has_callback_table: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct ClrStream {
    pub name: String,
    pub offset: usize,
    pub size: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct ClrMetadata {
    pub runtime_major: u16,
    pub runtime_minor: u16,
    pub flags: u32,
    pub version: String,
    pub streams: Vec<ClrStream>,
}

impl Image<'_> {
    fn section_headers(&self) -> Vec<PeSectionHeader> {
        self.table
            .rows(40, self.count.min(MAX_SECTIONS))
            .map(|row| {
                let flags = row.u32(36).unwrap();
                PeSectionHeader {
                    name: row.fixed(0, 8),
                    rva: row.u32(12).unwrap(),
                    virtual_size: row.u32(8).unwrap(),
                    raw_offset: row.u32(20).unwrap(),
                    raw_size: row.u32(16).unwrap(),
                    characteristics: flags,
                    executable: flags & 0x20000000 != 0,
                    readable: flags & 0x40000000 != 0,
                    writable: flags & 0x80000000 != 0,
                }
            })
            .collect()
    }

    fn debug_records(&self) -> (Vec<PeDebugRecord>, bool) {
        let mut records = Vec::new();
        let Some((rva, size)) = self.directory(6) else {
            return (records, false);
        };
        let Some(table) = self.region(rva) else {
            return (records, false);
        };
        let count = (size as usize).min(table.len()) / 28;
        for row in table.rows(28, count.min(512)) {
            let kind = row.u32(12).unwrap();
            let size = row.u32(16).unwrap();
            let raw = row.u32(24).unwrap() as usize;
            let block = if raw > 0 {
                self.file.get(raw, size as usize).map(|v| (raw, v))
            } else {
                row.u32(20)
                    .and_then(|rva| self.map(rva))
                    .and_then(|(off, v)| Some((off, v.get(0, size as usize)?)))
            };
            let mut debug = PeDebugRecord {
                kind,
                timestamp: row.u32(4).unwrap(),
                size,
                offset: block.map(|p| p.0),
                ..Default::default()
            };
            if kind == 2
                && let Some((_, record)) = block
            {
                let name_at = match record.bytes.get(..4) {
                    Some(b"RSDS") => Some(24),
                    Some(b"NB10") => Some(16),
                    _ => None,
                };
                if let Some(at) = name_at {
                    debug.pdb_age = record.u32(at - 4);
                    debug.pdb_name = record.string(at).and_then(|s| {
                        s.rsplit(['\\', '/'])
                            .next()
                            .filter(|n| !n.is_empty())
                            .map(str::to_owned)
                    });
                }
            }
            records.push(debug);
        }
        (records, count > 512)
    }

    fn tls(&self) -> Option<PeTls> {
        let (rva, size) = self.directory(9)?;
        let word = if self.wide { 8 } else { 4 };
        if (size as usize) < word * 4 + 8 {
            return None;
        }
        let tls = self.region(rva)?.get(0, word * 4 + 8)?;
        Some(PeTls {
            initialized_size: tls
                .word(word, self.wide)?
                .checked_sub(tls.word(0, self.wide)?)?,
            zero_fill: tls.u32(word * 4)?,
            characteristics: tls.u32(word * 4 + 4)?,
            has_callback_table: tls.word(word * 3, self.wide)? != 0,
        })
    }

    // ECMA-335 II.24.2: metadata root, aligned version string, stream headers.
    fn clr(&self) -> Option<(ClrMetadata, bool)> {
        let (rva, size) = self.directory(14)?;
        if size < 72 {
            return None;
        }
        let cli = self.region(rva)?.get(0, 72)?;
        if cli.u32(0)? < 72 {
            return None;
        }
        let (root_offset, bytes) = self.map(cli.u32(8)?)?;
        let root = bytes.get(0, cli.u32(12)? as usize)?;
        if !root.bytes.starts_with(b"BSJB") {
            return None;
        }
        let n = root.u32(12)? as usize;
        if n > 4096 {
            return None;
        }
        let version = root.fixed(16, n);
        let mut pos = 16 + ((n + 3) & !3);
        let count = usize::from(root.u16(pos + 2)?);
        pos += 4;
        let mut streams = Vec::new();
        for _ in 0..count.min(64) {
            let Some(row) = root.at(pos) else { break };
            let Some(prefix) = row.at(8) else { break };
            let Some(len) = prefix.bytes.iter().take(32).position(|&b| b == 0) else {
                break;
            };
            let offset = row.u32(0)? as usize;
            let size = row.u32(4)? as usize;
            if root.get(offset, size).is_some() && len > 0 {
                streams.push(ClrStream {
                    name: prefix.fixed(0, len),
                    offset: root_offset + offset,
                    size,
                });
            }
            pos += 8 + ((len + 4) & !3);
        }
        Some((
            ClrMetadata {
                runtime_major: cli.u16(4)?,
                runtime_minor: cli.u16(6)?,
                flags: cli.u32(16)?,
                version,
                streams,
            },
            count > 64,
        ))
    }
}
