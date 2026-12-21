//! Display memory maps for the read-only disassembly view. An address is
//! optional: the physical bytes of an unlinked ELF object or PE overlay
//! still have selectable offsets. A decoder cannot read across a range end.
use super::*;

// Order and spelling from XFormats::setDisasmModeComboBox in the 4.1 release.
// The duplicate MOS65XX entry is present in the stock Windows drop-down.
pub(super) const MODES: &[(&str, &str)] = &[
    ("8086", "8086 mode"),
    ("X86_32", "x86 32-bit mode"),
    ("X86_64", "x86 64-bit mode"),
    ("ARM_LE", "ARM"),
    ("ARM_BE", "ARM, big endian"),
    ("AARCH64_LE", "AArch64"),
    ("AARCH64_BE", "AArch64, big endian"),
    ("CORTEXM", "CORTEXM"),
    ("THUMB_LE", "THUMB"),
    ("THUMB_BE", "THUMB BE"),
    ("MIPS_LE", "MIPS"),
    ("MIPS_BE", "MIPS BE"),
    ("MIPS64_LE", "MIPS64"),
    ("MIPS64_BE", "MIPS64 BE"),
    ("PPC_LE", "PPC"),
    ("PPC_BE", "PPC BE"),
    ("PPC64_LE", "PPC64"),
    ("PPC64_BE", "PPC64 BE"),
    ("SPARC", "Sparc"),
    ("S390X", "S390X"),
    ("XCORE", "XCORE"),
    ("M68K", "M68K"),
    ("M68K00", "M68K00"),
    ("M68K10", "M68K10"),
    ("M68K20", "M68K20"),
    ("M68K30", "M68K30"),
    ("M68K40", "M68K40"),
    ("M68K60", "M68K60"),
    ("TMS320C64X", "TMS320C64X"),
    ("M6800", "M6800"),
    ("M6801", "M6801"),
    ("M6805", "M6805"),
    ("M6808", "M6808"),
    ("M6809", "M6809"),
    ("M6811", "M6811"),
    ("CPU12", "CPU12"),
    ("HD6301", "HD6301"),
    ("HD6309", "HD6309"),
    ("HCS08", "HCS08"),
    ("EVM", "EVM"),
    ("MOS65XX", "MOS65XX"),
    ("RISKV32", "RISKV32"),
    ("RISKV64", "RISKV64"),
    ("RISKVC", "RISKVC"),
    ("MOS65XX", "MOS65XX"),
    ("WASM", "WASM"),
];
pub(super) fn label(key: &str) -> &str {
    MODES
        .iter()
        .find(|(k, _)| *k == key)
        .map(|p| p.1)
        .unwrap_or(if key == "SPARCV9" { "Sparc V9" } else { key })
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ViewType {
    File,
    Dos,
    Binary,
}
#[derive(Clone, Debug)]
pub(super) struct Segment {
    pub start: u64,
    pub end: u64,
    pub address: Option<u64>,
    pub name: String,
}
impl Segment {
    pub fn address(&self, off: u64) -> Option<u64> {
        if off >= self.end {
            return None;
        }
        self.address?.checked_add(off.checked_sub(self.start)?)
    }
}
#[derive(Clone, Debug)]
pub(super) struct Layout {
    pub segments: Vec<Segment>,
    pub len: u64,
    pub entry: u64,
    pub mode: Option<&'static str>,
    pub wide: bool,
    pub kind: ViewType,
    pub title: String,
}
impl Layout {
    pub fn segment(&self, off: u64) -> Option<&Segment> {
        self.segments
            .get(self.segments.partition_point(|s| s.end <= off))
            .filter(|s| off >= s.start)
    }
    pub fn address(&self, off: u64) -> Option<u64> {
        self.segment(off)?.address(off)
    }
    pub fn offset(&self, address: u64) -> Option<u64> {
        self.segments.iter().find_map(|s| {
            let delta = address.checked_sub(s.address?)?;
            (delta < s.end - s.start).then(|| s.start + delta)
        })
    }
    /// Keep a strict non-overlapping partition of the bytes actually present.
    /// Ignore aliases/BSS, never materialize absent virtual data.
    fn normalize(len: u64, mut input: Vec<Segment>) -> Vec<Segment> {
        input.sort_by_key(|s| s.start);
        let mut next = 0;
        let mut out = Vec::new();
        for mut s in input {
            s.end = s.end.min(len);
            if s.start >= s.end || s.end <= next {
                continue;
            }
            if s.start > next {
                out.push(Segment {
                    start: next,
                    end: s.start,
                    address: None,
                    name: "Data".into(),
                });
            }
            if s.start < next {
                s.address = s.address(next);
                s.start = next;
            }
            next = s.end;
            out.push(s);
        }
        if next < len {
            out.push(Segment {
                start: next,
                end: len,
                address: None,
                name: if next == 0 { "Data" } else { "Overlay" }.into(),
            });
        }
        out
    }
    pub fn read(r: &Report, kind: ViewType) -> Result<Self, String> {
        let len = r.stamp.len;
        let hdr = checked_bytes(r, 0, 4096)?;
        let fmt = &r.value["format"];
        let file_type = fmt["format"].as_str().unwrap_or("");
        let mut entry = fmt["entry_offset"]
            .as_u64()
            .filter(|&n| n < len)
            .unwrap_or(0);
        let mut title = r.selector_label().to_owned();
        let mut mode = native_mode(r);
        let mut segments = Vec::<Segment>::new();
        let mut effective = kind;
        let mut initial = fmt["entry_address"].as_u64();
        if kind == ViewType::Binary {
            title = "Binary".into();
            entry = 0;
            mode = None;
            initial = Some(0);
            segments.push(Segment {
                start: 0,
                end: len,
                address: Some(0),
                name: "Data".into(),
            });
        } else if kind == ViewType::Dos || file_type == "MSDOS" || r.raw_label == "MSDOS" {
            title = "MSDOS".into();
            mode = Some("8086");
            let paras = number(&hdr, 8, 2, false).unwrap_or(0) * 16;
            let ip = number(&hdr, 20, 2, false).unwrap_or(0);
            let cs = number(&hdr, 22, 2, false).unwrap_or(0) as i16 as i64;
            let load = paras.min(len);
            let start = (load as i64 + cs * 16 + ip as i64).max(0) as u64;
            entry = if start < len { start } else { 0 };
            initial = Some(0x10000000 + entry.saturating_sub(load));
            segments.push(Segment {
                start: 0,
                end: load,
                address: None,
                name: "Header".into(),
            });
            segments.push(Segment {
                start: load,
                end: len,
                address: Some(0x10000000),
                name: "Data".into(),
            });
        } else if file_type == "PE" || matches!(r.raw_label.as_str(), "PE32" | "PE64") {
            let pe = &r.value["pe_metadata"];
            let nt = number(&hdr, 60, 4, false).unwrap_or(0);
            let optional = nt.saturating_add(24);
            let info = checked_bytes(r, optional, 112)?;
            let fallback = if number(&info, 0, 2, false) == Some(0x20b) {
                number(&info, 24, 8, false)
            } else {
                number(&info, 28, 4, false)
            };
            let base = pe["image_base"].as_u64().or(fallback).unwrap_or(0);
            let headers = number(&info, 60, 4, false).unwrap_or(0);
            let first = items(&fmt["sections"])
                .iter()
                .filter_map(|s| s["offset"].as_u64())
                .filter(|&v| v > 0)
                .min()
                .unwrap_or(len);
            let header_end = if headers == 0 {
                first
            } else {
                headers.min(first)
            };
            segments.push(Segment {
                start: 0,
                end: header_end,
                address: Some(base),
                name: "Header".into(),
            });
            append_sections(&mut segments, fmt, base);
            if initial.is_none() || initial == Some(0) {
                initial = Some(base);
            }
        } else if file_type == "ELF" || hdr.starts_with(b"\x7fELF") {
            // Program headers, not section-table row order, describe an ELF
            // mapping. No PT_LOAD means file-only offsets for this view.
            segments = elf_loads(r, &hdr)?;
        } else if file_type == "COM" || r.raw_label == "COM" {
            title = "COM".into();
            entry = 0;
            mode = Some("8086");
            initial = Some(0x100);
            segments.push(Segment {
                start: 0,
                end: len,
                address: Some(0x100),
                name: "Data".into(),
            });
        } else if !items(&fmt["sections"]).is_empty() && mode.is_some() {
            append_sections(&mut segments, fmt, 0);
        } else {
            effective = ViewType::Binary;
            title = "Binary".into();
            entry = 0;
            mode = None;
            initial = Some(0);
            segments.push(Segment {
                start: 0,
                end: len,
                address: Some(0),
                name: "Data".into(),
            });
        }
        let segments = Self::normalize(len, segments);
        let wide = initial.unwrap_or(0).wrapping_add(len) > u32::MAX as u64
            || segments
                .iter()
                .any(|s| s.address.is_some_and(|a| a > u32::MAX as u64));
        Ok(Self {
            segments,
            len,
            entry,
            mode,
            wide,
            kind: effective,
            title,
        })
    }
}
fn append_sections(out: &mut Vec<Segment>, fmt: &Value, base: u64) {
    for (i, s) in items(&fmt["sections"]).iter().take(8192).enumerate() {
        let (Some(off), Some(size)) = (s["offset"].as_u64(), s["size"].as_u64()) else {
            continue;
        };
        let address = s["address"].as_u64().and_then(|a| {
            if a < base {
                base.checked_add(a)
            } else {
                Some(a)
            }
        });
        out.push(Segment {
            start: off,
            end: off.saturating_add(size),
            address,
            name: format!("Section ({}) [\"{}\"]", i + 1, string(&s["name"])),
        });
    }
}
fn native_mode(r: &Report) -> Option<&'static str> {
    let fmt = &r.value["format"];
    let arch = fmt["architecture"]
        .as_str()
        .unwrap_or_else(|| r.header_field("Architecture", false))
        .to_ascii_lowercase();
    let bits = fmt["bitness"]
        .as_u64()
        .unwrap_or_else(|| match r.header_field("Mode", false) {
            "64-bit" => 64,
            "16-bit" => 16,
            _ => 32,
        });
    let be = r.header_field("Endianness", false) == "BE";
    match arch.as_str() {
        "8086" | "i8086" => Some("8086"),
        "x86" | "i386" | "386" | "i486" | "i586" | "i686" => Some(if bits == 16 {
            "8086"
        } else if bits == 64 {
            "X86_64"
        } else {
            "X86_32"
        }),
        "x86-64" | "amd64" | "x86_64" | "x64" => Some("X86_64"),
        "arm" | "armv7" | "armnt" => Some(if be { "ARM_BE" } else { "ARM_LE" }),
        "thumb" => Some(if be { "THUMB_BE" } else { "THUMB_LE" }),
        "arm64" | "arm64ec" | "arm64x" | "aarch64" => {
            Some(if be { "AARCH64_BE" } else { "AARCH64_LE" })
        }
        "ppc" | "powerpc" => Some(if be { "PPC_BE" } else { "PPC_LE" }),
        "ppc64" | "powerpc64" => Some(if be { "PPC64_BE" } else { "PPC64_LE" }),
        "mips" | "mips64" => Some(match (bits == 64, be) {
            (true, true) => "MIPS64_BE",
            (true, false) => "MIPS64_LE",
            (false, true) => "MIPS_BE",
            _ => "MIPS_LE",
        }),
        "sparc" | "sparc32plus" => Some("SPARC"),
        "sparc64" | "sparcv9" => Some("SPARCV9"),
        "s390" | "s390x" => Some("S390X"),
        "m68k" => Some("M68K"),
        "risc-v" | "risc-v32" | "risc-v64" => Some(if bits == 64 { "RISKV64" } else { "RISKV32" }),
        "wasm" | "webassembly" => Some("WASM"),
        _ => None,
    }
}
fn number(data: &[u8], pos: usize, n: usize, be: bool) -> Option<u64> {
    let bytes = data.get(pos..pos.checked_add(n)?)?;
    let mut result = 0;
    for k in 0..n {
        result = (result << 8) | bytes[if be { k } else { n - k - 1 }] as u64;
    }
    Some(result)
}
fn elf_loads(r: &Report, h: &[u8]) -> Result<Vec<Segment>, String> {
    let wide = h.get(4) == Some(&2);
    let be = h.get(5) == Some(&2);
    let word = if wide { 8 } else { 4 };
    let ph = number(h, 24 + word, word, be).unwrap_or(0);
    let step = number(h, if wide { 54 } else { 42 }, 2, be).unwrap_or(0) as usize;
    let count = number(h, if wide { 56 } else { 44 }, 2, be).unwrap_or(0) as usize;
    if ph == 0 || step < if wide { 56 } else { 32 } || count == 0 {
        return Ok(vec![]);
    }
    if step > 512 || count > 8192 {
        return Err("ELF program header table exceeds the display limit.".into());
    }
    let bytes = checked_bytes(r, ph, step * count)?;
    let mut rows = Vec::new();
    for (i, p) in bytes.chunks_exact(step).enumerate() {
        if number(p, 0, 4, be) != Some(1) {
            continue;
        }
        let start = number(p, word, word, be).unwrap_or(0);
        let address = number(p, 2 * word, word, be);
        let size = number(p, 4 * word, word, be).unwrap_or(0);
        rows.push(Segment {
            start,
            end: start.saturating_add(size),
            address,
            name: format!("LOAD{}", i + 1),
        });
    }
    Ok(rows)
}
