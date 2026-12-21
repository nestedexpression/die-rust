//! Native, read-only identification and on-disk layout. No data from a
//! scanned file is executed. All geometry is bounded by the supplied slice.
//!
//! The names here select DiE's db/<format> trees, not OS file extensions.
//! Section addresses are virtual addresses, while offsets and sizes describe
//! actual bytes available on disk. A virtual-only section has zero file size.

use serde::Serialize;

mod display;
pub use display::native_info;
mod elf;
mod mach;
mod misc;
pub use misc::content_hint;
mod pe;
pub use pe::{
    ClrMetadata, ClrStream, PeDebugRecord, PeDirectory, PeExport, PeImport, PeImportSymbol,
    PeMetadata, PeRange, PeSectionHeader, PeTls, pe_metadata,
};
#[cfg(test)]
mod tests;

const MAX_SECTIONS: usize = 8192;
const MAX_LIBS: usize = 4096;
const MAX_STRING: usize = 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FileInfo {
    pub format: String,
    pub architecture: Option<String>,
    pub bitness: Option<u8>,
    pub entry_offset: Option<usize>,
    pub entry_address: Option<u64>,
    pub sections: Vec<Section>,
    /// Imported shared libraries in file order. No dependency is loaded.
    pub imports: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Section {
    pub name: String,
    pub offset: usize,
    pub size: usize,
    pub address: u64,
}

impl FileInfo {
    fn new(format: &str) -> Self {
        Self {
            format: format.into(),
            ..Self::default()
        }
    }

    /// Translate a mapped address into an on-disk byte, not zero-filled RAM.
    pub fn address_to_offset(&self, address: u64) -> Option<usize> {
        self.sections.iter().find_map(|s| {
            let delta = usize::try_from(address.checked_sub(s.address)?).ok()?;
            (delta < s.size)
                .then(|| s.offset.checked_add(delta))
                .flatten()
        })
    }

    /// Map an on-disk byte in a section to its virtual address.
    pub fn offset_to_address(&self, offset: usize) -> Option<u64> {
        self.sections.iter().find_map(|s| {
            let delta = offset.checked_sub(s.offset)?;
            (delta < s.size)
                .then(|| s.address.checked_add(delta as u64))
                .flatten()
        })
    }

    fn section(&mut self, data: &[u8], name: String, offset: u64, size: u64, address: u64) {
        if self.sections.len() >= MAX_SECTIONS {
            return;
        }
        // Keep section ordering even when a file is truncated or contains BSS.
        let offset = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let size = usize::try_from(size)
            .unwrap_or(usize::MAX)
            .min(data.len() - offset);
        self.sections.push(Section {
            name,
            offset,
            size,
            address,
        });
    }
}

/// Enough to cover the longest fixed-offset recognition probe, including
/// the complete 16-bit MSA size range, both ISO signatures and text sample.
/// A prefix alone is *not* sufficient for a format with variable offsets.
pub const INFO_PREFIX: usize = 128 * 1024;

/// True only for flat data whose native --info and entropy region layout
/// are fixed by the header. Defer ambiguous, truncated, executable and
/// container candidates to the existing full-input inspector. In particular
/// a JPEG's end marker, GIF trailer or ICO bitmap may be far past the prefix.
pub fn flat_info_prefix(bytes: &[u8]) -> bool {
    if bytes.len() < INFO_PREFIX {
        return false;
    }
    if matches!(bytes.get(..2), Some(b"MZ" | b"ZM" | b"PK" | b"\xff\xd8"))
        || matches!(
            bytes.get(..4),
            Some(
                b"\x7fELF"
                    | b"\xfe\xed\xfa\xce"
                    | b"\xfe\xed\xfa\xcf"
                    | b"\xce\xfa\xed\xfe"
                    | b"\xcf\xfa\xed\xfe"
                    | b"\xca\xfe\xba\xbe"
                    | b"\xbe\xba\xfe\xca"
                    | b"\xca\xfe\xba\xbf"
                    | b"\xbf\xba\xfe\xca"
                    | b"\x89PNG"
                    | b"dex\n"
                    | b"\0\0\x01\0"
                    | b"\0\0\x02\0"
            )
        )
    {
        return false;
    }
    content_hint(bytes).is_none() && inspect(bytes).format == "Binary"
}

/// Identify one file without consulting its path or trusting file extensions.
pub fn inspect(data: &[u8]) -> FileInfo {
    let v = View::le(data);
    match data.get(..4) {
        Some(b"\x7fELF") if matches!(data.get(4), Some(1 | 2)) => return elf::read(v),
        Some(
            b"\xfe\xed\xfa\xce" | b"\xfe\xed\xfa\xcf" | b"\xce\xfa\xed\xfe" | b"\xcf\xfa\xed\xfe",
        ) => return mach::read(v),
        Some(
            b"\xca\xfe\xba\xbe" | b"\xbe\xba\xfe\xca" | b"\xca\xfe\xba\xbf" | b"\xbf\xba\xfe\xca",
        ) => return mach::fat(v),
        _ => {}
    }
    if data.starts_with(b"MZ") || data.starts_with(b"ZM") {
        return pe::dos(v);
    }
    misc::read(v)
}

/// A DOS .COM image is a headerless byte stream. Limit the extension hint
/// to the conventional single-segment size and never replace stronger magic.
pub fn inspect_path(data: &[u8], path: &std::path::Path) -> FileInfo {
    let mut info = inspect(data);
    if info.format == "Binary"
        && data.len() <= 0xff00
        && path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("com"))
    {
        info.format = "COM".into();
        info.architecture = Some("x86".into());
        info.bitness = Some(16);
        info.entry_address = Some(0x100);
        info.entry_offset = (!data.is_empty()).then_some(0);
        info.section(data, "Load module".into(), 0, data.len() as u64, 0x100);
    }
    info
}

/// A view into a bounded file region. Header parsers operate on nested
/// subviews, so file-supplied offsets are checked before adding field offsets.
#[derive(Clone, Copy)]
struct View<'a> {
    bytes: &'a [u8],
    be: bool,
}

impl<'a> View<'a> {
    fn le(bytes: &'a [u8]) -> Self {
        Self { bytes, be: false }
    }
    fn len(self) -> usize {
        self.bytes.len()
    }
    fn at(self, offset: usize) -> Option<Self> {
        Some(Self {
            bytes: self.bytes.get(offset..)?,
            ..self
        })
    }
    fn get(self, offset: usize, size: usize) -> Option<Self> {
        Some(Self {
            bytes: self.bytes.get(offset..)?.get(..size)?,
            ..self
        })
    }
    fn block(self, offset: u64, size: u64) -> Option<Self> {
        self.get(usize::try_from(offset).ok()?, usize::try_from(size).ok()?)
    }
    fn arr<const N: usize>(self, start: usize) -> Option<[u8; N]> {
        self.bytes.get(start..)?.get(..N)?.try_into().ok()
    }
    fn u16(self, pos: usize) -> Option<u16> {
        let v = self.arr(pos)?;
        Some(if self.be {
            u16::from_be_bytes(v)
        } else {
            u16::from_le_bytes(v)
        })
    }
    fn u32(self, pos: usize) -> Option<u32> {
        let v = self.arr(pos)?;
        Some(if self.be {
            u32::from_be_bytes(v)
        } else {
            u32::from_le_bytes(v)
        })
    }
    fn u64(self, pos: usize) -> Option<u64> {
        let v = self.arr(pos)?;
        Some(if self.be {
            u64::from_be_bytes(v)
        } else {
            u64::from_le_bytes(v)
        })
    }
    fn word(self, pos: usize, wide: bool) -> Option<u64> {
        if wide {
            self.u64(pos)
        } else {
            self.u32(pos).map(u64::from)
        }
    }
    fn fixed(self, pos: usize, size: usize) -> String {
        let raw = self.get(pos, size).map(|v| v.bytes).unwrap_or_default();
        text(raw.split(|&b| b == 0).next().unwrap_or_default())
    }
    fn string(self, pos: usize) -> Option<String> {
        let s = self.bytes.get(pos..)?;
        let end = s.iter().take(MAX_STRING).position(|&b| b == 0)?;
        (end > 0).then(|| text(&s[..end]))
    }
    fn rows(self, width: usize, count: usize) -> impl Iterator<Item = Self> {
        self.bytes
            .chunks_exact(width.max(1))
            .take(count)
            .map(move |bytes| Self { bytes, ..self })
    }
}

fn text(raw: &[u8]) -> String {
    // Embedded terminal/control characters are data, not UI commands.
    String::from_utf8_lossy(raw)
        .chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// Preserve library declaration order without a quadratic uniqueness check.
#[derive(Default)]
struct Libraries {
    seen: std::collections::BTreeSet<String>,
    names: Vec<String>,
}
impl Libraries {
    fn push(&mut self, name: Option<String>, insensitive: bool) {
        if self.names.len() >= MAX_LIBS {
            return;
        }
        if let Some(name) = name {
            let key = if insensitive {
                name.to_ascii_lowercase()
            } else {
                name.clone()
            };
            if !name.is_empty() && self.seen.insert(key) {
                self.names.push(name);
            }
        }
    }
}
