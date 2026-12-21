//! Static candidate discovery, ported from XExtractor 3ea2bd1c (67-149,
//! 202-376 and 433-484). No candidate is loaded or executed. The marker
//! walk is one overlapping pass; a shallow pass skips only nested hits of
//! the same signature, never unaligned offsets or unrelated formats.
use super::{Kind::*, *};
use aho_corasick::AhoCorasick;
use std::sync::OnceLock;

#[path = "extent.rs"]
mod extent;
#[path = "parts.rs"]
mod parts;

const MAX_ROWS: usize = 4096;
const MAX_CHECKS: usize = 131072;
const MAX_RANGE: usize = 64 << 20;
const MAX_WORK: usize = 256 << 20;
const PATTERNS: &[(Kind, &[u8], usize)] = &[
    (Pe, b"MZ", 0),
    (Elf, b"\x7fELF", 0),
    (Seven, b"7z\xbc\xaf\x27\x1c", 0),
    (Zip, b"PK\x03\x04", 0),
    (Rar, b"Rar!\x1a\x07", 0),
    (Gzip, b"\x1f\x8b\x08", 0),
    (Zlib, b"\x78\x5e", 0),
    (Zlib, b"\x78\x9c", 0),
    (Zlib, b"\x78\xda", 0),
    (Dex, b"dex\n", 0),
    (Pdf, b"%PDF", 0),
    (Png, b"\x89PNG\r\n\x1a\n", 0),
    (Jpeg, b"\xff\xd8\xff", 0),
    (Cab, b"MSCF", 0),
    (Icon, b"\0\0\x01\0", 0),
    (Icon, b"\0\0\x02\0", 0),
    (Mach, b"\xfe\xed\xfa\xce", 0),
    (Mach, b"\xce\xfa\xed\xfe", 0),
    (Mach, b"\xfe\xed\xfa\xcf", 0),
    (Mach, b"\xcf\xfa\xed\xfe", 0),
    (Fat, b"\xca\xfe\xba\xbe", 0),
    (Fat, b"\xbe\xba\xfe\xca", 0),
    (Fat, b"\xca\xfe\xba\xbf", 0),
    (Fat, b"\xbf\xba\xfe\xca", 0),
    (Bmp, b"BM", 0),
    (Gif, b"GIF8", 0),
    (Tiff, b"MM\0*", 0),
    (Tiff, b"II*\0", 0),
    (Mp3, b"ID3", 0),
    (Mp4, b"ftyp", 4),
    (Riff, b"RIFF", 0),
    (Ne, b"MZ", 0),
    (Le, b"MZ", 0),
    (Amiga, b"\x00\x00\x03\xf3", 0),
    (Amiga, b"\x00\x00\x03\xe7", 0),
    (Java, b"\xca\xfe\xba\xbe", 0),
    (Djvu, b"AT&TFORM", 0),
    (Djvu, b"SDJVFORM", 0),
    (Szdd, b"SZDD\x88\xf0\x27\x33", 0),
    (Lha, b"-lh", 2),
    (Lha, b"-lz", 2),
    (Lha, b"-pm", 2),
    (Bzip, b"\x31\x41\x59\x26\x53\x59", 4),
    (Bzip, b"\x17\x72\x45\x38\x50\x90\0\0\0\0", 4),
];

#[derive(Default)]
struct Location {
    image_base: u64,
    header: usize,
    sections: Vec<(usize, usize, u64, String)>,
    pe: bool,
    wide: bool,
    unmapped: bool,
}

impl Location {
    fn new(data: &[u8], label: &str) -> Self {
        if matches!(label, "PE32" | "PE64")
            && let Some(map) = extent::Pe::read(data)
        {
            return Self {
                image_base: map.base,
                header: map.header,
                sections: map.sections,
                pe: true,
                wide: map.base.saturating_add(map.image as u64) > u32::MAX as u64,
                unmapped: false,
            };
        }
        Self {
            unmapped: matches!(
                label,
                "PDF" | "ZIP" | "APK" | "APKS" | "JAR" | "tar" | "TAR"
            ),
            ..Self::default()
        }
    }
    fn describe(&self, at: usize) -> (String, String) {
        let w = if self.wide { 16 } else { 8 };
        if self.pe {
            if let Some((start, _, address, name)) = self
                .sections
                .iter()
                .rev()
                .find(|&&(start, size, _, _)| at >= start && at - start < size)
            {
                let v = address.saturating_add((at - start) as u64);
                return (format!("{v:0w$x}"), name.clone());
            }
            if at >= self.header {
                return (String::new(), "Overlay".into());
            }
            let v = self.image_base.saturating_add(at as u64);
            return (format!("{v:0w$x}"), "Header".into());
        }
        if self.unmapped {
            return (String::new(), "Data".into());
        }
        (format!("{at:08x}"), "Data".into())
    }
    fn row(
        &self,
        at: usize,
        size: usize,
        kind: &str,
        info: String,
        stream: Option<(&str, String)>,
    ) -> TableRow {
        let (address, region) = self.describe(at);
        let mut cells = vec![
            String::new(),
            format!("{at:08x}"),
            address,
            region,
            format!("{size:x}"),
            stream.as_ref().map_or("Store", |e| e.0).into(),
            kind.into(),
            info,
        ];
        if let Some((_, name)) = stream {
            cells.push(name);
        }
        TableRow {
            offset: Some(at),
            size,
            cells,
        }
    }
}

pub(super) fn run(data: &[u8], settings: Settings, label: &str) -> Result<Vec<TableRow>, String> {
    if settings.mode == 1 && !can_format(label) {
        return Err("Mode is not available for this file type".into());
    }
    let location = Location::new(data, label);
    let mut rows = if settings.structured(label) {
        parts::format(data, settings, label, &location)?
    } else {
        raw(data, settings, &location)?
    };
    for (i, row) in rows.iter_mut().enumerate() {
        row.cells[0] = i.to_string();
    }
    Ok(rows)
}

fn raw(data: &[u8], settings: Settings, location: &Location) -> Result<Vec<TableRow>, String> {
    static ALL: OnceLock<AhoCorasick> = OnceLock::new();
    let ac = ALL.get_or_init(|| {
        AhoCorasick::new(PATTERNS.iter().map(|p| p.1)).expect("fixed extractor markers")
    });
    let mut skip = [0; PATTERNS.len()];
    let mut rows = Vec::new();
    let mut left = MAX_WORK;
    let mut checked = 0;
    for hit in ac.find_overlapping_iter(data) {
        let index = hit.pattern().as_usize();
        let (kind, _, adjust) = PATTERNS[index];
        if !settings.enabled(kind) || hit.start() < skip[index] {
            continue;
        }
        let Some(at) = hit.start().checked_sub(adjust) else {
            continue;
        };
        checked += 1;
        if checked > MAX_CHECKS || rows.len() >= MAX_ROWS || left == 0 {
            return Err(
                "Extractor limit reached. Select fewer formats or turn off Deep scan.".into(),
            );
        }
        let tail = &data[at..];
        let probe = &tail[..tail.len().min(MAX_RANGE).min(left)];
        let Some((mut size, mut name, mut info)) = extent::candidate(kind, probe, &mut left) else {
            continue;
        };
        // getFileTypes() prioritizes a PDF header in the first 1024 bytes of
        // each candidate. The original viewer then sizes it through %%EOF.
        if !matches!(kind, Pe | Elf | Mach | Fat | Dex | Java | Zip | Pdf)
            && let Some(start) = memchr::memmem::find(&probe[..probe.len().min(1024)], b"%PDF-")
            && let Some((n, v)) = extent::pdf(&probe[start..], &mut left)
        {
            size = start + n;
            name = "PDF".into();
            info = v;
        }
        if size == 0 || size > probe.len() {
            continue;
        }
        // Zlib has no stand-alone XFormats entry in the pinned build:
        // same Binary tail as the Qt table; strictly non-exportable.
        if name == "Binary" && size != tail.len() {
            continue;
        }
        if !settings.deep || kind == Lha {
            skip[index] = at.saturating_add(size);
        }
        rows.push(location.row(at, size, &name, info, None));
    }
    rows.sort_by_key(|r| r.offset);
    Ok(rows)
}

fn get<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..)?.get(..N)?.try_into().ok()
}
fn u16le(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(get(b, at)?) as usize)
}
fn u32le(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(get(b, at)?) as usize)
}
fn u32be(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes(get(b, at)?) as usize)
}
fn uint(b: &[u8], at: usize, big: bool, wide: bool) -> Option<usize> {
    if wide {
        let a = get::<8>(b, at)?;
        usize::try_from(if big {
            u64::from_be_bytes(a)
        } else {
            u64::from_le_bytes(a)
        })
        .ok()
    } else if big {
        u32be(b, at)
    } else {
        u32le(b, at)
    }
}

fn native(bytes: &[u8], fallback: &str) -> (String, String) {
    // Also use the map-type fingerprint for DEX resources inside a container.
    if bytes.starts_with(b"dex\n") {
        let mut budget = bytes.len();
        if let Some((_, name, info)) = extent::candidate(Dex, bytes, &mut budget) {
            return (name, info);
        }
    }
    let descriptor = formats::inspect(bytes);
    let m = formats::native_info(bytes, Path::new("range.bin"), &descriptor);
    let label = m.get("File type").map_or(fallback, String::as_str);
    if matches!(label, "Text" | "Unicode" | "UTF8" | "Binary") && !fallback.is_empty() {
        return (fallback.into(), fallback.into());
    }
    (
        label.into(),
        m.get("String")
            .cloned()
            .unwrap_or_else(|| label.to_string()),
    )
}
