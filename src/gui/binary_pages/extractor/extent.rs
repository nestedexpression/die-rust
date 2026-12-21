//! Recognition and measured byte extents for read-only inspection. Reads are
//! over a bounded slice; no target, library or child process is ever loaded.
use super::*;

pub(super) struct Pe {
    pub(super) base: u64,
    pub(super) header: usize,
    pub(super) image: usize,
    pub(super) sections: Vec<(usize, usize, u64, String)>,
    pub(super) resource: Option<(usize, usize)>,
    end: usize,
    wide: bool,
}
impl Pe {
    pub(super) fn read(b: &[u8]) -> Option<Self> {
        if !b.starts_with(b"MZ") {
            return None;
        }
        let pe = b.get(u32le(b, 0x3c)?..)?;
        if !pe.starts_with(b"PE\0\0") {
            return None;
        }
        let n = u16le(pe, 6)?;
        if n > 96 {
            return None;
        }
        let opt = u16le(pe, 20)?;
        let h = pe.get(24..24 + opt)?;
        let wide = match u16le(h, 0)? {
            0x10b => false,
            0x20b => true,
            _ => return None,
        };
        let base = uint(h, if wide { 24 } else { 28 }, false, wide)? as u64;
        let header = u32le(h, 60)?;
        let image = u32le(h, 56)?;
        if header == 0 || header > b.len() {
            return None;
        }
        let mut end = header;
        let mut sections = Vec::new();
        for row in pe.get(24 + opt..24 + opt + 40 * n)?.chunks_exact(40) {
            let start = u32le(row, 20)?;
            let len = u32le(row, 16)?;
            if len == 0 || start == 0 {
                continue;
            }
            let last = start.checked_add(len)?;
            if last > b.len() {
                return None;
            }
            let va = base.checked_add(u32le(row, 12)? as u64)?;
            let name: String = row
                .iter()
                .take(8)
                .take_while(|&&v| v != 0)
                .map(|&v| char::from(v))
                .collect();
            let title = format!("Section ({}) [\"{}\"]", sections.len() + 1, name);
            sections.push((start, len, va, title));
            end = end.max(last);
        }
        let dirs = if wide { 112 } else { 96 };
        let resource = u32le(h, dirs + 16)
            .zip(u32le(h, dirs + 20))
            .filter(|&(r, n)| r > 0 && n >= 16);
        if let Some((pos, n)) = u32le(h, dirs + 32).zip(u32le(h, dirs + 36))
            && n > 0
            && pos >= end
            && pos.checked_add(n)? <= b.len()
        {
            end = pos + n;
        }
        Some(Self {
            base,
            header,
            image,
            sections,
            resource,
            end,
            wide,
        })
    }
    pub(super) fn pos(&self, rva: usize, len: usize) -> Option<usize> {
        if rva == 0 {
            return None;
        }
        if rva.checked_add(len)? <= self.header {
            return Some(rva);
        }
        let va = self.base.checked_add(rva as u64)?;
        self.sections
            .iter()
            .rev()
            .find_map(|&(at, size, address, _)| {
                let d = usize::try_from(va.checked_sub(address)?).ok()?;
                (d.checked_add(len)? <= size).then(|| at + d)
            })
    }
}
fn elf(b: &[u8]) -> Option<(usize, &'static str)> {
    let wide = match b.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let big = match b.get(5)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let short = |p| {
        let a = get::<2>(b, p)?;
        Some(if big {
            u16::from_be_bytes(a)
        } else {
            u16::from_le_bytes(a)
        } as usize)
    };
    let num = |p| uint(b, p, big, wide);
    let mut end = 0;
    for segment in [true, false] {
        let p = match (wide, segment) {
            (false, true) => 28,
            (false, false) => 32,
            (true, true) => 32,
            (true, false) => 40,
        };
        let idx = match (wide, segment) {
            (false, true) => 42,
            (false, false) => 46,
            (true, true) => 54,
            (true, false) => 58,
        };
        let at = num(p)?;
        let stride = short(idx)?;
        let count = short(idx + 2)?;
        let min = match (wide, segment) {
            (false, true) => 32,
            (false, false) => 40,
            (true, true) => 56,
            (true, false) => 64,
        };
        if stride < min || count == 0 || count > 8192 {
            continue;
        }
        for row in b
            .get(at..)?
            .get(..stride.checked_mul(count)?)?
            .chunks_exact(stride)
        {
            let kind = uint(row, if segment { 0 } else { 4 }, big, false)?;
            if (segment && kind != 1) || (!segment && (kind == 0 || kind == 8)) {
                continue;
            }
            let p = match (wide, segment) {
                (true, true) => 8,
                (true, false) => 24,
                (false, true) => 4,
                (false, false) => 16,
            };
            let size_pos = match (wide, segment) {
                (true, true) => 32,
                (true, false) => 32,
                (false, true) => 16,
                (false, false) => 20,
            };
            let size = uint(row, size_pos, big, wide)?;
            if size > 0 {
                end = end.max(uint(row, p, big, wide)?.checked_add(size)?);
            }
        }
        if end > 0 {
            break;
        }
    }
    (end >= if wide { 64 } else { 52 } && end <= b.len())
        .then_some((end, if wide { "ELF64" } else { "ELF32" }))
}
fn mach(b: &[u8]) -> Option<(usize, &'static str)> {
    let big = *b.first()? == 0xfe;
    let wide = b.get(if big { 3 } else { 0 })? == &0xcf;
    let mut p: usize = if wide { 32 } else { 28 };
    let count = uint(b, 16, big, false)?;
    if count == 0 || count > 8192 {
        return None;
    }
    let last = p.checked_add(uint(b, 20, big, false)?)?;
    let mut end = 0;
    for _ in 0..count {
        let command = uint(b, p, big, false)?;
        let step = uint(b, p + 4, big, false)?;
        if step < 8 {
            return None;
        }
        let next = p.checked_add(step)?;
        if next > last {
            return None;
        }
        let row = b.get(p..next)?;
        if command == 1 || command == 0x19 {
            let at = if command == 1 { 32 } else { 40 };
            let off = uint(row, at, big, command == 0x19)?;
            let size = uint(
                row,
                at + if command == 1 { 4 } else { 8 },
                big,
                command == 0x19,
            )?;
            end = end.max(off.checked_add(size)?);
        }
        p = next;
    }
    (end >= last && end <= b.len()).then_some((end, if wide { "Mach-O64" } else { "Mach-O32" }))
}
fn fat(b: &[u8]) -> Option<usize> {
    let big = *b.first()? == 0xca;
    let wide = b.get(if big { 3 } else { 0 })? == &0xbf;
    let n = uint(b, 4, big, false)?;
    if n == 0 || n > 96 {
        return None;
    }
    let stride = if wide { 32 } else { 20 };
    let mut end = 0;
    for row in b.get(8..8 + n * stride)?.chunks_exact(stride) {
        let start = uint(row, 8, big, wide)?;
        let size = uint(row, if wide { 16 } else { 12 }, big, wide)?;
        if start < 8 + n * stride || size == 0 {
            return None;
        }
        end = end.max(start.checked_add(size)?);
    }
    (end <= b.len()).then_some(end)
}
fn java(b: &[u8]) -> Option<usize> {
    let short = |at| Some(u16::from_be_bytes(get(b, at)?) as usize);
    let major = short(6)?;
    let count = short(8)?;
    if !(45..=100).contains(&major) || count == 0 {
        return None;
    }
    let mut i = 1;
    let mut at = 10usize;
    while i < count {
        let tag = *b.get(at)?;
        at += 1;
        let len = match tag {
            1 => 2 + short(at)?,
            3 | 4 | 9..=12 | 17 | 18 => 4,
            5 | 6 => {
                i += 1;
                8
            }
            7 | 8 | 16 | 19 | 20 => 2,
            15 => 3,
            _ => return None,
        };
        at = at.checked_add(len)?;
        i += 1;
    }
    at += 8 + 2 * short(at + 6)?;
    for group in 0..3 {
        let members = if group < 2 {
            let n = short(at)?;
            at += 2;
            n
        } else {
            1
        };
        if members > 8192 {
            return None;
        }
        for _ in 0..members {
            if group < 2 {
                at += 6;
            }
            let attrs = short(at)?;
            at += 2;
            if attrs > 8192 {
                return None;
            }
            for _ in 0..attrs {
                at = at.checked_add(6)?.checked_add(u32be(b, at + 2)?)?;
                if at > b.len() {
                    return None;
                }
            }
        }
    }
    (at <= b.len()).then_some(at)
}
fn locate(b: &[u8], needle: &[u8], budget: &mut usize) -> Option<usize> {
    let n = b.len().min(*budget);
    let hit = memchr::memmem::find(&b[..n], needle);
    *budget = budget.saturating_sub(hit.map_or(n, |at| at + needle.len()));
    hit
}
pub(super) fn pdf(b: &[u8], budget: &mut usize) -> Option<(usize, String)> {
    if !b.starts_with(b"%PDF-") {
        return None;
    }
    let ver = b.get(5..8)?;
    if !ver[0].is_ascii_digit() || ver[1] != b'.' || !ver[2].is_ascii_digit() {
        return None;
    }
    let end = locate(b, b"%%EOF", budget)? + 5;
    Some((end, format!("PDF({})", String::from_utf8_lossy(ver))))
}
fn gzip(b: &[u8], budget: &mut usize) -> Option<usize> {
    if b.len() < 18 || b[3] & 0xe0 != 0 {
        return None;
    }
    // Stream to a fixed-size scratch buffer; CRC and trailer are verified by
    // flate2. Never retain expanded data, recurse into it, or create a file.
    let mut reader = flate2::bufread::GzDecoder::new(b);
    let mut remaining = (16 << 20).min(*budget);
    let mut block = [0u8; 8192];
    loop {
        let n = reader.read(&mut block).ok()?;
        if n == 0 {
            break;
        }
        *budget = budget.saturating_sub(n);
        remaining = remaining.checked_sub(n)?;
    }
    Some(b.len() - reader.get_ref().len())
}

fn zip_size(b: &[u8], budget: &mut usize) -> Option<usize> {
    let pos = locate(b, b"PK\x05\x06", budget)?;
    let central = u32le(b, pos + 16)?;
    if central.checked_add(u32le(b, pos + 12)?)? != pos
        || b.get(central..)?.get(..4)? != b"PK\x01\x02"
    {
        return None;
    }
    let n = u16le(b, pos + 20)?;
    (pos + 22 + n <= b.len()).then_some(pos + 22 + n)
}

fn legacy(kind: Kind, b: &[u8]) -> Option<usize> {
    let p = u32le(b, 60)?;
    let ex = b.get(p..)?;
    match kind {
        Ne if ex.starts_with(b"NE") => {
            let shift = u16le(ex, 50)?;
            if shift > 20 {
                return None;
            }
            let mut end = 0;
            let count = u16le(ex, 28)?;
            if count == 0 || count > 4096 {
                return None;
            }
            for row in ex.get(u16le(ex, 34)?..)?.get(..count * 8)?.chunks_exact(8) {
                let at = u16le(row, 0)?.checked_shl(shift as u32)?;
                if at != 0 {
                    let n = u16le(row, 2)?;
                    end = end.max(at.checked_add(if n == 0 { 65536 } else { n })?);
                }
            }
            Some(end)
        }
        Le if ex.starts_with(b"LE") || ex.starts_with(b"LX") => {
            let size = u32le(ex, 0x28)?;
            let count = u32le(ex, 0x14)?;
            if size == 0 || count == 0 {
                return None;
            }
            u32le(ex, 0x80)?.checked_add(size.checked_mul(count)?)
        }
        _ => None,
    }
}

fn other(kind: Kind, b: &[u8], budget: &mut usize) -> Option<(usize, &'static str)> {
    match kind {
        Ne => Some((legacy(kind, b)?, "NE")),
        Le => Some((legacy(kind, b)?, "LE")),
        Seven => {
            if b.len() < 32 || u32le(b, 8)? != crc32fast::hash(&b[12..32]) as usize {
                return None;
            }
            let end = 32usize
                .checked_add(uint(b, 12, false, true)?)?
                .checked_add(uint(b, 20, false, true)?)?;
            Some((end, "7z"))
        }
        Cab if u32le(b, 4)? == 0 && u32le(b, 8)? >= 36 => Some((u32le(b, 8)?, "CAB")),
        Rar => {
            let marker: &[u8] = if b.get(6) == Some(&0) {
                b"\xc4\x3d\x7b\x00\x40\x07\x00"
            } else if b.get(6..8) == Some(&[1, 0]) {
                b"\x1d\x77\x56\x51\x03\x05\x04\x00"
            } else {
                return None;
            };
            Some((locate(b, marker, budget)? + marker.len(), "RAR"))
        }
        Icon => {
            let n = u16le(b, 4)?;
            if n == 0 || n > 1024 {
                return None;
            }
            let mut end = 0;
            for r in b.get(6..6 + n * 16)?.chunks_exact(16) {
                let at = u32le(r, 12)?;
                let len = u32le(r, 8)?;
                if at < 6 + n * 16 || len == 0 {
                    return None;
                }
                end = end.max(at.checked_add(len)?);
            }
            Some((end, if b[2] == 1 { "ICO" } else { "CUR" }))
        }
        Tiff => {
            let big = b[0] == b'M';
            let short = |p| {
                let a = get::<2>(b, p)?;
                Some(if big {
                    u16::from_be_bytes(a)
                } else {
                    u16::from_le_bytes(a)
                } as usize)
            };
            let at = uint(b, 4, big, false)?;
            let n = short(at)?;
            if n > 2048 || at < 8 {
                return None;
            }
            let mut end = at + 2 + n * 12 + 4;
            for rec in b.get(at + 2..at + 2 + n * 12)?.chunks_exact(12) {
                let kind = if big {
                    u16::from_be_bytes(get(rec, 2)?)
                } else {
                    u16::from_le_bytes(get(rec, 2)?)
                };
                let unit = match kind {
                    1 | 2 | 6 | 7 => 1,
                    3 | 8 => 2,
                    4 | 9 | 11 => 4,
                    5 | 10 | 12 => 8,
                    _ => return None,
                };
                let bytes = uint(rec, 4, big, false)?.checked_mul(unit)?;
                if bytes > 4 {
                    end = end.max(uint(rec, 8, big, false)?.checked_add(bytes)?);
                }
            }
            Some((end, "TIFF"))
        }
        Mp4 => {
            let mut at = 0;
            for _ in 0..8192 {
                let Some(header) = b.get(at..).and_then(|b| b.get(..8)) else {
                    break;
                };
                if !header[4..8]
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b' ')
                {
                    break;
                }
                let mut n = u32be(header, 0)?;
                if n == 1 {
                    n = uint(b, at + 8, true, true)?;
                }
                if n < 8 || n > b.len() - at {
                    break;
                }
                at += n;
            }
            (at >= 12).then_some((at, "MP4"))
        }
        Mp3 if matches!(b.get(3), Some(2..=4)) => {
            let mut n = 0;
            for &v in b.get(6..10)? {
                if v >= 128 {
                    return None;
                }
                n = (n << 7) | usize::from(v);
            }
            let mut p = 10 + n;
            // MPEG-1, Layer III frames with a standard bitrate table.
            while let Some(h) = b.get(p..).and_then(|v| v.get(..4)) {
                if h[0] != 0xff || h[1] & 0xfe != 0xfa {
                    break;
                }
                let rate = [
                    0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
                ][usize::from(h[2] >> 4)];
                let sr = [44100, 48000, 32000, 0][usize::from((h[2] >> 2) & 3)];
                if rate == 0 || sr == 0 {
                    break;
                }
                p += 144000 * rate / sr + usize::from((h[2] >> 1) & 1);
            }
            Some((p, "MP3"))
        }
        Lha if b.get(6) == Some(&b'-') && *b.first()? >= 20 => {
            let header = usize::from(b[0]) + 2;
            if b.get(2..header)?
                .iter()
                .fold(0u8, |a, &v| a.wrapping_add(v))
                != b[1]
            {
                return None;
            }
            Some((header.checked_add(u32le(b, 7)?)?, "LHA"))
        }
        Djvu => Some((u32be(b, 8)?.checked_add(12)?, "DjVu")),
        Bzip if b.starts_with(b"BZh") && matches!(b.get(3), Some(b'1'..=b'9')) => Some((
            locate(b, b"\x17\x72\x45\x38\x50\x90", budget)? + 10,
            "BZIP2",
        )),
        Amiga if b.len() >= 24 => {
            let end = locate(b, b"\0\0\x03\xf2", budget)? + 4;
            (end >= 24 && end % 4 == 0).then_some((end, "Amiga Hunk"))
        }
        Szdd if b.len() >= 14 && b[8] == b'A' => {
            // SZDD LZSS-size walk. Count decoded bytes; never expand them.
            let mut left = u32le(b, 10)?;
            if left > MAX_RANGE {
                return None;
            }
            let mut p = 14;
            while left != 0 {
                let flags = *b.get(p)?;
                p += 1;
                for i in 0..8 {
                    if left == 0 {
                        break;
                    }
                    if flags & (1 << i) != 0 {
                        left -= 1;
                        p += 1;
                    } else {
                        left = left.checked_sub(usize::from(b.get(p + 1)? & 15) + 3)?;
                        p += 2;
                    }
                }
            }
            Some((p, "SZDD"))
        }
        _ => None,
    }
}

// XDEX::getInfo hashes the ordered map item types, not the header checksum.
// Keep the map inside this embedded file; a following record is never part of it.
fn dex_map_hash(b: &[u8], big: bool, budget: &mut usize) -> Option<u32> {
    let at = uint(b, 52, big, false)?;
    if at == 0 {
        return None;
    }
    let map = b.get(at..)?;
    let records = map.get(4..)?;
    let n = uint(map, 0, big, false)?
        .min(records.len() / 12)
        .min(0x10000);
    if n == 0 {
        return None;
    }
    *budget = budget.checked_sub(n * 12)?;
    let mut hash = crc32fast::Hasher::new();
    for row in records[..n * 12].chunks_exact(12) {
        if big {
            hash.update(&[row[1], row[0]]);
        } else {
            hash.update(&row[..2]);
        }
    }
    Some(hash.finalize())
}

pub(super) fn candidate(
    kind: Kind,
    b: &[u8],
    budget: &mut usize,
) -> Option<(usize, String, String)> {
    let (n, label) = match kind {
        Pe => {
            let pe = Pe::read(b)?;
            (pe.end, if pe.wide { "PE64" } else { "PE32" })
        }
        Elf => elf(b)?,
        Mach => mach(b)?,
        Fat => (fat(b)?, "Mach-O FAT"),
        Java => (java(b)?, "Java Class"),
        Dex => {
            let big = u32le(b, 40)? == 0x78563412;
            let len = uint(b, 32, big, false)?;
            if len < 112 || len > b.len() || b[7] != 0 || !b[4..7].iter().all(u8::is_ascii_digit) {
                return None;
            }
            let mut label = format!("DEX({})", String::from_utf8_lossy(&b[4..7]));
            if let Some(hash) = dex_map_hash(&b[..len], big, budget) {
                label.push_str(&format!("[{hash:08x}]"));
            }
            return Some((len, "DEX".into(), label));
        }
        Pdf => {
            let (n, s) = pdf(b, budget)?;
            return Some((n, "PDF".into(), s));
        }
        Png => (bp_data::span(4, b)?, "PNG"),
        Gif => (bp_data::span(0, b)?, "GIF"),
        Bmp => (bp_data::span(1, b)?, "BMP"),
        Jpeg => (locate(b, b"\xff\xd9", budget)? + 2, "JPEG"),
        Riff => (bp_data::span(7, b)?, "RIFF"),
        Zip => (zip_size(b, budget)?, "ZIP"),
        Gzip => (gzip(b, budget)?, "GZIP"),
        Zlib if b.len() >= 6 => return Some((b.len(), "Binary".into(), "Binary".into())),
        _ => other(kind, b, budget)?,
    };
    if n == 0 || n > b.len() {
        return None;
    }
    *budget = budget.saturating_sub(n);
    if matches!(
        kind,
        Bmp | Gif | Jpeg | Png | Riff | Java | Zip | Gzip | Mp3
    ) {
        let (name, info) = native(&b[..n], label);
        return Some((n, name, info));
    }
    Some((n, label.into(), label.into()))
}
