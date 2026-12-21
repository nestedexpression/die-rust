//! Structural archive inventory. Nothing here opens member paths, extracts,
//! decrypts, inflates, or runs member data. Sizes and CRCs are declarations.
//! ZIP/ZIP64 follows PKWARE APPNOTE §4.3/4.5; tar follows POSIX ustar;
//! gzip reads only the first member's header as specified in RFC 1952 §2.3.

use serde::Serialize;

const LIMIT: usize = 2048;
const NAME_LIMIT: usize = 512;

#[derive(Clone, Debug, Serialize)]
pub struct ArchiveInfo {
    pub format: &'static str,
    pub declared_entries: Option<u64>,
    pub entries: Vec<ArchiveEntry>,
    pub truncated: bool,
    pub warnings: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ArchiveEntry {
    pub name: String,
    pub name_truncated: bool,
    /// Offset of the member's header. Not a pointer to extracted content.
    pub offset: Option<u64>,
    pub compressed_size: Option<u64>,
    pub uncompressed_size: Option<u64>,
    pub method: String,
    pub encrypted: bool,
    pub directory: bool,
    pub crc32: Option<String>,
    pub modified_unix: Option<u64>,
}

impl ArchiveInfo {
    fn new(format: &'static str) -> Self {
        Self {
            format,
            declared_entries: None,
            entries: Vec::new(),
            truncated: false,
            warnings: Vec::new(),
        }
    }

    fn warn(&mut self, message: &'static str) {
        if !self.warnings.contains(&message) {
            self.warnings.push(message);
        }
    }

    fn limited(&mut self, message: &'static str) {
        self.truncated = true;
        self.warn(message);
    }
}

type Parse<T> = Result<T, &'static str>;

fn read<const N: usize>(data: &[u8], at: usize) -> Parse<[u8; N]> {
    data.get(at..)
        .and_then(|b| b.first_chunk::<N>())
        .copied()
        .ok_or("Truncated archive field")
}

fn u16le(b: &[u8], at: usize) -> Parse<u16> {
    Ok(u16::from_le_bytes(read(b, at)?))
}
fn u32le(b: &[u8], at: usize) -> Parse<u32> {
    Ok(u32::from_le_bytes(read(b, at)?))
}
fn u64le(b: &[u8], at: usize) -> Parse<u64> {
    Ok(u64::from_le_bytes(read(b, at)?))
}
fn index(n: u64) -> Parse<usize> {
    usize::try_from(n).map_err(|_| "Offset exceeds the platform limit")
}

fn take<'a>(data: &mut &'a [u8], count: usize) -> Parse<&'a [u8]> {
    let (a, b) = data
        .split_at_checked(count)
        .ok_or("Truncated archive record")?;
    *data = b;
    Ok(a)
}

fn name(chars: impl Iterator<Item = char>) -> (String, bool) {
    let mut out = String::new();
    for (i, c) in chars.enumerate() {
        if i >= NAME_LIMIT {
            return (out, true);
        }
        let unsafe_char = c.is_control()
            || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
        out.push(if unsafe_char { '\u{fffd}' } else { c });
    }
    (out, false)
}

// Legacy ZIP names use IBM code page 437 in the absence of a language flag
// or a validated Info-ZIP Unicode path extra field.
fn cp437(b: u8) -> char {
    const HI: [char; 128] = [
        '\u{c7}', '\u{fc}', '\u{e9}', '\u{e2}', '\u{e4}', '\u{e0}', '\u{e5}', '\u{e7}', '\u{ea}',
        '\u{eb}', '\u{e8}', '\u{ef}', '\u{ee}', '\u{ec}', '\u{c4}', '\u{c5}', '\u{c9}', '\u{e6}',
        '\u{c6}', '\u{f4}', '\u{f6}', '\u{f2}', '\u{fb}', '\u{f9}', '\u{ff}', '\u{d6}', '\u{dc}',
        '\u{a2}', '\u{a3}', '\u{a5}', '\u{20a7}', '\u{192}', '\u{e1}', '\u{ed}', '\u{f3}',
        '\u{fa}', '\u{f1}', '\u{d1}', '\u{aa}', '\u{ba}', '\u{bf}', '\u{2310}', '\u{ac}', '\u{bd}',
        '\u{bc}', '\u{a1}', '\u{ab}', '\u{bb}', '\u{2591}', '\u{2592}', '\u{2593}', '\u{2502}',
        '\u{2524}', '\u{2561}', '\u{2562}', '\u{2556}', '\u{2555}', '\u{2563}', '\u{2551}',
        '\u{2557}', '\u{255d}', '\u{255c}', '\u{255b}', '\u{2510}', '\u{2514}', '\u{2534}',
        '\u{252c}', '\u{251c}', '\u{2500}', '\u{253c}', '\u{255e}', '\u{255f}', '\u{255a}',
        '\u{2554}', '\u{2569}', '\u{2566}', '\u{2560}', '\u{2550}', '\u{256c}', '\u{2567}',
        '\u{2568}', '\u{2564}', '\u{2565}', '\u{2559}', '\u{2558}', '\u{2552}', '\u{2553}',
        '\u{256b}', '\u{256a}', '\u{2518}', '\u{250c}', '\u{2588}', '\u{2584}', '\u{258c}',
        '\u{2590}', '\u{2580}', '\u{3b1}', '\u{df}', '\u{393}', '\u{3c0}', '\u{3a3}', '\u{3c3}',
        '\u{b5}', '\u{3c4}', '\u{3a6}', '\u{398}', '\u{3a9}', '\u{3b4}', '\u{221e}', '\u{3c6}',
        '\u{3b5}', '\u{2229}', '\u{2261}', '\u{b1}', '\u{2265}', '\u{2264}', '\u{2320}',
        '\u{2321}', '\u{f7}', '\u{2248}', '\u{b0}', '\u{2219}', '\u{b7}', '\u{221a}', '\u{207f}',
        '\u{b2}', '\u{25a0}', '\u{a0}',
    ];
    if b < 128 {
        b as char
    } else {
        HI[usize::from(b - 128)]
    }
}

fn zip_end(data: &[u8]) -> Option<usize> {
    let start = data.len().saturating_sub(22 + 65535);
    (start..=data.len().checked_sub(22)?).rev().find(|&at| {
        let row = &data[at..];
        row.starts_with(b"PK\x05\x06")
            && usize::from(u16::from_le_bytes([row[20], row[21]])) + 22 == row.len()
    })
}

fn directory<'a>(data: &'a [u8], end: usize, info: &mut ArchiveInfo) -> Parse<&'a [u8]> {
    let hdr = &data[end..];
    let mut count = u64::from(u16le(hdr, 10)?);
    let mut offset = u64::from(u32le(hdr, 16)?);
    let mut size = u64::from(u32le(hdr, 12)?);
    let mut boundary = end;
    let locator = end
        .checked_sub(20)
        .map(|p| &data[p..end])
        .filter(|p| p.starts_with(b"PK\x06\x07"));
    let need64 = count == u64::from(u16::MAX)
        || size == u64::from(u32::MAX)
        || offset == u64::from(u32::MAX)
        || u16le(hdr, 4)? == u16::MAX
        || u16le(hdr, 6)? == u16::MAX;
    if need64 || locator.is_some() {
        info.format = "ZIP64";
        let loc = locator.ok_or("ZIP64 directory locator missing")?;
        if u32le(loc, 4)? != 0 || u32le(loc, 16)? != 1 {
            return Err("Split ZIP64 archives are not supported");
        }
        let pos = index(u64le(loc, 8)?)?;
        let e = data
            .get(pos..end - 20)
            .ok_or("ZIP64 directory offset outside archive")?;
        if !e.starts_with(b"PK\x06\x06") || e.len() < 56 || index(u64le(e, 4)?)? != e.len() - 12 {
            return Err("Invalid ZIP64 end record");
        }
        if u32le(e, 16)? != 0 || u32le(e, 20)? != 0 || u64le(e, 24)? != u64le(e, 32)? {
            return Err("Split ZIP64 archives are not supported");
        }
        count = u64le(e, 32)?;
        size = u64le(e, 40)?;
        offset = u64le(e, 48)?;
        boundary = pos;
    } else if u16le(hdr, 4)? != 0 || u16le(hdr, 6)? != 0 || u16le(hdr, 8)? != u16le(hdr, 10)? {
        return Err("Split ZIP archives are not supported");
    }
    info.declared_entries = Some(count);
    let start = index(offset)?;
    let stop = start
        .checked_add(index(size)?)
        .filter(|&p| p <= boundary)
        .ok_or("ZIP directory outside archive")?;
    if count > size / 46 {
        return Err("ZIP directory cannot hold its declared entries");
    }
    Ok(&data[start..stop])
}

fn zip_method(id: u16) -> String {
    match id {
        0 => "Stored",
        1 => "Shrink",
        2..=5 => "Reduce",
        6 => "Implode",
        8 => "Deflate",
        9 => "Deflate64",
        12 => "BZIP2",
        14 => "LZMA",
        20 | 93 => "Zstandard",
        95 => "XZ",
        98 => "PPMd",
        99 => "AES",
        _ => return format!("ZIP method {id}"),
    }
    .into()
}

fn zip_entry(data: &[u8], rows: &mut &[u8], info: &mut ArchiveInfo) -> Parse<ArchiveEntry> {
    let header = take(rows, 46)?;
    if !header.starts_with(b"PK\x01\x02") {
        return Err("Unsupported or damaged ZIP central directory header");
    }
    let flags = u16le(header, 8)?;
    let method = u16le(header, 10)?;
    let mut packed = u64::from(u32le(header, 20)?);
    let mut unpacked = u64::from(u32le(header, 24)?);
    let mut offset = u64::from(u32le(header, 42)?);
    let mut disk = u32::from(u16le(header, 34)?);
    let raw = take(rows, usize::from(u16le(header, 28)?))?;
    let mut extra = take(rows, usize::from(u16le(header, 30)?))?;
    take(rows, usize::from(u16le(header, 32)?))?;
    let mut unicode = None;
    let mut name_crc = None;
    let mut zip64 = false;
    let mut aes_method = None;
    while !extra.is_empty() {
        let tag = take(&mut extra, 4)?;
        let mut field = take(&mut extra, usize::from(u16le(tag, 2)?))?;
        match u16le(tag, 0)? {
            0x0001 if !zip64 => {
                zip64 = true;
                for v in [&mut unpacked, &mut packed, &mut offset] {
                    if *v == u64::from(u32::MAX) {
                        *v = u64le(take(&mut field, 8)?, 0)?;
                    }
                }
                if disk == u32::from(u16::MAX) {
                    disk = u32le(take(&mut field, 4)?, 0)?;
                }
            }
            0x7075 if field.len() >= 5 && field[0] == 1 && unicode.is_none() => {
                if u32le(field, 1)? == *name_crc.get_or_insert_with(|| crate::analysis::crc32(raw))
                {
                    unicode = std::str::from_utf8(&field[5..]).ok();
                }
            }
            0x9901 if method == 99 && field.len() >= 7 && &field[2..4] == b"AE" => {
                aes_method = Some(u16le(field, 5)?);
            }
            _ => {}
        }
    }
    if !zip64 && [unpacked, packed, offset].contains(&u64::from(u32::MAX)) {
        return Err("ZIP64 member fields missing");
    }
    if disk != 0 {
        return Err("ZIP member stored on another disk");
    }
    let (name, name_truncated) = if let Some(s) = unicode {
        name(s.chars())
    } else if flags & 0x800 != 0 {
        if std::str::from_utf8(raw).is_err() {
            info.warn("Invalid UTF-8 ZIP name");
        }
        name(String::from_utf8_lossy(raw).chars())
    } else {
        name(raw.iter().copied().map(cp437))
    };
    let directory = raw.ends_with(b"/") || u32le(header, 38)? & 0x10 != 0;
    let local = data
        .get(index(offset)?..)
        .filter(|b| b.starts_with(b"PK\x03\x04") && b.len() >= 30);
    let offset = if let Some(lh) = local {
        let local_len = usize::from(u16le(lh, 26)?);
        let local_header = 30 + local_len + usize::from(u16le(lh, 28)?);
        if lh.get(30..30 + local_len) != Some(raw) {
            info.warn("ZIP local and central names differ; showing the central name");
        }
        if !lh
            .get(local_header..)
            .is_some_and(|body| packed <= body.len() as u64)
        {
            info.warn("ZIP member range exceeds archive bounds");
        }
        Some(offset)
    } else {
        info.warn("ZIP local header missing or invalid");
        None
    };
    Ok(ArchiveEntry {
        name,
        name_truncated,
        offset,
        compressed_size: Some(packed),
        uncompressed_size: Some(unpacked),
        method: aes_method.map_or_else(
            || zip_method(method),
            |id| format!("AES / {}", zip_method(id)),
        ),
        encrypted: flags & 1 != 0 || method == 99,
        directory,
        crc32: Some(format!("{:08x}", u32le(header, 16)?)),
        modified_unix: None,
    })
}

fn zip(data: &[u8], end: usize, info: &mut ArchiveInfo) -> Parse<()> {
    let mut rows = directory(data, end, info)?;
    let count = info.declared_entries.unwrap_or(0);
    for _ in 0..count.min(LIMIT as u64) {
        let entry = zip_entry(data, &mut rows, info)?;
        info.entries.push(entry);
    }
    if count > LIMIT as u64 {
        info.limited("ZIP inventory capped at 2048 entries");
    } else if !rows.is_empty() && !rows.starts_with(b"PK\x05\x05") {
        info.warn("Unconsumed ZIP directory data");
    }
    Ok(())
}

fn octal(field: &[u8]) -> Parse<u64> {
    if field.first() == Some(&0x80) {
        return field[1..].iter().try_fold(0u64, |v, &b| {
            v.checked_mul(256)
                .and_then(|v| v.checked_add(b.into()))
                .ok_or("Oversized tar number")
        });
    }
    let digits = std::str::from_utf8(field)
        .map_err(|_| "Invalid tar number")?
        .trim_matches([' ', '\0']);
    if digits.is_empty() || !digits.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err("Invalid tar number");
    }
    u64::from_str_radix(digits, 8).map_err(|_| "Oversized tar number")
}

fn zero_ended(s: &[u8]) -> &[u8] {
    s.split(|&b| b == 0).next().unwrap_or_default()
}

#[derive(Default)]
struct Extended<'a> {
    path: Option<&'a [u8]>,
    size: Option<u64>,
}

fn pax<'a>(mut data: &'a [u8], next: &mut Extended<'a>) -> Parse<()> {
    while !data.is_empty() {
        let n = data
            .iter()
            .take(24)
            .position(|&b| b == b' ')
            .ok_or("Invalid PAX record")?;
        let len = std::str::from_utf8(&data[..n])
            .ok()
            .and_then(|txt| txt.parse::<usize>().ok())
            .filter(|&len| len > n + 2)
            .ok_or("Invalid PAX length")?;
        let record = take(&mut data, len)?;
        let value = record[n + 1..]
            .strip_suffix(b"\n")
            .ok_or("Invalid PAX line ending")?;
        if let Some(path) = value.strip_prefix(b"path=") {
            next.path = Some(path);
        }
        if let Some(size) = value.strip_prefix(b"size=") {
            next.size = Some(
                std::str::from_utf8(size)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or("Invalid PAX size")?,
            );
        }
    }
    Ok(())
}

fn tar(data: &[u8], info: &mut ArchiveInfo) -> Parse<()> {
    let mut rest = data;
    let mut next = Extended::default();
    for _ in 0..LIMIT * 2 {
        let pos = data.len() - rest.len();
        let hdr = take(&mut rest, 512)?;
        if hdr.iter().all(|&b| b == 0) {
            if !rest.get(..512).is_some_and(|s| s.iter().all(|&b| b == 0)) {
                info.warn("Tar end marker is incomplete");
            }
            return Ok(());
        }
        if info.entries.len() >= LIMIT {
            return Err("Tar inventory capped at 2048 entries");
        }
        if &hdr[257..262] != b"ustar" {
            return Err("Unsupported tar header variant");
        }
        let checksum = hdr[..148]
            .iter()
            .chain(&hdr[156..])
            .map(|&x| u64::from(x))
            .sum::<u64>()
            + 8 * 32;
        if octal(&hdr[148..156])? != checksum {
            return Err("Tar header checksum mismatch");
        }
        let kind = hdr[156];
        let mut size = octal(&hdr[124..136])?;
        let extended = matches!(kind, b'x' | b'g' | b'L' | b'K');
        if !extended {
            size = next.size.take().unwrap_or(size);
        }
        let body = take(&mut rest, index(size)?)?;
        take(&mut rest, (512 - (body.len() % 512)) % 512)?;
        if extended {
            if body.len() > 1024 * 1024 {
                return Err("Oversized tar extension header");
            }
            match kind {
                b'x' => pax(body, &mut next)?,
                b'L' => next.path = Some(zero_ended(body)),
                b'g' => info.warn("Global PAX attributes not applied"),
                _ => {}
            }
            continue;
        }
        let mut raw = zero_ended(&hdr[..100]);
        let mut prefix = if hdr[262] == 0 {
            zero_ended(&hdr[345..500])
        } else {
            &[]
        };
        if let Some(override_name) = next.path.take() {
            raw = override_name;
            prefix = &[];
        }
        let (name, name_truncated) = name(
            String::from_utf8_lossy(prefix)
                .chars()
                .chain((!prefix.is_empty()).then_some('/'))
                .chain(String::from_utf8_lossy(raw).chars()),
        );
        info.entries.push(ArchiveEntry {
            name,
            name_truncated,
            offset: Some(pos as u64),
            compressed_size: Some(size),
            uncompressed_size: Some(size),
            method: "Stored".into(),
            encrypted: false,
            directory: kind == b'5' || raw.ends_with(b"/"),
            crc32: None,
            modified_unix: octal(&hdr[136..148]).ok(),
        });
    }
    Err("Tar extension-header scan limit reached")
}

fn gzip_string<'a>(bytes: &mut &'a [u8]) -> Parse<&'a [u8]> {
    let len = bytes
        .iter()
        .take(65536)
        .position(|&b| b == 0)
        .ok_or("Unterminated or oversized gzip string")?;
    Ok(&take(bytes, len + 1)?[..len])
}

fn gzip(data: &[u8], info: &mut ArchiveInfo) -> Parse<()> {
    let mut rest = data;
    let header = take(&mut rest, 10)?;
    if header[2] != 8 || header[3] & 0xe0 != 0 {
        return Err("Invalid or unsupported gzip header");
    }
    let flags = header[3];
    let time = u32le(header, 4)?;
    if flags & 4 != 0 {
        let n = usize::from(u16le(take(&mut rest, 2)?, 0)?);
        take(&mut rest, n)?;
    }
    let raw = if flags & 8 != 0 {
        gzip_string(&mut rest)?
    } else {
        &[]
    };
    if flags & 16 != 0 {
        gzip_string(&mut rest)?;
    }
    if flags & 2 != 0 {
        let crc = crate::analysis::crc32(&data[..data.len() - rest.len()]) as u16;
        if u16le(take(&mut rest, 2)?, 0)? != crc {
            return Err("gzip header checksum mismatch");
        }
    }
    // A DEFLATE block has at least two bytes; the standard trailer adds eight.
    if rest.len() < 10 {
        return Err("Truncated gzip member");
    }
    let (name, name_truncated) = name(raw.iter().copied().map(char::from));
    info.entries.push(ArchiveEntry {
        name,
        name_truncated,
        offset: Some(0),
        compressed_size: None,
        uncompressed_size: None,
        method: "Deflate".into(),
        encrypted: false,
        directory: false,
        crc32: None,
        modified_unix: (time > 0).then_some(u64::from(time)),
    });
    // The final eight bytes may refer to a different member; without decoding
    // DEFLATE, assigning that ISIZE and CRC to the first header is incorrect.
    info.warn("gzip: first header only; compressed data and member boundaries not decoded");
    Ok(())
}

/// Returns None for an unrecognized format. Corrupt recognized containers
/// produce an explicit warning and any safely inventoried entries.
pub fn inspect(data: &[u8]) -> Option<ArchiveInfo> {
    let (mut info, result) = if data.starts_with(b"\x1f\x8b") {
        let mut a = ArchiveInfo::new("gzip");
        let result = gzip(data, &mut a);
        (a, result)
    } else if data.get(257..262) == Some(b"ustar") && !data.starts_with(b"PK\x03\x04") {
        let mut a = ArchiveInfo::new("ustar");
        let result = tar(data, &mut a);
        (a, result)
    } else if let Some(end) = zip_end(data) {
        let mut a = ArchiveInfo::new("ZIP");
        let result = zip(data, end, &mut a);
        (a, result)
    } else if data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x06\x06")
    {
        (
            ArchiveInfo::new("ZIP"),
            Err("ZIP end of central directory missing"),
        )
    } else {
        return None;
    };
    if let Err(message) = result {
        info.limited(message);
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put16(data: &mut [u8], at: usize, n: u16) {
        data[at..at + 2].copy_from_slice(&n.to_le_bytes());
    }
    fn put32(data: &mut [u8], at: usize, n: u32) {
        data[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }
    fn put64(data: &mut [u8], at: usize, n: u64) {
        data[at..at + 8].copy_from_slice(&n.to_le_bytes());
    }

    fn zip_sample(raw: &[u8], zip64: bool) -> (Vec<u8>, usize) {
        let mut bytes = vec![0; 30];
        bytes[..4].copy_from_slice(b"PK\x03\x04");
        put16(&mut bytes, 26, raw.len() as u16);
        bytes.extend(raw);
        bytes.extend(b"data");
        let start = bytes.len();
        let mut row = vec![0; 46];
        row[..4].copy_from_slice(b"PK\x01\x02");
        put16(&mut row, 8, 1);
        put16(&mut row, 10, 8);
        put32(&mut row, 16, 0x1234abcd);
        put32(&mut row, 20, 4);
        put32(&mut row, 24, 40);
        put16(&mut row, 28, raw.len() as u16);
        row.extend(raw);
        if zip64 {
            for at in [20, 24, 42] {
                put32(&mut row, at, u32::MAX);
            }
            put16(&mut row, 30, 28);
            row.extend([1, 0, 24, 0]);
            row.extend(0x100000001u64.to_le_bytes());
            row.extend(4u64.to_le_bytes());
            row.extend(0u64.to_le_bytes());
        }
        let size = row.len();
        bytes.extend(row);
        if zip64 {
            let at = bytes.len() as u64;
            let mut end64 = [0; 56];
            end64[..4].copy_from_slice(b"PK\x06\x06");
            put64(&mut end64, 4, 44);
            put64(&mut end64, 24, 1);
            put64(&mut end64, 32, 1);
            put64(&mut end64, 40, size as u64);
            put64(&mut end64, 48, start as u64);
            bytes.extend(end64);
            bytes.extend(b"PK\x06\x07");
            bytes.extend(0u32.to_le_bytes());
            bytes.extend(at.to_le_bytes());
            bytes.extend(1u32.to_le_bytes());
        }
        let mut end = [0; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        put16(&mut end, 8, 1);
        put16(&mut end, 10, 1);
        put32(&mut end, 12, if zip64 { u32::MAX } else { size as u32 });
        put32(&mut end, 16, if zip64 { u32::MAX } else { start as u32 });
        bytes.extend(end);
        (bytes, start)
    }

    #[test]
    fn zip_records_are_declarations_not_extraction_instructions() {
        let (mut bytes, _) = zip_sample(b"dir/\x82.txt", false);
        bytes[30] = b'X';
        let info = inspect(&bytes).unwrap();
        assert_eq!(info.format, "ZIP");
        assert_eq!(info.declared_entries, Some(1));
        assert!(!info.truncated && info.warnings.len() == 1);
        let row = &info.entries[0];
        assert_eq!(row.name, "dir/é.txt");
        assert_eq!(
            (row.compressed_size, row.uncompressed_size),
            (Some(4), Some(40))
        );
        assert_eq!(row.crc32.as_deref(), Some("1234abcd"));
        assert!(row.encrypted && !row.directory);
        assert_eq!(row.method, "Deflate");
    }

    #[test]
    fn zip64_and_invalid_offsets() {
        let (mut bytes, _) = zip_sample(b"data", true);
        let a = inspect(&bytes).unwrap();
        assert_eq!(a.format, "ZIP64");
        assert!(a.warnings.is_empty());
        assert_eq!(a.entries[0].uncompressed_size, Some(0x100000001));
        let p = bytes.len() - 22 - 20;
        put64(&mut bytes, p + 8, u64::MAX);
        let a = inspect(&bytes).unwrap();
        assert!(a.truncated && !a.warnings.is_empty());
        assert!(a.entries.is_empty());
    }

    #[test]
    fn zip_empty_directory_comments_and_bounded_display() {
        let mut end = [0; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        assert_eq!(inspect(&end).unwrap().declared_entries, Some(0));
        let (mut bytes, _) = zip_sample(&[b'x'; NAME_LIMIT + 2], false);
        let n = bytes.len();
        put16(&mut bytes, n - 2, 4);
        bytes.extend(b"note");
        let info = inspect(&bytes).unwrap();
        assert_eq!(info.entries[0].name.len(), NAME_LIMIT);
        assert!(info.entries[0].name_truncated);
        assert!(inspect(b"PK\x03\x04").unwrap().truncated);
        assert!(inspect(b"ordinary content").is_none());
    }

    fn ustar() -> Vec<u8> {
        let mut data = vec![0; 2048];
        data[..5].copy_from_slice(b"a.txt");
        data[124..136].copy_from_slice(b"00000000003\0");
        data[136..148].copy_from_slice(b"00000000001\0");
        data[148..156].fill(b' ');
        data[156] = b'0';
        data[257..263].copy_from_slice(b"ustar\0");
        data[345..348].copy_from_slice(b"dir");
        let sum: u64 = data[..512].iter().map(|&x| u64::from(x)).sum();
        data[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        data[512..515].copy_from_slice(b"abc");
        data
    }

    #[test]
    fn tar_checksums_sizes_names_and_padding() {
        let mut bytes = ustar();
        let a = inspect(&bytes).unwrap();
        assert_eq!(a.format, "ustar");
        assert_eq!(a.entries[0].name, "dir/a.txt");
        assert_eq!(a.entries[0].uncompressed_size, Some(3));
        assert_eq!(a.entries[0].modified_unix, Some(1));
        assert!(a.warnings.is_empty());
        bytes[1] = b'Q';
        assert!(inspect(&bytes).unwrap().truncated);
        assert!(inspect(&bytes[..264]).unwrap().truncated);
        let mut attrs = Extended::default();
        pax(b"13 path=test\n9 size=3\n", &mut attrs).unwrap();
        assert_eq!(attrs.path, Some(b"test".as_slice()));
        assert_eq!(attrs.size, Some(3));
        assert!(pax(b"0 bad\n", &mut attrs).is_err());
    }

    #[test]
    fn gzip_optional_fields_and_multiple_members() {
        let mut bytes = vec![31, 139, 8, 30, 1, 0, 0, 0, 0, 255, 1, 0, 42];
        bytes.extend(b"a\xe9\0note\0");
        let crc = crate::analysis::crc32(&bytes) as u16;
        bytes.extend(crc.to_le_bytes());
        bytes.extend([3, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        bytes.extend_from_within(..);
        let a = inspect(&bytes).unwrap();
        assert_eq!(a.entries.len(), 1);
        assert_eq!(a.entries[0].name, "aé");
        assert_eq!(a.entries[0].modified_unix, Some(1));
        assert!(a.entries[0].crc32.is_none() && a.entries[0].uncompressed_size.is_none());
        assert!(!a.warnings.is_empty());
        bytes[4] ^= 1;
        assert!(inspect(&bytes).unwrap().truncated);
    }

    #[test]
    fn corrupt_lengths_and_prefixes_do_not_panic() {
        let (bytes, start) = zip_sample(b"filename", true);
        for n in 0..=bytes.len() {
            let _ = inspect(&bytes[..n]);
        }
        for i in start..bytes.len() {
            let mut damaged = bytes.clone();
            damaged[i] ^= 0xff;
            let _ = inspect(&damaged);
        }
        for n in 0..=ustar().len() {
            let _ = inspect(&ustar()[..n]);
        }
        assert!(
            inspect(&[31, 139, 8, 8, 0, 0, 0, 0, 0, 0, 65])
                .unwrap()
                .truncated
        );
    }
}
