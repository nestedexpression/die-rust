//! Bounded, read-only operations on byte slices. No code or nested file is
//! launched, and no embedded name is ever interpreted as a filesystem path.
use super::TableRow;
use std::io::Read;

pub(super) fn hex(value: usize) -> String {
    if value <= 0xffff {
        format!("{value:04x}")
    } else if value <= u32::MAX as usize {
        format!("{value:08x}")
    } else {
        format!("{value:016x}")
    }
}

include!("search_model.rs");

fn le32(data: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize)
}
fn png_span(data: &[u8]) -> Option<usize> {
    let mut at = 8;
    for n in 0..8192 {
        let size = u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize;
        let kind = data.get(at + 4..at + 8)?;
        if n == 0 && (kind != b"IHDR" || size != 13) {
            return None;
        }
        let end = at.checked_add(8)?.checked_add(size)?;
        let crc = u32::from_be_bytes(data.get(end..end + 4)?.try_into().ok()?);
        if crc != crc32fast::hash(data.get(at + 4..end)?) {
            return None;
        }
        at = end + 4;
        if kind == b"IEND" {
            return (size == 0).then_some(at);
        }
    }
    None
}
fn gif_span(data: &[u8]) -> Option<usize> {
    if !(data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) {
        return None;
    }
    let palette = |flags: u8| {
        if flags & 128 != 0 {
            3usize << (usize::from(flags & 7) + 1)
        } else {
            0
        }
    };
    let mut at = 13 + palette(*data.get(10)?);
    for _ in 0..65536 {
        match *data.get(at)? {
            0x3b => return Some(at + 1),
            0x21 => at += 2,
            0x2c => at += 11 + palette(*data.get(at + 9)?),
            _ => return None,
        }
        loop {
            let block = usize::from(*data.get(at)?);
            at += block + 1;
            if block == 0 {
                break;
            }
        }
    }
    None
}
pub(super) fn span(i: usize, tail: &[u8]) -> Option<usize> {
    let size = match i {
        0 => gif_span(tail)?,
        1 => {
            let n = le32(tail, 2)?;
            let off = le32(tail, 10)?;
            if off < 14 || off > n {
                return None;
            }
            n
        }
        2 => memchr::memmem::find(tail, b"\xff\xd9")? + 2,
        3 => {
            let end = memchr::memmem::find(tail, b"%%EOF")? + 5;
            if tail.get(end..)?.starts_with(b"\r\n") {
                end + 2
            } else if matches!(tail.get(end), Some(b'\r' | b'\n')) {
                end + 1
            } else {
                end
            }
        }
        4 => png_span(tail)?,
        5 => {
            let eocd = memchr::memmem::find(tail, b"PK\x05\x06")?;
            let n = u16::from_le_bytes(tail.get(eocd + 20..eocd + 22)?.try_into().ok()?) as usize;
            let central = le32(tail, eocd + 16)?;
            if central.checked_add(le32(tail, eocd + 12)?)? != eocd
                || tail.get(central..)?.get(..4)? != b"PK\x01\x02"
            {
                return None;
            }
            eocd + 22 + n
        }
        7 => le32(tail, 4)?.checked_add(8)?,
        _ => return None,
    };
    (size <= tail.len()).then_some(size)
}

pub(super) struct Cell {
    pub offset: usize,
    pub size: usize,
    pub entropy: f64,
    pub zero: f64,
    pub printable: f64,
    pub gradient: f64,
}

/// XVisualization uses a floating-point cursor but an *integer* length.
/// Do not redistribute remainder bytes; even a sub-byte stride has a tile.
pub(super) fn tiles(bytes: &[u8], nx: usize, ny: usize) -> Vec<Cell> {
    let count = nx.clamp(1, 1000) * ny.clamp(1, 1000);
    let stride = bytes.len() as f64 / count as f64;
    let size = stride as usize;
    let mut bins = [0u32; 256];
    let mut symbols = [0u8; 256];
    (0..count)
        .map(|i| {
            let offset = (i as f64 * stride) as usize;
            let part =
                &bytes[offset.min(bytes.len())..offset.saturating_add(size).min(bytes.len())];
            let mut sum = 0u64;
            let mut text = 0usize;
            let mut distinct = 0usize;
            for &c in part {
                let bin = &mut bins[c as usize];
                if *bin == 0 {
                    symbols[distinct] = c;
                    distinct += 1;
                }
                *bin += 1;
                sum += c as u64;
                text += usize::from(matches!(c, 8 | 10 | 13 | 32..=126));
            }
            let divisor = part.len().max(1) as f64;
            let zero = bins[0] as f64 / divisor;
            // A sparse reset avoids clearing and walking 256 counters for every
            // small tile. For dense blocks preserve the byte-order entropy sum.
            let entropy = if distinct > 64 {
                let mut h = 0.;
                for bin in &mut bins {
                    if *bin != 0 {
                        let prob = *bin as f64 / divisor;
                        h -= prob * prob.log2();
                        *bin = 0;
                    }
                }
                h
            } else {
                let mut h = 0.;
                for &symbol in &symbols[..distinct] {
                    let bin = &mut bins[symbol as usize];
                    let prob = *bin as f64 / divisor;
                    h -= prob * prob.log2();
                    *bin = 0;
                }
                h
            };
            Cell {
                offset,
                size: part.len(),
                entropy,
                zero,
                printable: text as f64 / divisor,
                gradient: sum as f64 / (divisor * 255.),
            }
        })
        .collect()
}

pub(super) fn read_span(
    report: &super::Report,
    offset: usize,
    size: usize,
) -> Result<Vec<u8>, String> {
    use std::io::Seek;
    if size > 64 * 1024 * 1024
        || offset
            .checked_add(size)
            .is_none_or(|v| v as u64 > report.stamp.len)
    {
        return Err("Selection too large or outside the file.".into());
    }
    let mut file = report.stamp.checked_file(&report.path)?;
    file.seek(std::io::SeekFrom::Start(offset as u64))
        .map_err(|e| e.to_string())?;
    let mut data = vec![0; size];
    file.read_exact(&mut data).map_err(|e| e.to_string())?;
    if super::model::Stamp::from_path(&report.path)? != report.stamp {
        return Err("File changed. Rescan before exporting.".into());
    }
    Ok(data)
}
