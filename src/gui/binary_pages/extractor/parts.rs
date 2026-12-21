//! Container mode reads only the original file's backed resource or stream
//! ranges. Archive member names are display data, never destination paths.
use super::*;

struct Parts<'a> {
    source: &'a [u8],
    map: &'a Location,
    flags: Settings,
    rows: Vec<TableRow>,
    remaining: usize,
    seen: usize,
}
impl Parts<'_> {
    fn add(&mut self, at: usize, n: usize, method: &str, name: String) -> Option<()> {
        self.seen += 1;
        if self.seen > MAX_ROWS || n == 0 || n > MAX_RANGE || self.remaining == 0 {
            return None;
        }
        let stored = self.source.get(at..)?.get(..n)?;
        let mut expanded = Vec::new();
        let data = match method {
            "Deflate" | "Zlib" => {
                let max = self.remaining.min(16 << 20);
                let mut reader: Box<dyn Read + '_> = if method == "Deflate" {
                    Box::new(flate2::read::DeflateDecoder::new(stored))
                } else {
                    Box::new(flate2::read::ZlibDecoder::new(stored))
                };
                let read = reader
                    .by_ref()
                    .take((max + 1) as u64)
                    .read_to_end(&mut expanded);
                self.remaining = self.remaining.saturating_sub(expanded.len().max(n));
                if read.is_err() || expanded.len() > max {
                    return Some(());
                }
                &expanded[..]
            }
            "Store" => {
                self.remaining = self.remaining.checked_sub(n)?;
                stored
            }
            _ => return Some(()),
        };
        let (kind, info) = native(data, "Binary");
        let known = match kind.as_str() {
            "PE32" | "PE64" => Pe,
            "NE" => Ne,
            "LE" | "LX" => Le,
            "ELF32" | "ELF64" => Elf,
            "Mach-O32" | "Mach-O64" => Mach,
            "Mach-O FAT" => Fat,
            "GIF" => Gif,
            "BMP" => Bmp,
            "JPEG" => Jpeg,
            "PDF" => Pdf,
            "PNG" => Png,
            "TIFF" => Tiff,
            "7z" => Seven,
            "ZIP" | "JAR" | "APK" | "APKS" => Zip,
            "GZIP" => Gzip,
            "RAR" => Rar,
            "CAB" => Cab,
            "DEX" => Dex,
            "Java Class" => Java,
            "DjVu" => Djvu,
            "ICO" | "CUR" => Icon,
            "MP3" => Mp3,
            "MP4" => Mp4,
            "WAV" | "AVI" | "RIFF" => Riff,
            _ => Binary,
        };
        if self.flags.enabled(known) || self.flags.enabled(Binary) {
            self.rows
                .push(self.map.row(at, n, &kind, info, Some((method, name))));
        }
        Some(())
    }
    fn pe(&mut self) -> Option<()> {
        let map = extent::Pe::read(self.source)?;
        let (rva, len) = map.resource?;
        let root = map.pos(rva, len)?;
        let table = self.source.get(root..)?.get(..len)?;
        let mut stack = vec![(0usize, 0u8)];
        let mut touched = std::collections::BTreeSet::new();
        let mut count = 0usize;
        while let Some((at, level)) = stack.pop() {
            if level > 3 || !touched.insert(at) {
                continue;
            }
            let n = u16le(table, at + 12)? + u16le(table, at + 14)?;
            count = count.checked_add(n)?;
            if count > 16384 {
                return None;
            }
            let rows = table.get(at + 16..)?.get(..n * 8)?;
            let mut children = Vec::new();
            for row in rows.chunks_exact(8) {
                let ptr = u32le(row, 4)?;
                if ptr & 0x80000000 != 0 {
                    children.push((ptr & 0x7fff_ffff, level + 1));
                    continue;
                }
                let address = u32le(table, ptr)?;
                let n = u32le(table, ptr + 4)?;
                if let Some(pos) = map.pos(address, n)
                    && n > 0
                {
                    self.add(pos, n, "Store", format!("Resource ({})", self.seen))?;
                }
            }
            stack.extend(children.into_iter().rev());
        }
        Some(())
    }

    fn zip(&mut self) -> Option<()> {
        let b = self.source;
        let pos = memchr::memmem::rfind(b, b"PK\x05\x06")?;
        let count = u16le(b, pos + 10)?;
        let mut at = u32le(b, pos + 16)?;
        if count > MAX_ROWS || at.checked_add(u32le(b, pos + 12)?)? != pos {
            return None;
        }
        for _ in 0..count {
            let entry = b.get(at..)?;
            if !entry.starts_with(b"PK\x01\x02") {
                return None;
            }
            let n = u32le(entry, 20)?;
            let name_len = u16le(entry, 28)?;
            let local = u32le(entry, 42)?;
            at = at.checked_add(46 + name_len + u16le(entry, 30)? + u16le(entry, 32)?)?;
            let method = match u16le(entry, 10)? {
                0 => "Store",
                8 => "Deflate",
                _ => continue,
            };
            if n == 0 || u16le(entry, 8)? & 1 != 0 {
                continue;
            }
            let h = b.get(local..)?;
            if !h.starts_with(b"PK\x03\x04")
                || u16le(h, 8)? != u16le(entry, 10)?
                || u16le(h, 6)? & 1 != 0
            {
                continue;
            }
            let start = local.checked_add(30 + u16le(h, 26)? + u16le(h, 28)?)?;
            if start.checked_add(n)? > b.len() {
                continue;
            }
            let name =
                String::from_utf8_lossy(entry.get(46..46 + name_len.min(1024))?).into_owned();
            self.add(start, n, method, name)?;
        }
        Some(())
    }

    fn tar(&mut self) -> Option<()> {
        let mut head = 0usize;
        for _ in 0..MAX_ROWS {
            let h = self.source.get(head..)?.get(..512)?;
            if h.iter().all(|&b| b == 0) {
                break;
            }
            let oct = std::str::from_utf8(&h[124..136])
                .ok()?
                .trim_matches([' ', '\0']);
            let count = usize::from_str_radix(oct, 8).ok()?;
            let start = head.checked_add(512)?;
            if count > 0 && matches!(h[156], 0 | b'0') {
                let name =
                    String::from_utf8_lossy(h[..100].split(|&v| v == 0).next()?).into_owned();
                self.add(start, count, "Store", name)?;
            }
            head = start.checked_add(count.checked_add(511)? & !511)?;
        }
        Some(())
    }

    fn pdf(&mut self) -> Option<()> {
        let mut at = 0usize;
        for _ in 0..MAX_ROWS {
            let marker = at + memchr::memmem::find(self.source.get(at..)?, b"stream")?;
            at = marker + 6;
            if marker > 0 && self.source.get(marker - 1) == Some(&b'd') {
                continue;
            }
            let b = self.source.get(at..)?;
            if b.starts_with(b"\r\n") {
                at += 2;
            } else if matches!(b.first(), Some(b'\r' | b'\n')) {
                at += 1;
            } else {
                continue;
            }
            let dict = &self.source[marker.saturating_sub(2048)..marker];
            let Some(d) = memchr::memmem::rfind(dict, b"<<") else {
                continue;
            };
            let dict = &dict[d..];
            let Some(l) = memchr::memmem::find(dict, b"/Length") else {
                continue;
            };
            let mut digits = dict[l + 7..]
                .iter()
                .copied()
                .skip_while(u8::is_ascii_whitespace)
                .take_while(u8::is_ascii_digit);
            let mut n = 0usize;
            for digit in digits.by_ref().take(10) {
                n = n.checked_mul(10)?.checked_add((digit - b'0') as usize)?;
            }
            let next = at.checked_add(n)?;
            let tail = self.source.get(next..)?;
            let term = tail
                .strip_prefix(b"\r\n")
                .or_else(|| tail.strip_prefix(b"\n"))
                .or_else(|| tail.strip_prefix(b"\r"))
                .unwrap_or(tail);
            if n == 0 || !term.starts_with(b"endstream") {
                continue;
            }
            let deflated = memchr::memmem::find(dict, b"/FlateDecode").is_some();
            if !deflated && memchr::memmem::find(dict, b"/Filter").is_some() {
                continue;
            }
            let name = format!("Stream ({})", self.seen);
            self.add(at, n, if deflated { "Zlib" } else { "Store" }, name)?;
            at = next;
        }
        Some(())
    }
}

pub(super) fn format(
    data: &[u8],
    flags: Settings,
    label: &str,
    map: &Location,
) -> Result<Vec<TableRow>, String> {
    let mut parts = Parts {
        source: data,
        map,
        flags,
        rows: Vec::new(),
        seen: 0,
        remaining: MAX_RANGE,
    };
    match label {
        "PE32" | "PE64" => parts.pe(),
        "ZIP" | "JAR" | "APK" | "APKS" => parts.zip(),
        "PDF" => parts.pdf(),
        "tar" | "TAR" => parts.tar(),
        _ => None,
    };
    if parts.seen > MAX_ROWS || parts.remaining == 0 {
        return Err("Inspector resource or stream limit reached.".into());
    }
    Ok(parts.rows)
}
