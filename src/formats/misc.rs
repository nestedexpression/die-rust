//! Other DiE database families. Container identification reads directory
//! metadata only; no compressed payload is extracted or executed.
use super::{FileInfo, MAX_SECTIONS, View, text};

pub(super) fn read(v: View<'_>) -> FileInfo {
    let b = v.bytes;
    let has = |magic: &[u8]| b.starts_with(magic);
    if (has(b"PK\x03\x04") && b.len() >= 30)
        || (has(b"PK\x05\x06") && b.len() >= 22 && b[4..20].iter().all(|n| *n == 0))
        || (has(b"PK\x07\x08PK\x03\x04") && b.len() >= 34)
    {
        return zip(v);
    }
    if has(b"dex\n")
        && b.get(4..7).is_some_and(|n| n >= b"035".as_slice())
        && b.get(7) == Some(&0)
        && b.get(4..7)
            .is_some_and(|x| x.iter().all(u8::is_ascii_digit))
    {
        return dex(v);
    }
    if has(b"\x89PNG\r\n\x1a\n") {
        return png(v);
    }
    if has(b"\xff\xd8\xff")
        && let Some(n) = (View { be: true, ..v }).u16(4)
        && n >= 2
        && usize::from(n) <= v.len() - 4
        && (matches!(b.get(3), Some(0xe0)) && b.get(6..11) == Some(b"JFIF\0")
            || matches!(b.get(3), Some(0xe1)) && b.get(6..12) == Some(b"Exif\0\0")
            || b.windows(2).any(|s| s == b"\xff\xd9")
                && b.windows(2).any(|s| s == b"\xff\xc0" || s == b"\xff\xc2"))
    {
        return FileInfo::new("JPEG");
    }
    if has(b"%PDF-")
        || b.get(..b.len().min(1024))
            .is_some_and(|s| s.windows(5).any(|p| p == b"%PDF-"))
    {
        return FileInfo::new("PDF");
    }
    if has(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        && b.len() >= 512
        && v.u16(28) == Some(0xfffe)
        && matches!(
            (v.u16(26), v.u16(30)),
            (Some(3), Some(9)) | (Some(4), Some(12))
        )
    {
        return FileInfo::new("CFBF");
    }
    if has(b"Rar!\x1a\x07\x00") && b.get(9) == Some(&0x73)
        || has(b"Rar!\x1a\x07\x01\x00") && b.get(12).is_some_and(|x| *x != 0) && b.len() >= 16
        || has(b"RE~^") && b.len() >= 8
    {
        return FileInfo::new("RAR");
    }
    if b.get(0x8001..0x8006) == Some(b"CD001") || b.get(0x9311..0x9316) == Some(b"CD001") {
        return FileInfo::new("ISO9660");
    }
    if b.get(510..512) == Some(b"\x55\xaa")
        && matches!(v.u16(11), Some(512 | 1024 | 2048 | 4096))
        && b[13].is_power_of_two()
        && b[16] != 0
        && (matches!(b.get(54..62), Some(b"FAT12   " | b"FAT16   " | b"FAT     "))
            || b.get(82..90) == Some(b"FAT32   "))
    {
        return FileInfo::new("FAT");
    }
    if b.len() >= 9 && (has(b"\0\0\x03\xf3") || has(b"\0\0\x03\xe7")) {
        let mut info = FileInfo::new("Amiga");
        info.architecture = Some("M68K".into());
        info.bitness = Some(32);
        return info;
    }
    if has(b"\x60\x1a") && b.len() >= 28 {
        let view = View { be: true, ..v };
        let code = u64::from(view.u32(2).unwrap());
        let data = u64::from(view.u32(6).unwrap());
        {
            let mut info = FileInfo::new("GEMDOS");
            info.architecture = Some("M68K".into());
            info.bitness = Some(32);
            info.entry_offset = (code > 0 && b.len() > 28).then_some(28);
            info.entry_address = info.entry_offset.map(|_| 0);
            info.section(b, "TEXT".into(), 28, code, 0);
            info.section(b, "DATA".into(), 28 + code, data, code);
            return info;
        }
    }
    if has(b"\x0e\x0f") && b.len() >= 10 {
        let view = View { be: true, ..v };
        if matches!(view.u16(2), Some(1..=36))
            && matches!(view.u16(4), Some(0..=1))
            && view.u16(6) <= view.u16(8)
            && view
                .u16(10)
                .is_some_and(|n| n > 0 && usize::from(n) <= b.len() - 12)
        {
            return FileInfo::new("MSA");
        }
    }
    if b.get(2..4) == Some(b"\r\n") && v.u16(0).and_then(pyc_version).is_some() && b.len() >= 12 {
        let mut info = FileInfo::new("PYC");
        info.architecture = Some("Python bytecode".into());
        return info;
    }
    if b.get(257..262) == Some(b"ustar") && has(b"package/package.json\0") {
        return FileInfo::new("NPM");
    }
    // Upstream routes GIF, BMP, gzip, xz, tar and similar data through
    // db/Binary. Their specific type is a detection, not a primary filetype.
    FileInfo::new("Binary")
}

// The 4.1.0 scanner recognises these CPython magic words, not the
// intervening integers. Unknown words must keep the file on Binary rules.
pub(super) fn pyc_version(magic: u16) -> Option<&'static str> {
    Some(match magic {
        3000 => "3000",
        3111 => "3.0a4",
        3131 => "3.0b1",
        3141 => "3.1a1",
        3151 => "3.1a1",
        3160 => "3.2a1",
        3170 => "3.2a2",
        3180 => "3.2a3",
        3190 => "3.3a1",
        3200 => "3.3a1",
        3210 => "3.3a1",
        3220 => "3.3a2",
        3230 => "3.3a4",
        3250 => "3.4a1",
        3260 => "3.4a1",
        3270 => "3.4a1",
        3280 => "3.4a1",
        3290 => "3.4a4",
        3300 => "3.4a4",
        3310 => "3.4rc2",
        3320 => "3.5a1",
        3330 => "3.5b1",
        3340 => "3.5b2",
        3350 => "3.5b3",
        3351 => "3.5.2",
        3360 => "3.6a0",
        3361 => "3.6a1",
        3370..=3372 => "3.6a2",
        3373 => "3.6b1",
        3375..=3377 => "3.6b1",
        3378 => "3.6b2",
        3379 => "3.6rc1",
        3390 => "3.7a1",
        3391 => "3.7a2",
        3392 => "3.7a4",
        3393 => "3.7b1",
        3394 => "3.7b5",
        3400..=3401 => "3.8a1",
        3410 => "3.8a1",
        3411..=3412 => "3.8b2",
        3413 => "3.8b4",
        3420..=3422 => "3.9a0",
        3423..=3425 => "3.9a2",
        3430..=3431 => "3.10a1",
        3432..=3433 => "3.10a2",
        3434 => "3.10a6",
        3435 => "3.10a7",
        3436..=3439 => "3.10b1",
        3450..=3461 => "3.11a1",
        3462 => "3.11a2",
        3463..=3465 => "3.11a3",
        3466..=3474 => "3.11a4",
        3475..=3485 => "3.11a5",
        3486..=3491 => "3.11a6",
        3492..=3494 => "3.11a7",
        3495 => "3.11b4",
        3500..=3509 => "3.12a1",
        3510..=3512 => "3.12a2",
        3513..=3514 => "3.12a4",
        3515..=3517 => "3.12a5",
        3518..=3520 => "3.12a6",
        3521..=3524 => "3.12a7",
        3525..=3531 => "3.12b1",
        3550..=3568 => "3.13a1",
        3569 => "3.13a5",
        3570 => "3.13a6",
        3571 => "3.13b1",
        3600 => "3.14 will start with",
        _ => return None,
    })
}

// PNG chunk boundaries are always big-endian and include a trailing CRC.
fn png(mut v: View<'_>) -> FileInfo {
    let mut info = FileInfo::new("PNG");
    v.be = true;
    let mut offset = 8;
    for _ in 0..MAX_SECTIONS {
        let Some(row) = v.at(offset) else { break };
        let Some(size) = row.u32(0).map(|n| n as usize) else {
            break;
        };
        if row.len().saturating_sub(12) < size || row.len() < 12 {
            break;
        }
        let kind = row.fixed(4, 4);
        if offset == 8
            && (kind != "IHDR"
                || size != 13
                || row.u32(8) == Some(0)
                || row.u32(12) == Some(0)
                || row.u32(21) != Some(crc32fast::hash(&row.bytes[4..21])))
        {
            break;
        }
        let last = kind == "IEND";
        info.section(v.bytes, kind, (offset + 8) as u64, size as u64, 0);
        if last {
            let has_data = info.sections.iter().any(|s| s.name == "IDAT" && s.size > 0);
            let palette_ok = v.bytes.get(25) != Some(&3)
                || info
                    .sections
                    .iter()
                    .any(|s| s.name == "PLTE" && s.size >= 3);
            if size == 0 && has_data && palette_ok {
                return info;
            }
            break;
        }
        offset += size + 12;
    }
    FileInfo::new("Binary")
}

fn dex(mut v: View<'_>) -> FileInfo {
    let mut info = FileInfo::new("DEX");
    info.architecture = Some("Dalvik".into());
    v.be = v.u32(40) == Some(0x78563412);
    if v.len() >= 112 {
        for (i, (name, width)) in [
            ("string_ids", 4u64),
            ("type_ids", 4),
            ("proto_ids", 12),
            ("field_ids", 8),
            ("method_ids", 8),
            ("class_defs", 32),
            ("data", 1),
        ]
        .iter()
        .enumerate()
        {
            let count = u64::from(v.u32(56 + i * 8).unwrap());
            let off = u64::from(v.u32(60 + i * 8).unwrap());
            if count > 0 && off != 0 {
                info.section(v.bytes, (*name).into(), off, count * width, 0);
            }
        }
    }
    info
}

// See PKWARE APPNOTE.TXT sections 4.3.12-16. Prefer the directory (even
// when local entries use data descriptors) and fall back to complete local
// records when presented with a prefix or an interrupted download.
fn central(v: View<'_>) -> Option<View<'_>> {
    let start = v.len().saturating_sub(22 + 65535);
    let tail = v.at(start)?;
    let rel = tail
        .bytes
        .windows(4)
        .enumerate()
        .rev()
        .find_map(|(p, magic)| {
            if magic != b"PK\x05\x06" {
                return None;
            }
            let end = tail.at(p)?;
            (22 + usize::from(end.u16(20)?) == end.len()).then_some(p)
        })?;
    let end = tail.at(rel)?;
    let mut offset = u64::from(end.u32(16)?);
    let mut size = u64::from(end.u32(12)?);
    if offset == u64::from(u32::MAX) || size == u64::from(u32::MAX) {
        let locator = v.get((start + rel).checked_sub(20)?, 20)?;
        if !locator.bytes.starts_with(b"PK\x06\x07") {
            return None;
        }
        let zip64 = v.block(locator.u64(8)?, 56)?;
        if !zip64.bytes.starts_with(b"PK\x06\x06") {
            return None;
        }
        offset = zip64.u64(48)?;
        size = zip64.u64(40)?;
    }
    let dir = v.block(offset, size)?;
    dir.bytes.starts_with(b"PK\x01\x02").then_some(dir)
}

// The report lists each compression method once, ordered by method ID.
// It uses the central directory and excludes empty entries. This only reads
// descriptors; no archive data is decompressed or decrypted.
pub(super) fn zip_details(v: View<'_>) -> Option<String> {
    let mut encrypted = v.u16(6).is_some_and(|f| f & 1 != 0) || v.u16(8) == Some(99);
    let mut methods = std::collections::BTreeMap::new();
    if let Some(mut rows) = central(v) {
        for _ in 0..MAX_SECTIONS {
            let Some(row) = rows.get(0, 46) else { break };
            if !row.bytes.starts_with(b"PK\x01\x02") {
                break;
            }
            let n = 46
                + usize::from(row.u16(28)?)
                + usize::from(row.u16(30)?)
                + usize::from(row.u16(32)?);
            let Some(next) = rows.at(n) else { break };
            rows = next;
            let flags = row.u16(8)?;
            let method = row.u16(10)?;
            encrypted |= flags & 1 != 0 || method == 99;
            if row.u32(24) == Some(0) {
                continue;
            }
            let label = match method {
                0 => "Store",
                1 => "Shrink",
                2 => "Reduce 1",
                3 => "Reduce 2",
                4 => "Reduce 3",
                5 => "Reduce 4",
                6 => match flags & 6 {
                    0 => "Imploded 4K/2",
                    2 => "Imploded 8K/2",
                    4 => "Imploded 4K/3",
                    _ => "Imploded 8K/3",
                },
                8 => "Deflate",
                9 => "Deflate64",
                12 => "Bzip2",
                14 => "LZMA",
                93 => "Zstandard",
                95 => "XZ",
                96 => "WinZip JPEG",
                97 => "WavPack",
                98 => "PPMD8",
                99 => "ZIP AES",
                _ => "Unknown",
            };
            methods.insert(method, label);
        }
    }
    let names = encrypted
        .then_some("Encrypted")
        .into_iter()
        .chain(methods.into_values())
        .collect::<Vec<_>>();
    (!names.is_empty()).then(|| names.join(", "))
}

fn zip(v: View<'_>) -> FileInfo {
    let mut info = FileInfo::new("ZIP");
    let directory = central(v);
    let mut rows = directory.unwrap_or(v);
    let mut manifest = false;
    let mut jar = false;
    let mut ipa = false;
    for _ in 0..MAX_SECTIONS {
        let (header, name_len, extra_len, comment_len, data, size) = if directory.is_some() {
            let Some(row) = rows.get(0, 46) else { break };
            if !row.bytes.starts_with(b"PK\x01\x02") {
                break;
            }
            let local = row.u32(42).unwrap() as usize;
            let Some(lh) = v.get(local, 30) else { break };
            if !lh.bytes.starts_with(b"PK\x03\x04") {
                break;
            }
            let start =
                local + 30 + usize::from(lh.u16(26).unwrap()) + usize::from(lh.u16(28).unwrap());
            (
                46,
                row.u16(28).unwrap(),
                row.u16(30).unwrap(),
                row.u16(32).unwrap(),
                start,
                row.u32(20).unwrap() as usize,
            )
        } else {
            let Some(row) = rows.get(0, 30) else { break };
            if !row.bytes.starts_with(b"PK\x03\x04") {
                break;
            }
            let start = v.len() - rows.len()
                + 30
                + usize::from(row.u16(26).unwrap())
                + usize::from(row.u16(28).unwrap());
            (
                30,
                row.u16(26).unwrap(),
                row.u16(28).unwrap(),
                0,
                start,
                row.u32(18).unwrap() as usize,
            )
        };
        let Some(path) = rows.get(header, usize::from(name_len)) else {
            break;
        };
        let name = text(&path.bytes[..path.len().min(super::MAX_STRING)]);
        manifest |= name == "AndroidManifest.xml";
        jar |= name.eq_ignore_ascii_case("META-INF/MANIFEST.MF");
        ipa |= name.starts_with("Payload/") && name.ends_with(".app/Info.plist");
        if data > v.len() {
            break;
        }
        info.section(v.bytes, name, data as u64, size as u64, 0);
        let step =
            header + usize::from(name_len) + usize::from(extra_len) + usize::from(comment_len);
        let Some(step) = step.checked_add(if directory.is_some() { 0 } else { size }) else {
            break;
        };
        let Some(next) = rows.at(step) else { break };
        rows = next;
    }
    info.format = if manifest {
        "APK"
    } else if ipa {
        "IPA"
    } else if jar {
        "JAR"
    } else {
        "ZIP"
    }
    .into();
    info
}

/// Fast native hint for files whose primary DiE parser is generic Binary.
/// These are magic-based hints, not substitutes for complete rule evaluation.
pub fn content_hint(b: &[u8]) -> Option<&'static str> {
    let v = View::le(b);
    let has = |magic: &[u8]| b.starts_with(magic);
    Some(if has(b"GIF87a") || has(b"GIF89a") {
        "GIF"
    } else if has(b"II*\x00") || has(b"MM\0*") || has(b"II+\x00") || has(b"MM\0+") {
        "TIFF"
    } else if has(b"BM") && b.len() >= 26 && v.u32(10) >= Some(14) {
        "BMP"
    } else if has(b"RIFF") && b.get(8..12) == Some(b"WEBP") {
        "WebP"
    } else if has(b"RIFF") && b.get(8..12) == Some(b"WAVE") {
        "WAVE"
    } else if has(b"RIFF") && b.get(8..12) == Some(b"AVI ") {
        "AVI"
    } else if matches!(b.get(..4), Some(b"\0\0\x01\0" | b"\0\0\x02\0"))
        && v.u16(4).is_some_and(|n| n > 0 && n <= 1024)
        && v.u32(18).is_some_and(|n| n >= 22 && (n as usize) < b.len())
    {
        if b[2] == 1 { "ICO" } else { "CUR" }
    } else if b.get(4..12) == Some(b"ftypavif") {
        "AVIF"
    } else if matches!(b.get(4..12), Some(b"ftypheic" | b"ftypheix" | b"ftypmif1")) {
        "HEIF"
    } else if has(b"\x1f\x8b\x08") {
        "GZIP"
    } else if has(b"7z\xbc\xaf'\x1c") {
        "7-Zip"
    } else if has(b"BZh") {
        "BZip2"
    } else if has(b"\xfd7zXZ\x00") {
        "XZ"
    } else if b.get(257..262) == Some(b"ustar") {
        "TAR"
    } else if has(b"MSCF\0\0\0\0") {
        "Microsoft Cabinet"
    } else if has(b"!<arch>\n") {
        "ar"
    } else if has(b"(\xb5/\xfd") {
        "Zstandard"
    } else if has(b"\x04\x22\x4d\x18") {
        "LZ4"
    } else if has(b"\x1f\x9d") {
        "compress"
    } else if has(b"070701") || has(b"070702") || has(b"070707") {
        "cpio"
    } else if has(b"\0asm\x01\0\0\0") {
        "WebAssembly"
    } else if has(b"{\\rtf") {
        "Rich Text Format"
    } else if has(b"SQLite format 3\0") {
        "SQLite 3"
    } else if has(b"fLaC") {
        "FLAC"
    } else if has(b"OggS\0") {
        "Ogg"
    } else if has(b"ID3") {
        "ID3"
    } else if has(b"<?xml") {
        "XML"
    } else if has(b"#!") {
        "Script"
    } else {
        return None;
    })
}
