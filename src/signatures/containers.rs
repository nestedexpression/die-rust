//! Small, read-only adapters for metadata used by typed rule groups.
// Shared, bounded binary XML reader. This file has no GUI dependencies.
#[path = "../gui/archive_axml.rs"]
mod axml;
use super::{u16le, u32le};
use serde_json::{Value, json};
use std::io::Read;
fn u32be(d: &[u8], p: usize) -> u32 {
    d.get(p..p.saturating_add(4))
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes)
        .unwrap_or(0)
}
fn u16be(d: &[u8], p: usize) -> u16 {
    d.get(p..p.saturating_add(2))
        .and_then(|b| b.try_into().ok())
        .map(u16::from_be_bytes)
        .unwrap_or(0)
}
fn png(data: &[u8], m: &mut Value) {
    if data.len() < 33 || data.get(12..16) != Some(b"IHDR") {
        return;
    }
    let colour = match data[25] {
        0 => "Grayscale",
        2 => "RGB",
        3 => "Palette",
        4 => "Grayscale+Alpha",
        6 => "RGBA",
        _ => "Unknown",
    };
    let mut options = format!(
        "{}x{}, {} bits, {colour}",
        u32be(data, 16),
        u32be(data, 20),
        data[24]
    );
    let mut phys = None;
    let mut background = None;
    let mut p = 8;
    for _ in 0..4096 {
        let Some(head) = data.get(p..p + 8) else {
            break;
        };
        let n = u32be(head, 0) as usize;
        if p + 12 + n > data.len() {
            break;
        }
        match &head[4..] {
            b"pHYs" if n == 9 && phys.is_none() => {
                let unit = if data[p + 16] == 1 {
                    "meter"
                } else {
                    "unknown"
                };
                if u32be(data, p + 8) != 0 || u32be(data, p + 12) != 0 {
                    phys = Some(format!(
                        ", pHYs: {}x{} {unit}",
                        u32be(data, p + 8),
                        u32be(data, p + 12)
                    ));
                }
            }
            b"bKGD" if background.is_none() => {
                background = match n {
                    1 => Some(format!(", bKGD: paletteIndex={}", data[p + 8])),
                    2 => Some(format!(", bKGD: gray={}", u16be(data, p + 8))),
                    6 => Some(format!(
                        ", bKGD: rgb=({},{},{})",
                        u16be(data, p + 8),
                        u16be(data, p + 10),
                        u16be(data, p + 12)
                    )),
                    _ => None,
                };
            }
            b"IEND" => break,
            _ => {}
        }
        p += 12 + n;
    }
    if let Some(s) = phys {
        options.push_str(&s);
    }
    if let Some(s) = background {
        options.push_str(&s);
    }
    m["format_options"] = json!(options);
}
fn camera(d: &[u8]) -> String {
    let Some(tiff) = d.strip_prefix(b"Exif\0\0") else {
        return String::new();
    };
    let big = tiff.starts_with(b"MM");
    let r16 = |p| if big { u16be(tiff, p) } else { u16le(tiff, p) };
    let r32 = |p| if big { u32be(tiff, p) } else { u32le(tiff, p) };
    let start = r32(4) as usize;
    let mut names = [String::new(), String::new()];
    for j in 0..r16(start).min(1024) as usize {
        let at = start + 2 + j * 12;
        let key = r16(at);
        if !matches!(key, 271 | 272) || r16(at + 2) != 2 {
            continue;
        }
        let n = (r32(at + 4) as usize).min(1024);
        let text = if n <= 4 { at + 8 } else { r32(at + 8) as usize };
        if let Some(v) = tiff.get(text..text + n) {
            names[(key - 271) as usize] = String::from_utf8_lossy(v)
                .trim_end_matches('\0')
                .trim()
                .to_owned();
        }
    }
    if names[1].starts_with(&names[0]) {
        names[1].clone()
    } else {
        names.join(" ").trim().to_owned()
    }
}
fn jpeg(d: &[u8], m: &mut Value) {
    let mut chunks = Vec::new();
    let mut p = 2;
    let mut q = Vec::new();
    let mut cam = String::new();
    let mut comment = String::new();
    for _ in 0..4096 {
        if d.get(p) != Some(&0xff) {
            break;
        }
        while d.get(p) == Some(&0xff) {
            p += 1;
        }
        let Some(&id) = d.get(p) else {
            break;
        };
        p += 1;
        if matches!(id, 0xda | 0xd9) {
            break;
        }
        if matches!(id, 0xd0..=0xd8 | 1) {
            continue;
        }
        let n = u16be(d, p) as usize;
        let Some(data) = d.get(p + 2..p + n) else {
            break;
        };
        chunks.push(id);
        match id {
            0xe1 if cam.is_empty() => cam = camera(data),
            0xfe if comment.is_empty() => comment = String::from_utf8_lossy(data).into_owned(),
            0xdb if q.len() < 1024 * 1024 => q.extend_from_slice(data),
            _ => {}
        }
        p += n;
    }
    m["chunks"] = json!(chunks);
    m["dqt"] = json!(if q.is_empty() {
        String::new()
    } else {
        crate::analysis::md5(&q)
    });
    m["camera"] = json!(cam);
    m["comment"] = json!(comment);
}
fn pdf(d: &[u8], m: &mut Value) {
    let Some(p) = memchr::memmem::find(&d[..d.len().min(1024)], b"%PDF-") else {
        return;
    };
    let rest = &d[p + 5..];
    let n = rest
        .iter()
        .take(12)
        .take_while(|x| x.is_ascii_digit() || **x == b'.')
        .count();
    m["format_version"] = json!(String::from_utf8_lossy(&rest[..n]));
    let line = rest[n..]
        .iter()
        .take_while(|&&b| matches!(b, 10 | 13))
        .count();
    let comment = rest[n + line..].strip_prefix(b"%").unwrap_or_default();
    m["pdf_comment"] = json!(
        comment
            .iter()
            .take(128)
            .take_while(|&&b| !matches!(b, 10 | 13))
            .map(|b| format!("{b:02X}"))
            .collect::<String>()
    );
    m["encrypted"] = json!(memchr::memmem::find(d, b"/Encrypt ").is_some());
    let mut fields = json!({});
    for key in [
        "/Author",
        "/Creator",
        "/Producer",
        "/Title",
        "/Subject",
        "/Keywords",
    ] {
        let mut values = Vec::new();
        for p in memchr::memmem::find_iter(d, key.as_bytes()).take(128) {
            let mut s = &d[p + key.len()..];
            while s.first().is_some_and(|x| x.is_ascii_whitespace()) {
                s = &s[1..];
            }
            if s.first() != Some(&b'(') {
                continue;
            }
            let mut out = Vec::new();
            let mut depth = 1;
            let mut escape = false;
            for &b in s[1..].iter().take(4096) {
                if escape {
                    out.push(match b {
                        b'n' => 10,
                        b'r' => 13,
                        b't' => 9,
                        _ => b,
                    });
                    escape = false;
                    continue;
                }
                match b {
                    b'\\' => {
                        escape = true;
                        continue;
                    }
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                out.push(b);
            }
            if depth != 0 {
                continue;
            }
            let value = if let Some(stripped) = out.strip_prefix(&[0xfe, 0xff]) {
                String::from_utf16_lossy(
                    &stripped
                        .chunks_exact(2)
                        .map(|w| u16::from_be_bytes([w[0], w[1]]))
                        .collect::<Vec<_>>(),
                )
            } else {
                String::from_utf8_lossy(&out).into_owned()
            };
            if !value.is_empty() && !values.contains(&value) {
                values.push(value);
            }
        }
        fields[key] = json!(values);
    }
    m["pdf"] = fields;
}
fn zip(d: &[u8], m: &mut Value) {
    let mut records = Vec::new();
    let mut properties = json!({});
    let bound = d.len().saturating_sub(65557);
    let Some(tail) = memchr::memmem::rfind(&d[bound..], b"PK\x05\x06").map(|p| bound + p) else {
        return;
    };
    if tail + 22 > d.len() {
        return;
    }
    let entries = u16le(d, tail + 10);
    if entries > 16384 {
        return;
    }
    let mut p = u32le(d, tail + 16) as usize;
    let mut total = 0;
    for _ in 0..entries {
        if d.get(p..p + 4) != Some(b"PK\x01\x02") || p + 46 > tail {
            return;
        }
        let len = u16le(d, p + 28) as usize;
        let delta = 46 + len + u16le(d, p + 30) as usize + u16le(d, p + 32) as usize;
        total += len;
        if p + delta > tail || total > 4 * 1024 * 1024 {
            return;
        }
        let name = String::from_utf8_lossy(&d[p + 46..p + 46 + len]).into_owned();
        let method = u16le(d, p + 10);
        if records.is_empty() {
            let v = u16le(d, p + 6) & 0xff;
            m["format_version"] = json!(format!("{}.{}", v / 10, v % 10));
            m["format_options"] = json!(match method {
                0 => "Store",
                8 => "Deflate",
                12 => "BZIP2",
                14 => "LZMA",
                93 => "Zstandard",
                _ => "Unknown",
            });
        }
        let android = name == "AndroidManifest.xml" && m["group"] == "APK";
        if (android && m["android_xml"].is_null())
            || (name.eq_ignore_ascii_case("META-INF/MANIFEST.MF")
                && properties.as_object().is_some_and(|x| x.is_empty()))
        {
            let a = u32le(d, p + 42) as usize;
            let n = u32le(d, p + 20) as usize;
            let pos = a + 30 + u16le(d, a + 26) as usize + u16le(d, a + 28) as usize;
            let mut content = Vec::new();
            if n <= 1 << 20
                && d.get(a..a + 4) == Some(b"PK\x03\x04")
                && u16le(d, a + 6) & 1 == 0
                && let Some(blob) = d.get(pos..pos + n)
            {
                match method {
                    0 => content.extend_from_slice(blob),
                    8 => {
                        if flate2::read::DeflateDecoder::new(blob)
                            .take(1 << 20)
                            .read_to_end(&mut content)
                            .is_err()
                        {
                            content.clear();
                        }
                    }
                    _ => {}
                }
                let valid = matches!(method, 0 | 8)
                    && content.len() == u32le(d, p + 24) as usize
                    && crate::analysis::crc32(&content) == u32le(d, p + 16);
                if valid && android {
                    // The pinned XAndroidBinary reader decodes binary XML only.
                    // A plain-text ZIP entry is not an Android resource tree.
                    let parsed = if content.starts_with(b"\x03\0") {
                        axml::render(&content).ok()
                    } else {
                        Some(String::new())
                    };
                    if let Some(xml) = parsed {
                        m["android_xml"] = json!(xml);
                    }
                } else if valid {
                    for l in String::from_utf8_lossy(&content).lines().take(512) {
                        if let Some((k, v)) = l.split_once(": ")
                            && k.len() <= 128
                            && v.len() <= 2048
                        {
                            properties[k] = json!(v);
                        }
                    }
                }
            }
        }
        records.push(name);
        p += delta;
    }
    m["records"] = json!(records);
    m["manifest_data"] = properties;
}
pub(super) fn fill(data: &[u8], group: &str, m: &mut Value) {
    m["format_version"] = json!("");
    m["format_options"] = json!("");
    match group {
        "DEX" => {
            if let Some(version) = data.get(4..7).filter(|b| b.iter().all(u8::is_ascii_digit)) {
                m["format_version"] = json!(String::from_utf8_lossy(version));
            }
            if let Some(hash) = crate::signatures::dex::map_hash(data) {
                m["format_options"] = json!(format!("{hash:08x}"));
                m["dex_map_hash"] = json!(hash);
            }
        }
        "PNG" => png(data, m),
        "JPEG" => jpeg(data, m),
        "PDF" => pdf(data, m),
        "ZIP" | "APK" | "JAR" | "IPA" => zip(data, m),
        "JavaClass" => {
            m["format_version"] = json!(format!("{}.{}", u16be(data, 6), u16be(data, 4)));
        }
        _ => {}
    }
}
