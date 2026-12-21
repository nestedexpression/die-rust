//! Generic, archive, image, document, and source-text NFD records.
use super::{Check, Scanner, contains, dword};
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn inspect(s: &mut Scanner<'_>) {
    let data = s.data;
    // The dedicated JPEG module uses XJpeg's format record, not the
    // generic binary header table (whose alternate EXIF row has extra info).
    if s.file.format == "JPEG" {
        let version = if data.get(6..11) == Some(b"JFIF\0") && data.len() >= 13 {
            format!("{}.{}", data[11], data[12])
        } else {
            String::new()
        };
        s.add("Format", "JPEG", &version, "", Some(0));
        return;
    }
    let header = &data[..data.len().min(150)];
    for table in ["g_binary_records", "g_archive_records"] {
        for r in s.db.table(table) {
            let limit = match r.id {
                "ZIP" => 22,
                "GZIP" | "XAR" | "LZFSE" | "BZIP2" => 9,
                "CAB" | "MACHOFAT" => 30,
                "ZLIB" | "XZ" | "PDB" | "MICROSOFTLINKERDATABASE" | "7Z" => 32,
                "BORLANDDEBUGINFO" => 16,
                "COFF" => 76,
                "MICROSOFTACCESS" => 128,
                "WINDOWSICON" | "WINDOWSCURSOR" => 20,
                "WINDOWSBITMAP" => 40,
                "SHELL" => continue,
                _ => 8,
            };
            if data.len() < limit
                || !matches!(&r.check, Check::Pattern(p) if p.matches(header,s.file,0))
            {
                continue;
            }
            let mut ver = r.version.to_owned();
            let dimensions;
            let detail = if r.id == "PNG" {
                let number = |p| dword(data, p).unwrap_or_default().swap_bytes();
                dimensions = format!("{}x{}", number(16), number(20));
                &dimensions
            } else {
                r.info
            };
            match r.id {
                "PDF" => ver = String::from_utf8_lossy(&data[5..8]).into_owned(),
                "DEX" => ver = String::from_utf8_lossy(&data[4..7]).into_owned(),
                "SWF" => ver = data[3].to_string(),
                "JPEG" if data.get(6..11) == Some(b"JFIF\0") && data.len() >= 13 => {
                    ver = format!("{}.{:02}", data[11], data[12])
                }
                "WINDOWSBITMAP" => {
                    if dword(data, 2).is_none_or(|n| n as usize > data.len()) {
                        continue;
                    }
                    ver = match dword(data, 14) {
                        Some(40) => "3",
                        Some(108) => "4",
                        Some(124) => "5",
                        _ => continue,
                    }
                    .into();
                }
                "MACHOFAT" if s.file.format != "MACHOFAT" => continue,
                "JAVACOMPILEDCLASS" if s.file.format == "MACHOFAT" => continue,
                "WINAUTH" if dword(data, 0).is_none_or(|n| n as usize != data.len()) => continue,
                _ => {}
            }
            s.add(r.kind, s.db.name(r.id), &ver, detail, Some(0));
        }
    }
    if data.get(257..262) == Some(b"ustar") && data.len() >= 512 {
        s.add("Format", "TAR", "", "", Some(0));
    }
    if s.file.format == "PDF" {
        pdf(s);
    }
    if s.file.format == "ISO9660" {
        s.add("Format", s.db.name("ISO9660"), "", "", Some(0));
    }
    // A structured plain-text document can carry both format records.
    // The upstream binary handler only clears source detections for PDF,
    // and removes the text format from archive containers.
    if s.results.is_empty()
        || s.results
            .iter()
            .any(|r| r.name == "PDF" || r.name == "Rich Text Format")
    {
        text(s);
    }
}

fn pdf(s: &mut Scanner<'_>) {
    // Metadata from literal strings in the initial document objects only.
    let prefix = &s.data[..s.data.len().min(1024 * 1024)];
    for key in [b"/Producer".as_slice(), b"/Creator"] {
        let Some(p) = memchr::memmem::find(prefix, key) else {
            continue;
        };
        let tail = &prefix[p + key.len()..];
        let Some(start) = tail.iter().position(|b| !b.is_ascii_whitespace()) else {
            continue;
        };
        if tail.get(start) != Some(&b'(') {
            continue;
        }
        let text = &tail[start + 1..];
        let Some(stop) = text.iter().take(512).position(|b| *b == b')') else {
            continue;
        };
        let Ok(value) = std::str::from_utf8(&text[..stop]) else {
            continue;
        };
        if !value.is_empty() && !value.chars().any(char::is_control) {
            s.add("Tool", value, "", "", Some(p));
        }
    }
    if contains(prefix, b"/Encrypt") && contains(prefix, b"/Standard") {
        s.add(
            "Protector",
            "PDF Standard security handler",
            "",
            "Encrypted",
            None,
        );
    }
}

// Sampling limits and thresholds match the pinned XBinary text tests.
fn wide_encoding(data: &[u8]) -> Option<bool> {
    if data.starts_with(b"\xff\xfe") {
        return Some(false);
    }
    if data.starts_with(b"\xfe\xff") {
        return Some(true);
    }
    let sample = &data[..data.len().min(512)];
    if sample.len() <= 4 || !sample.contains(&0) {
        return None;
    }
    let mut even = 0;
    let mut odd = 0;
    let mut printable = 0;
    for (i, &byte) in sample.iter().enumerate() {
        match byte {
            0 if i % 2 == 0 => even += 1,
            0 => odd += 1,
            32..=126 => printable += 1,
            _ => {}
        }
    }
    if (even + odd) * 10 < sample.len() * 3 || printable * 10 < sample.len() * 3 {
        return None;
    }
    // The upstream enum labels follow this convention even on BOM-less data.
    if even > 2 * odd {
        return Some(false);
    }
    if odd > 2 * even {
        return Some(true);
    }
    let mut le = 0;
    let mut be = 0;
    for pair in sample.as_chunks::<2>().0 {
        match pair {
            [32..=126, 0] => le += 1,
            [0, 32..=126] => be += 1,
            _ => {}
        }
    }
    (le != be).then_some(be > le)
}

fn utf8_text(data: &[u8]) -> bool {
    let b = &data[..data.len().min(8192)];
    let bom = b.starts_with(b"\xef\xbb\xbf");
    let payload = if bom { &b[3..] } else { b };
    if payload.is_empty() || payload.contains(&0) || (!bom && payload.is_ascii()) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(payload) else {
        return false;
    };
    if bom {
        return true;
    }
    let mut n = 0;
    let mut multi = 0;
    let mut ascii = 0;
    for ch in text.chars() {
        n += 1;
        if !ch.is_ascii() {
            multi += 1;
        } else if ch >= ' ' || matches!(ch, '\t' | '\n' | '\r') {
            ascii += 1;
        }
    }
    multi * 20 > n && ascii * 10 >= n * 7
}

fn plain_text(data: &[u8]) -> bool {
    let sample = &data[..data.len().min(32768)];
    if sample.is_empty() || sample.starts_with(b"\xef\xbb\xbf") || sample.contains(&0) {
        return false;
    }
    let mut extended = 0;
    let mut control = 0;
    for &byte in sample {
        match byte {
            b'\t' | b'\r' | b'\n' | 32..=126 => {}
            128..=255 => extended += 1,
            _ => control += 1,
        }
    }
    extended * 2 <= sample.len() && control * 20 <= sample.len()
}

fn script(s: &mut Scanner<'_>, text: &str) {
    if let Some(line) = text
        .lines()
        .next()
        .and_then(|l| l.trim().strip_prefix("#!"))
    {
        let mut words = line.split_whitespace();
        let mut command = words.next().unwrap_or("").rsplit('/').next().unwrap_or("");
        if command == "env" {
            command = words.next().unwrap_or("");
        }
        let mut label = command.to_ascii_lowercase();
        if label.ends_with(".exe") {
            label.truncate(label.len() - 4);
        }
        if label == "sh" {
            label = "Shell".into();
        }
        if let Some(first) = label.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        if label.len() < 128 && !label.chars().any(char::is_control) {
            s.add("Script", &label, "", "", Some(0));
        }
    }
}
fn text(s: &mut Scanner<'_>) {
    let b = &s.data[..s.data.len().min(4096)];
    let utf8 = utf8_text(s.data);
    let decoded;
    let text = if let Some(be) = wide_encoding(b) {
        decoded = String::from_utf16_lossy(
            &b[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&pair| {
                    if be {
                        u16::from_be_bytes(pair)
                    } else {
                        u16::from_le_bytes(pair)
                    }
                })
                .take_while(|&v| v != 0)
                .collect::<Vec<_>>(),
        );
        decoded.as_str()
    } else if utf8 || plain_text(s.data) {
        let raw = b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b);
        decoded = String::from_utf8_lossy(raw).into_owned();
        decoded.as_str()
    } else {
        // A self-extracting script may have binary data after the first line.
        if b.starts_with(b"#!") {
            let line = b
                .split(|&v| v == b'\n' || v == 0)
                .next()
                .unwrap_or_default();
            if let Ok(line) = std::str::from_utf8(line) {
                script(s, line);
            }
        }
        return;
    };
    let newline = match b.iter().position(|v| *v == b'\n') {
        Some(i) if i > 0 && b[i - 1] == b'\r' || b.get(i + 1) == Some(&b'\r') => "CRLF",
        Some(_) => "LF",
        None if b.contains(&b'\r') => "CR",
        _ => "",
    };
    s.add(
        "Format",
        if utf8 { "UTF-8 text" } else { "Plain text" },
        "",
        newline,
        Some(0),
    );
    if s.results.iter().any(|r| r.name == "PDF") {
        return;
    }
    // Do not compile or run a regex whose required literal is absent.
    if !text.contains(['#', '<'])
        && !["class", "virtual", "public:", "private:", "template"]
            .iter()
            .any(|word| text.contains(word))
    {
        return;
    }
    static HTML: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?im)^<\s*(?:!DOCTYPE\s+)?html\b[^>]*>").unwrap());
    static HEADER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)^#ifndef\s+(\w+)[^\r\n]*\s+^#define\s+(\w+)\b").unwrap());
    static CPP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?m)^(?:class\b|virtual\b|public:|private:|template\b)").unwrap()
    });
    static INCLUDE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?m)^#include\s+["<].*?[>"]"#).unwrap());
    static XML: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"version="(.*?)""#).unwrap());
    let is_header = text.contains("#ifndef")
        && HEADER
            .captures_iter(text)
            .any(|c| c.get(1).map(|v| v.as_str()) == c.get(2).map(|v| v.as_str()))
        || text.contains("#pragma once")
        || text.contains("#pragma hdrstop");
    let has_include = text.contains("#include");
    let is_cpp = CPP.is_match(text) && !text.contains(" def ")
        || has_include && INCLUDE.find_iter(text).any(|m| !m.as_str().contains('.'));
    if is_header
        || is_cpp
        || has_include && INCLUDE.is_match(text)
        || text.lines().any(|line| line.starts_with("#define "))
    {
        s.add(
            "Source code",
            if is_cpp { "C++" } else { "C/C++" },
            "",
            if is_header { "header" } else { "" },
            None,
        );
    }
    if text.contains('<') && HTML.is_match(text) {
        s.add("Source code", "HTML", "", "", None);
    }
    if text.contains("import ")
        && text.contains("class ")
        && text.contains("self")
        && text.contains(" def ")
    {
        s.add("Source code", "Python", "", "", None);
    }
    if text.starts_with("<?xml") {
        let version = XML
            .captures(text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
            .unwrap_or("");
        s.add("Source code", "XML", version, "", None);
    }
    if text.starts_with("<?php") {
        s.add("Source code", "PHP", "", "", None);
    }
    script(s, text);
}
