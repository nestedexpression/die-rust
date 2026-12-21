//! Independent, native NFD scanner. The embedded records are transcribed from
//! the SpecAbstract revision pinned by DiE 4.1.0; see nfd/NOTICE.md.
//!
//! No target is executed or loaded as a library. This module has no path to
//! the DiE, PEiD, or YARA scanners and does not require the Qt executables.
use crate::formats::{self, FileInfo};
use catalog::{Catalog, Check, Rule};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::{AtomicBool, Ordering},
};

mod binary;
mod catalog;
mod dex;
mod executables;
mod managed;
mod pattern;
mod pe;
#[cfg(test)]
mod tests;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct NfdMatch {
    pub kind: String,
    pub name: String,
    pub version: String,
    pub info: String,
    pub offset: Option<usize>,
}

/// Number of rows imported, including auxiliary and superseded tables. This
/// is intentionally not a count of the upstream C++ procedural handlers.
pub fn record_count() -> Result<usize, String> {
    Ok(Catalog::instance().len())
}

/// Local scan switches. Recursive extraction, including aggressive archive
/// traversal and the first-wrapper policy, is owned by the outer scan driver.
/// The two borrowed caches must describe this same input, never a parent file.
#[derive(Clone, Copy, Debug, Default)]
pub struct NfdOptions<'a> {
    pub deep: bool,
    pub heuristic: bool,
    pub verbose: bool,
    pub all_types: bool,
    pub sort: bool,
    pub metadata: Option<&'a formats::PeMetadata>,
    pub file_info: Option<&'a BTreeMap<String, String>>,
    pub cancel: Option<&'a AtomicBool>,
}

struct Scanner<'a> {
    options: NfdOptions<'a>,
    data: &'a [u8],
    file: &'a FileInfo,
    db: &'static Catalog,
    results: Vec<NfdMatch>,
}

pub fn scan(data: &[u8], info: &FileInfo) -> Result<Vec<NfdMatch>, String> {
    scan_with_options(data, info, &NfdOptions::default())
}

pub fn scan_with_options(
    data: &[u8],
    info: &FileInfo,
    options: &NfdOptions<'_>,
) -> Result<Vec<NfdMatch>, String> {
    if options.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err("Scan cancelled".into());
    }
    let mut s = Scanner {
        options: *options,
        data,
        file: info,
        db: Catalog::instance(),
        results: Vec::new(),
    };
    match info.format.as_str() {
        "PE" => pe::inspect(&mut s),
        "ELF" | "MACH" | "MSDOS" | "DOS4G" | "DOS16M" | "NE" | "LE" | "LX" | "COM" | "Amiga" => {
            executables::inspect(&mut s)
        }
        "DEX" => dex::inspect(&mut s),
        "APK" | "APKS" | "JAR" | "ZIP" | "IPA" | "JavaClass" => managed::inspect(&mut s),
        "MACHOFAT" => s.prefix("g_archive_records", 0),
        _ if data.starts_with(b"BSJB") => managed::standalone(&mut s),
        _ => binary::inspect(&mut s),
    }
    if s.cancelled() {
        return Err("Scan cancelled".into());
    }
    let mut languages = BTreeSet::new();
    for r in &s.results {
        if matches!(
            r.kind.as_str(),
            "Compiler" | "Linker" | "Library" | "Packer" | "Tool"
        ) && let Some(language) = s.db.language(&r.name)
        {
            languages.insert(if r.info.contains("Objective-C") {
                "Objective-C"
            } else {
                language
            });
        }
    }
    if languages.contains("C++") && languages.contains("C") {
        languages.insert("C/C++");
    }
    if languages.contains("C/C++") {
        languages.remove("C");
        languages.remove("C++");
    }
    for lang in languages {
        s.add("Language", lang, "", "", None);
    }
    s.results
        .sort_by_key(|r| (rank(&r.kind), s.db.name_rank(&r.name)));
    if options.sort {
        s.results.sort_by_key(|r| priority(&r.kind));
    }
    Ok(s.results)
}

// XScanEngine::typeToPrio orders categories, not names. Preserve the NFD
// QMap order inside ties; presentation sorting is optional.
fn priority(kind: &str) -> u16 {
    match kind.trim_start_matches(['!', '~']) {
        "Operation system" | "Virtual machine" => 10,
        "Format" => 12,
        "Platform" | "DOS extender" => 14,
        "Linker" => 20,
        "Compiler" => 30,
        "Language" => 40,
        "Library" => 50,
        "Tool" | "PE tool" | "Sign tool" | "APK tool" => 60,
        "Protector" | "Cryptor" | "Crypter" | "Virus" | "Malware" | "Trojan" | "Corrupted data"
        | "Personal data" | "Author" => 70,
        ".NET obfuscator" | "APK obfuscator" | "JAR obfuscator" => 80,
        "Dongle protection" | "Protection" => 90,
        "Packer" | ".NET compressor" => 100,
        "Joiner" => 110,
        "SFX" | "Installer" => 120,
        "Debug data" => 200,
        _ => 1000,
    }
}

fn rank(kind: &str) -> usize {
    let kind = kind.trim_start_matches(['!', '~']);
    const ORDER: &[&str] = &[
        "Operation system",
        "Virtual machine",
        "Format",
        "DOS extender",
        "Linker",
        "Compiler",
        "Language",
        "Library",
        "Tool",
        "Packer",
        "SFX",
        "Protector",
        "APK obfuscator",
        ".NET obfuscator",
        ".NET compressor",
        "Dongle protection",
        "Sign tool",
        "Installer",
        "Joiner",
        "PE tool",
        "Source code",
        "Script",
        "Archive",
        "Certificate",
        "Debug data",
        "Installer data",
        "SFX data",
        "Protector data",
        "Library data",
        "Resource",
        "Database",
        "Image",
    ];
    ORDER.iter().position(|k| *k == kind).unwrap_or(ORDER.len())
}

impl Scanner<'_> {
    fn cancelled(&self) -> bool {
        self.options
            .cancel
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
    }

    fn add(&mut self, kind: &str, name: &str, version: &str, detail: &str, offset: Option<usize>) {
        if name.is_empty() || self.results.len() >= 1024 {
            return;
        }
        // Most files yield only one to six results. Avoid duplicating name
        // and category strings in a separate set, and allow removed rows to
        // be promoted again by a later, more specific handler.
        if let Some(previous) = self
            .results
            .iter_mut()
            .find(|r| r.kind == kind && r.name == name)
        {
            if previous.version.is_empty() && !version.is_empty() {
                previous.version = version.to_owned();
                if !detail.is_empty() {
                    previous.info = detail.to_owned();
                }
            }
        } else {
            self.results.push(NfdMatch {
                kind: kind.into(),
                name: name.into(),
                version: version.into(),
                info: detail.into(),
                offset: offset.filter(|&o| o < self.data.len()),
            });
        }
    }

    fn emit(&mut self, r: &Rule, offset: Option<usize>) {
        self.add(r.kind, self.db.name(r.id), r.version, r.info, offset);
    }

    fn eligible(&self, r: &Rule) -> bool {
        match r.target {
            "PE32" | "ELF32" => self.file.bitness == Some(32),
            "PE64" | "ELF64" => self.file.bitness == Some(64),
            _ => true,
        }
    }

    fn prefix(&mut self, table: &str, offset: usize) {
        if offset >= self.data.len() {
            return;
        }
        let data = if table.contains("Exp") {
            self.data
        } else {
            &self.data[..self.data.len().min(offset.saturating_add(150))]
        };
        for r in self.db.table(table) {
            if self.eligible(r)
                && let Check::Pattern(p) = &r.check
                && p.matches(data, self.file, offset)
            {
                self.emit(r, Some(offset));
            }
        }
    }

    fn memory(&mut self, table: &str, offset: usize, size: usize) {
        for r in self.db.table(table) {
            if self.eligible(r)
                && let Check::Pattern(p) = &r.check
                && let Some(found) = p.find(self.data, self.file, offset, size)
            {
                self.emit(r, Some(found));
            }
        }
    }

    fn strings(&mut self, table: &str, values: &BTreeSet<u32>) {
        if values.is_empty() {
            return;
        }
        for r in self.db.table(table) {
            if self.eligible(r)
                && let Check::String(_, key) = &r.check
                && values.contains(key)
            {
                self.emit(r, None);
            }
        }
    }

    /// Hash each input once and keep only matching rows. NFD compares by
    /// custom CRC, including collisions, in input order. Avoid materializing
    /// every string in a large DEX heap or package directory.
    fn indexed_strings(&mut self, table: &str, values: impl IntoIterator<Item = u32>) {
        let rules = self.db.table(table);
        let mut keys = Vec::with_capacity(rules.len());
        let mut possible = [0u64; 16];
        for (index, r) in rules.iter().enumerate() {
            if let Check::String(_, key) = r.check
                && self.eligible(r)
            {
                possible[(key as usize >> 6) & 15] |= 1u64 << (key & 63);
                keys.push((key, index));
            }
        }
        keys.sort_unstable();
        let mut emitted = vec![false; rules.len()];
        for (i, key) in values.into_iter().enumerate() {
            if i & 0xff == 0 && self.cancelled() {
                return;
            }
            if possible[(key as usize >> 6) & 15] & (1u64 << (key & 63)) == 0 {
                continue;
            }
            let n = keys.partition_point(|entry| entry.0 < key);
            for &(_, index) in keys[n..].iter().take_while(|entry| entry.0 == key) {
                if !emitted[index] {
                    emitted[index] = true;
                    let r = &rules[index];
                    if r.id != "AESOBFUSCATOR" || self.options.heuristic {
                        self.emit(r, None);
                    }
                }
            }
        }
    }

    fn constants(&mut self, table: &str, left: u64, right: u64) {
        for r in self.db.table(table) {
            if self.eligible(r)
                && let Check::Constants(a, b) = r.check
                && (a == left || a == 0xffff_ffff)
                && (b == right || b == 0xffff_ffff)
            {
                self.emit(r, None);
            }
        }
    }

    fn os(&mut self) {
        let owned;
        let map = match self.options.file_info {
            Some(map) => map,
            None => {
                owned = formats::native_info(self.data, std::path::Path::new("input"), self.file);
                &owned
            }
        };
        if let Some(os) = map.get("Operation system") {
            let (name, v) = os.split_once('(').unwrap_or((os, ""));
            let mut parts: Vec<&str> = ["Architecture", "Mode", "Type"]
                .iter()
                .filter_map(|k| map.get(*k).map(String::as_str))
                .collect();
            if map.get("Endianness").is_some_and(|x| x == "BE") {
                parts.push("BE");
            }
            self.add(
                "Operation system",
                name,
                v.trim_end_matches(')'),
                &parts.join(", "),
                None,
            );
        }
    }
}

// XBinary::getStringCustomCRC32 uses the reflected Castagnoli polynomial,
// initial zero, then a final complement. The original loop counts UTF-16
// code units while reading the UTF-8 data.
// Slicing by eight preserves the original state transition (including its
// zero initial value); using the common CRC32 or conventional CRC32C initial
// state instead would silently miss import and DEX name signatures.
const fn make_crc_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut n = 0;
    while n < 256 {
        let mut x = n as u32;
        let mut j = 0;
        while j < 8 {
            let mut k = 0;
            while k < 8 {
                x = (x >> 1) ^ if x & 1 != 0 { 0x82f6_3b78 } else { 0 };
                k += 1;
            }
            t[j][n] = x;
            j += 1;
        }
        n += 1;
    }
    t
}
static CRC: [[u32; 256]; 8] = make_crc_tables();
fn update(mut state: u32, text: &str) -> u32 {
    let size = if text.is_ascii() {
        text.len()
    } else {
        text.encode_utf16().count()
    };
    let (words, remaining) = text.as_bytes()[..size].as_chunks::<8>();
    for word in words {
        let [a, b, c, d] = state.to_le_bytes();
        state = CRC[7][usize::from(a ^ word[0])]
            ^ CRC[6][usize::from(b ^ word[1])]
            ^ CRC[5][usize::from(c ^ word[2])]
            ^ CRC[4][usize::from(d ^ word[3])]
            ^ CRC[3][usize::from(word[4])]
            ^ CRC[2][usize::from(word[5])]
            ^ CRC[1][usize::from(word[6])]
            ^ CRC[0][usize::from(word[7])];
    }
    for &byte in remaining {
        state = (state >> 8) ^ CRC[0][usize::from((state as u8) ^ byte)];
    }
    state
}
fn crc(text: &str) -> u32 {
    !update(0, text)
}

fn word(data: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(p..)?.get(..2)?.try_into().ok()?,
    ))
}
fn dword(data: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(p..)?.get(..4)?.try_into().ok()?,
    ))
}
fn bytes(data: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    data.get(offset..)?.get(..len)
}
fn contains(data: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(data, needle).is_some()
}
