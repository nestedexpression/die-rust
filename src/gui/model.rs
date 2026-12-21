//! Presentation and read-only I/O shared by the native inspector views.
use serde_json::Value;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub fn items(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

pub fn matches(value: &Value) -> &[Value] {
    if value.is_array() {
        items(value)
    } else {
        items(&value["matches"])
    }
}

pub fn string(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        _ => value.to_string(),
    }
}

pub fn joined(parts: &[&Value]) -> String {
    parts
        .iter()
        .map(|x| string(x))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("   ")
}

pub fn size(bytes: u64) -> String {
    let labels = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let mut n = bytes as f64;
    let mut unit = 0;
    while n >= 1024.0 && unit + 1 < labels.len() {
        n /= 1024.;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} Bytes")
    } else {
        format!("{n:.2} {}", labels[unit])
    }
}

pub fn addr(value: &Value) -> String {
    value
        .as_u64()
        .map(|n| format!("0x{n:08X}"))
        .unwrap_or_else(|| "—".into())
}

pub fn parse_address(text: &str) -> Option<u64> {
    let s = text.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

pub fn find_bytes(pattern: &str, hex: bool) -> Result<Vec<u8>, String> {
    let rule = if hex {
        let compact: String = pattern.split_whitespace().collect();
        if !compact.len().is_multiple_of(2) || !compact.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("Use complete hexadecimal byte pairs, e.g. 4D 5A.".into());
        }
        (0..compact.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(&compact[i..i + 2], 16)
                    .map_err(|_| "Invalid byte pair.".to_string())
            })
            .collect::<Result<Vec<u8>, _>>()?
    } else {
        pattern.as_bytes().to_vec()
    };
    if rule.is_empty() || rule.len() > 4096 {
        return Err("Enter a search term between 1 and 4,096 bytes.".into());
    }
    Ok(rule)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub len: u64,
    modified: Option<SystemTime>,
}

impl Stamp {
    pub fn from_path(path: &Path) -> Result<Self, String> {
        Self::from_meta(path.metadata().map_err(|e| e.to_string())?)
    }

    fn from_meta(meta: std::fs::Metadata) -> Result<Self, String> {
        if !meta.is_file() {
            return Err("Choose a regular file, not a folder or device.".into());
        }
        Ok(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }

    pub fn checked_file(self, path: &Path) -> Result<File, String> {
        let file = File::open(path).map_err(|e| e.to_string())?;
        let actual = Self::from_meta(file.metadata().map_err(|e| e.to_string())?)?;
        if self != actual {
            return Err(
                "The file has changed since this scan. Rescan before viewing its bytes.".into(),
            );
        }
        Ok(file)
    }
}

// Results depending on scripts, paths, metadata, or imported rules are never
// cached here. Only the pure analysis of the exact sample bytes is eligible.
#[derive(Clone, Default)]
pub(crate) struct AnalysisCache(
    std::sync::Arc<std::sync::Mutex<Option<([u8; 32], binaryfacet::analysis::Analysis)>>>,
);
impl AnalysisCache {
    pub fn clear(&self) {
        if let Ok(mut entry) = self.0.lock() {
            *entry = None;
        }
    }
    fn analyze(&self, data: &[u8], use_cache: bool) -> (binaryfacet::analysis::Analysis, bool) {
        use sha2::Digest;
        if !use_cache {
            return (binaryfacet::analysis::analyze(data), false);
        }
        let hash: [u8; 32] = sha2::Sha256::digest(data).into();
        if let Ok(guard) = self.0.lock()
            && let Some((old, analysis)) = guard.as_ref()
            && *old == hash
        {
            return (analysis.clone(), true);
        }
        let analysis = binaryfacet::analysis::analyze(data);
        if let Ok(mut guard) = self.0.lock() {
            *guard = Some((hash, analysis.clone()));
        }
        (analysis, false)
    }
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct WorkerSettings {
    pub chunk: usize,
    pub read: usize,
    pub profiling: bool,
    pub cache: bool,
    pub sse2: bool,
    pub avx2: bool,
}
impl Default for WorkerSettings {
    fn default() -> Self {
        Self {
            chunk: 2097152,
            read: 8192,
            profiling: false,
            cache: false,
            sse2: true,
            avx2: true,
        }
    }
}
impl WorkerSettings {
    pub fn find<R: Read + Seek>(
        self,
        mut file: R,
        needle: &[u8],
        start: u64,
        limit: u64,
    ) -> io::Result<Option<u64>> {
        if needle.is_empty() || start >= limit {
            return Ok(None);
        }
        let chunk = if self.read == 0 {
            65536
        } else {
            self.read.clamp(1024, 524288)
        };
        let mut bytes = vec![0; chunk + needle.len() - 1];
        file.seek(SeekFrom::Start(start))?;
        let (mut cursor, mut carry) = (start, 0);
        let standard = memchr::memmem::Finder::new(needle);
        #[cfg(target_arch = "x86_64")]
        let sse = if self.sse2 {
            memchr::arch::x86_64::sse2::packedpair::Finder::new(needle)
        } else {
            None
        };
        #[cfg(target_arch = "x86_64")]
        let avx = if self.avx2 {
            memchr::arch::x86_64::avx2::packedpair::Finder::new(needle)
        } else {
            None
        };
        let search = |hay: &[u8]| {
            if self.avx2 && self.sse2 {
                return standard.find(hay);
            }
            #[cfg(target_arch = "x86_64")]
            {
                if let Some(ref f) = avx
                    && hay.len() >= f.min_haystack_len()
                {
                    return f.find(hay, needle);
                }
                if let Some(ref f) = sse
                    && hay.len() >= f.min_haystack_len()
                {
                    return f.find(hay, needle);
                }
            }
            hay.windows(needle.len()).position(|slice| slice == needle)
        };
        while cursor < limit {
            let size = (limit - cursor).min(chunk as u64) as usize;
            let got = file.read(&mut bytes[carry..carry + size])?;
            if got == 0 {
                break;
            }
            let n = carry + got;
            if let Some(index) = search(&bytes[..n]) {
                return Ok(Some(cursor - carry as u64 + index as u64));
            }
            carry = n.min(needle.len() - 1);
            bytes.copy_within(n - carry..n, 0);
            cursor += got as u64;
        }
        Ok(None)
    }
    fn read_file(&self, path: &Path, stamp: Stamp, flags: &Flags) -> Result<Vec<u8>, String> {
        if stamp.len > flags.max_bytes {
            return Err("File is larger than the configured scan limit.".into());
        }
        let mut file = stamp.checked_file(path)?;
        let n = usize::try_from(stamp.len).map_err(|e| e.to_string())?;
        let mut data = Vec::new();
        data.try_reserve_exact(n).map_err(|e| e.to_string())?;
        let chunk = if self.chunk == 0 {
            n.max(1)
        } else {
            self.chunk
        };
        while data.len() < n {
            if flags
                .cancel
                .as_ref()
                .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            {
                return Err("scan cancelled".into());
            }
            let amount = chunk.min(n - data.len());
            let got = (&mut file)
                .take(amount as u64)
                .read_to_end(&mut data)
                .map_err(|e| e.to_string())?;
            if got != amount {
                return Err("File changed while being read.".into());
            }
        }
        if file.read(&mut [0u8; 1]).map_err(|e| e.to_string())? != 0 {
            return Err("File grew while being read.".into());
        }
        Ok(data)
    }
}
#[cfg(test)]
pub fn locate<R: Read + Seek>(
    file: R,
    needle: &[u8],
    start: u64,
    limit: u64,
) -> io::Result<Option<u64>> {
    WorkerSettings {
        read: 65536,
        ..Default::default()
    }
    .find(file, needle, start, limit)
}
pub const PAGE: u64 = 4096;

pub struct HexPage {
    pub start: u64,
    pub selected: u64,
    pub bytes: Vec<u8>,
}

impl HexPage {
    pub fn read(mut file: File, stamp: Stamp, selected: u64) -> Result<Self, String> {
        if selected >= stamp.len && selected > 0 {
            return Err("That offset is outside the file.".into());
        }
        let start = selected / PAGE * PAGE;
        file.seek(SeekFrom::Start(start))
            .map_err(|e| e.to_string())?;
        let mut bytes = vec![0; (stamp.len - start).min(PAGE) as usize];
        file.read_exact(&mut bytes).map_err(|e| e.to_string())?;
        Ok(Self {
            start,
            selected,
            bytes,
        })
    }
}

pub fn row_text(offset: u64, data: &[u8]) -> String {
    let mut output = format!("{offset:08X}    ");
    for i in 0..16 {
        if i == 8 {
            output.push(' ');
        }
        if let Some(n) = data.get(i) {
            let _ = write!(&mut output, "{n:02X} ");
        } else {
            output.push_str("   ");
        }
    }
    output.push_str("   ");
    for &byte in data.iter().take(16) {
        output.push(if (32..127).contains(&byte) {
            byte as char
        } else {
            '.'
        });
    }
    output
}

pub type Flags = binaryfacet::ScanOptions;

#[path = "ribbon.rs"]
mod ribbon;

pub struct Report {
    pub ribbon: ribbon::Ribbon,
    pub profile: Option<String>,
    pub path: PathBuf,
    pub stamp: Stamp,
    pub flags: Flags,
    pub elapsed: Duration,
    pub raw_label: String,
    pub value: Value,
}

impl Report {
    // The formats widget describes the recognized container, while the
    // scan tree keeps the raw engine type, e.g. Text versus Binary.
    pub fn selector_label(&self) -> &str {
        if self.flags.force_file_type.is_none() && self.raw_label == "Binary" {
            if let Some(label @ ("Text" | "UTF8" | "Unicode")) =
                self.value["info"]["File type"].as_str()
            {
                return label;
            }
        }
        &self.raw_label
    }
    pub fn header_field(&self, key: &str, nfd: bool) -> &str {
        if self.value["format"]["format"] == "MSDOS" {
            return match key {
                "Endianness" => "LE",
                "Mode" => "16-bit",
                "Architecture" => "8086",
                "Type" => "EXE",
                _ => "",
            };
        }
        let known = self.value["info"][key].as_str().unwrap_or("");
        if !known.is_empty() {
            return known;
        }
        match (
            self.value["format"]["format"].as_str(),
            self.selector_label(),
            key,
        ) {
            (Some("JavaClass"), _, "Endianness") => "BE",
            (Some("JavaClass"), _, "Mode") => "32-bit",
            (Some("JavaClass"), _, "Architecture") => "JVM",
            (Some("JavaClass"), _, "Type") => "Unknown",
            (_, "Text" | "UTF8" | "Unicode", "Mode" | "Endianness") => "Unknown",
            (_, "Text" | "UTF8" | "Unicode", "Architecture") if nfd => "NOEXEC",
            (_, _, "Mode") if self.value["archive"].is_object() => "Data",
            (_, _, "Endianness") if self.value["archive"].is_object() => "Unknown",
            (_, _, "Architecture") if self.value["archive"].is_object() => "NOEXEC",
            (_, _, "Type") if self.value["archive"].is_object() => "Archive",
            (Some("Binary"), _, "Architecture") => "NOEXEC",
            (Some("Binary"), _, "Mode" | "Endianness" | "Type") => "Unknown",
            _ => "",
        }
    }
    #[cfg(test)]
    pub fn from_file(path: PathBuf, flags: Flags) -> Result<Self, String> {
        Self::configured(
            path,
            flags,
            WorkerSettings::default(),
            AnalysisCache::default(),
        )
    }
    pub fn configured(
        path: PathBuf,
        flags: Flags,
        settings: WorkerSettings,
        cache: AnalysisCache,
    ) -> Result<Self, String> {
        use std::time::Instant;
        let stamp = Stamp::from_path(&path)?;
        let started = Instant::now();
        let data = settings.read_file(&path, stamp, &flags)?;
        let read_time = started.elapsed();
        let mut scoped = flags.clone();
        scoped.signature_options.library_root = path.parent().map(|p| {
            if p.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                p.to_owned()
            }
        });
        let view = if flags.force_file_type.as_deref() == Some("MSDOS") {
            if !matches!(
                binaryfacet::formats::inspect_path(&data, &path)
                    .format
                    .as_str(),
                "PE" | "NE" | "LE" | "LX" | "MSDOS"
            ) || !data.starts_with(b"MZ")
            {
                return Err("The selected file no longer contains a DOS header.".into());
            }
            let word = |n: usize| {
                data.get(n..n + 2)
                    .map(|p| usize::from(u16::from_le_bytes([p[0], p[1]])))
                    .unwrap_or(0)
            };
            let header = word(8) * 16;
            let entry = word(22) * 16 + word(20);
            Some(binaryfacet::formats::FileInfo {
                format: "MSDOS".to_owned(),
                architecture: Some("8086".into()),
                bitness: Some(16),
                entry_offset: header.checked_add(entry).filter(|off| *off < data.len()),
                entry_address: Some(entry as u64),
                sections: (header < data.len())
                    .then(|| binaryfacet::formats::Section {
                        name: "Load module".into(),
                        offset: header,
                        size: data.len() - header,
                        address: 0,
                    })
                    .into_iter()
                    .collect(),
                ..Default::default()
            })
        } else {
            None
        };
        let scan_start = Instant::now();
        let mut cache_hit = false;
        let mut analysis_ms = 0.;
        let mut engine_ms = 0.;
        let report = if flags.analysis
            && (settings.cache
                || settings.profiling
                || (data.len() >= 128 * 1024 && (flags.signatures || flags.nfd || flags.yara)))
        {
            scoped.analysis = false;
            std::thread::scope(|scope| {
                let analyze = || {
                    let start = Instant::now();
                    let value = cache.analyze(&data, settings.cache);
                    (value, start.elapsed().as_secs_f64() * 1000.)
                };
                // The analysis pass is pure and can share the immutable input
                // with the ordinary signature scanner. Fall back to the same
                // code inline if a worker cannot be started.
                let task = std::thread::Builder::new()
                    .name("file-metrics".into())
                    .stack_size(4 * 1024 * 1024)
                    .spawn_scoped(scope, analyze);
                let mut result = binaryfacet::scan_data_as(&path, &data, &scoped, view)?;
                engine_ms = scan_start.elapsed().as_secs_f64() * 1000.;
                let ((analysis, hit), ms) = match task {
                    Ok(job) => job
                        .join()
                        .map_err(|_| "File metrics worker terminated.".to_owned())?,
                    Err(_) => analyze(),
                };
                result.analysis = Some(analysis);
                analysis_ms = ms;
                cache_hit = hit;
                Ok::<_, String>(result)
            })?
        } else {
            let result = binaryfacet::scan_data_as(&path, &data, &scoped, view)?;
            engine_ms = scan_start.elapsed().as_secs_f64() * 1000.;
            result
        };
        if flags
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
        {
            return Err("scan cancelled".into());
        }
        let profile=settings.profiling.then(||format!("Read: {:.2} ms\nScanner: {engine_ms:.2} ms\nAnalysis: {analysis_ms:.2} ms{}\nElapsed: {:.2} ms (phases can overlap)",read_time.as_secs_f64()*1000.,if cache_hit{" (cache)"}else{""},started.elapsed().as_secs_f64()*1000.));
        let raw_label = report.format.raw_label();
        let ribbon = ribbon::Ribbon::from_bytes(&report.format.format, &data);
        let value = serde_json::to_value(report).map_err(|e| e.to_string())?;
        if Stamp::from_path(&path)? != stamp {
            return Err(
                "This file changed during analysis. Rescan to get consistent results.".into(),
            );
        }
        Ok(Self {
            path,
            stamp,
            flags,
            elapsed: started.elapsed(),
            raw_label,
            ribbon,
            value,
            profile,
        })
    }
    pub fn title(&self) -> String {
        self.path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    }
    pub fn format(&self) -> String {
        let info = &self.value["format"];
        if info.is_string() {
            return string(info);
        }
        let label = joined(&[&info["format"], &info["architecture"]]);
        if label.is_empty() {
            "Unknown".into()
        } else {
            label
        }
    }
    pub fn json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(&self.value).map_err(|e| e.to_string())
    }
    pub fn save_new(&self, path: &Path) -> Result<(), String> {
        if !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("json"))
        {
            return Err("Choose a file with a .json extension.".into());
        }
        let bytes = self.json()?;
        // Never overwrite the inspected file, another report or a link.
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    "This file already exists. Choose a new name to preserve it.".to_string()
                } else {
                    e.to_string()
                }
            })?;
        file.write_all(bytes.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.flush())
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    #[test]
    fn address_and_hex_validation() {
        assert_eq!(parse_address(" 0X5A "), Some(90));
        assert_eq!(parse_address("100"), Some(100));
        assert_eq!(parse_address("0x"), None);
        assert!(parse_address("18446744073709551616").is_none());
        assert_eq!(find_bytes("4d  5A", true).unwrap(), b"MZ");
        assert_eq!(find_bytes("κ", false).unwrap(), "κ".as_bytes());
        assert!(find_bytes("0", true).is_err());
        assert!(find_bytes("ZZ", true).is_err());
        assert!(find_bytes("ää", true).is_err());
        assert!(find_bytes("", false).is_err());
        assert!(find_bytes(&"x".repeat(4097), false).is_err());
    }
    #[test]
    fn bounded_search_crosses_chunks() {
        let mut data = vec![0; 65535];
        data.extend_from_slice(b"ABCDEABCDE");
        let mut f = Cursor::new(&data);
        assert_eq!(
            locate(&mut f, b"ABCDE", 0, data.len() as u64).unwrap(),
            Some(65535)
        );
        assert_eq!(
            locate(&mut f, b"ABCDE", 65536, data.len() as u64).unwrap(),
            Some(65540)
        );
        assert_eq!(locate(&mut f, b"ABCDE", 0, 65539).unwrap(), None);
        assert_eq!(locate(&mut f, b"A", u64::MAX, 10).unwrap(), None);
    }
    #[test]
    fn formats_and_flags() {
        assert_eq!(addr(&json!(128)), "0x00000080");
        assert_eq!(size(0), "0 Bytes");
        assert_eq!(size(212), "212 Bytes");
        assert_eq!(size(1024), "1.00 KiB");
        assert_eq!(size(1048576), "1.00 MiB");
        assert_eq!(matches(&json!({"matches":[1,2]})).len(), 2);
        assert_eq!(matches(&json!([1])).len(), 1);
        assert!(row_text(0, b"ABC\0x").ends_with("ABC.x"));
    }
}

#[cfg(test)]
mod worker_tests {
    use super::*;
    #[test]
    fn worker_same_outputs_and_cache_invalidation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.dat");
        std::fs::write(&path, b"first benign static input").unwrap();
        let f = Flags {
            signatures: false,
            yara: false,
            nfd: false,
            peid: false,
            analysis: true,
            ..Default::default()
        };
        let settings = WorkerSettings {
            cache: true,
            profiling: true,
            ..Default::default()
        };
        let cache = AnalysisCache::default();
        for hit in [false, true] {
            let report =
                Report::configured(path.clone(), f.clone(), settings, cache.clone()).unwrap();
            let baseline =
                serde_json::to_value(binaryfacet::scan_file(&path, &f).unwrap()).unwrap();
            assert_eq!(report.value, baseline);
            assert_eq!(report.profile.unwrap().contains("(cache)"), hit);
        }
        std::fs::write(&path, b"other benign static input").unwrap();
        let report = Report::configured(path.clone(), f.clone(), settings, cache).unwrap();
        assert!(!report.profile.unwrap().contains("(cache)"));
        assert_eq!(
            report.value,
            serde_json::to_value(binaryfacet::scan_file(&path, &f).unwrap()).unwrap()
        );
    }
    #[test]
    fn search_features_preserve_exact_offsets() {
        let mut bytes = vec![0u8; 2200];
        bytes[1020..1029].copy_from_slice(b"look here");
        for (avx2, sse2) in [(true, true), (false, true), (true, false), (false, false)] {
            let config = WorkerSettings {
                avx2,
                sse2,
                read: 1024,
                ..Default::default()
            };
            for needle in [b"look here".as_slice(), b"l".as_slice()] {
                assert_eq!(
                    config
                        .find(std::io::Cursor::new(&bytes), needle, 0, 2200)
                        .unwrap(),
                    Some(1020)
                );
            }
        }
    }
}
