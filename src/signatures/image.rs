//! Structural data consumed by the JavaScript compatibility facade.
#[path = "containers.rs"]
mod containers;
#[path = "pe_extra.rs"]
mod pe_extra;
pub use pe_extra::import_hashes;
#[path = "text.rs"]
mod text;
#[path = "unix.rs"]
mod unix;
use crate::formats::FileInfo;
use serde_json::{Value, json};
use std::path::Path;
fn u16le(d: &[u8], p: usize) -> u16 {
    d.get(p..p.saturating_add(2))
        .and_then(|b| b.try_into().ok())
        .map(u16::from_le_bytes)
        .unwrap_or(0)
}
fn u32le(d: &[u8], p: usize) -> u32 {
    d.get(p..p.saturating_add(4))
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0)
}
fn u64le(d: &[u8], p: usize) -> u64 {
    d.get(p..p.saturating_add(8))
        .and_then(|b| b.try_into().ok())
        .map(u64::from_le_bytes)
        .unwrap_or(0)
}
pub(super) fn metadata(data: &[u8], info: &FileInfo, group: &str, name: &str) -> Value {
    let mut m = json!({
        "group":group,"size":data.len(),"name":name,
        "suffix":Path::new(name).extension().unwrap_or_default().to_string_lossy(),
        "kind":info.format,"arch":info.architecture,"bits":info.bitness,
        "entry_address":info.entry_address.map_or(-1.,|n|n as f64),"entry":info.entry_offset.map_or(-1.,|n|n as f64),"sections":info.sections,
        "imports":info.imports,"exports":[],"resources":[],"functions":[],"programs":[],
        "overlay":-1,"base":0,"ep_section":-1,"sections_meta":[],"directories":[],

    });
    text::fill(data, &mut m);
    containers::fill(data, group, &mut m);
    if let Some(ep) = info.entry_offset {
        if let Some(n) = info
            .sections
            .iter()
            .position(|s| ep >= s.offset && ep - s.offset < s.size)
        {
            m["ep_section"] = json!(n);
        }
    }
    let overlay = match info.format.as_str() {
        "PE" | "ELF" | "MACH" => info
            .sections
            .iter()
            .filter(|s| s.size > 0)
            .map(|s| s.offset.saturating_add(s.size))
            .max(),
        "MSDOS" | "NE" | "LE" | "LX" => {
            let pages = u16le(data, 4) as usize;
            let extra = u16le(data, 2) as usize;
            (pages > 0 && extra < 512)
                .then(|| (pages - 1) * 512 + if extra == 0 { 512 } else { extra })
        }
        _ => None,
    };
    if let Some(p) = overlay.filter(|&o| o > 0 && o < data.len()) {
        m["overlay"] = json!(p);
    }
    if group == "PE" {
        let nt = u32le(data, 0x3c) as usize;
        let opt = nt + 24;
        let is64 = u16le(data, opt) == 0x20b;
        let base = if is64 {
            u64le(data, opt + 24)
        } else {
            u32le(data, opt + 28) as u64
        };
        m["nt"] = json!(nt);
        m["base"] = json!(base);
        let headers = u32le(data, opt + 60) as usize;
        m["headers"] = json!(headers.min(data.len()));
        let rva = u32le(data, opt + 16) as usize;
        if rva < headers.min(data.len()) {
            m["entry"] = json!(rva);
        }
        let start = opt + u16le(data, nt + 20) as usize;
        m["sections_meta"]=Value::Array(info.sections.iter().enumerate().map(|(i,_)|{
            let p=start+i*40;
            json!({"virt_size":u32le(data,p+8),"rva":u32le(data,p+12),"flags":u32le(data,p+36)})
        }).collect());
        let d = opt + if is64 { 112 } else { 96 };
        let count = (u32le(data, d - 4) as usize)
            .min(16)
            .min(start.saturating_sub(d) / 8);
        let dirs: Vec<(u32, u32)> = (0..count)
            .map(|i| (u32le(data, d + i * 8), u32le(data, d + i * 8 + 4)))
            .collect();
        m["directories"] = json!(dirs);
        m["imports_complete"] = json!(dirs.get(1).is_none_or(|d| d.0 == 0));
        m["exports_complete"] = json!(dirs.first().is_none_or(|d| d.0 == 0));
        m["resources_complete"] = json!(dirs.get(2).is_none_or(|d| d.0 == 0));
        pe_extra::fill(data, info, base, nt, &dirs, &mut m);
    }
    if group == "ELF" {
        unix::elf(data, &mut m);
    }
    if group == "MACH" {
        unix::mach(data, &mut m);
    }
    m
}

/// Resolve only Qt Core import basenames. Guest JS cannot construct an I/O
/// request. No search path lookup, redirects, process loading or recursion.
pub(super) fn library_versions(root: &Path, info: &FileInfo, m: &mut Value) {
    use std::{fs, io::Read};
    if root.as_os_str().is_empty() || super::plain(root, true).is_err() {
        return;
    }
    let Ok(parent) = root.canonicalize() else {
        return;
    };
    let mut budget = 32 * 1024 * 1024u64;
    let mut versions = serde_json::Map::new();
    for lib in info.imports.iter().filter(|l| qt_core_name(l)).take(8) {
        let candidate = parent.join(lib);
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if !regular(&meta) || meta.len() > budget || meta.len() < 128 {
            continue;
        }
        let Ok(full) = candidate.canonicalize() else {
            continue;
        };
        if full.parent() != Some(&parent) {
            continue;
        }
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        }
        let Ok(file) = options.open(&full) else {
            continue;
        };
        let Ok(after) = file.metadata() else {
            continue;
        };
        if !regular(&after) || after.len() != meta.len() {
            continue;
        }
        budget -= meta.len();
        let mut bytes = Vec::new();
        if file.take(meta.len()).read_to_end(&mut bytes).is_err()
            || bytes.len() != meta.len() as usize
        {
            continue;
        }
        let child = crate::formats::inspect(&bytes);
        if child.format != "PE" {
            continue;
        }
        let nt = u32le(&bytes, 60) as usize;
        let opt = nt + 24;
        let wide = u16le(&bytes, opt) == 0x20b;
        let base = if wide {
            u64le(&bytes, opt + 24)
        } else {
            u32le(&bytes, opt + 28) as u64
        };
        let at = opt + if wide { 128 } else { 112 };
        let directory = (u32le(&bytes, at), u32le(&bytes, at + 4));
        if directory.0 == 0 || directory.1 == 0 {
            continue;
        }
        let mut child_data = json!({});
        pe_extra::resources(&bytes, &child, base, directory, &mut child_data);
        if let Some(version) = child_data["version"]["FileVersion"]
            .as_str()
            .filter(|s| s.len() <= 256)
        {
            versions.insert(lib.to_ascii_lowercase(), json!(version));
        }
    }
    m["library_versions"] = Value::Object(versions);
}
fn regular(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    meta.file_type().is_file()
}
fn qt_core_name(name: &str) -> bool {
    if name.len() > 16 || !name.is_ascii() {
        return false;
    }
    let name = name.to_ascii_lowercase();
    let Some(stem) = name.strip_prefix("qt").and_then(|s| s.strip_suffix(".dll")) else {
        return false;
    };
    let stem = stem
        .strip_prefix(|c: char| c.is_ascii_digit())
        .unwrap_or(stem);
    let Some(suffix) = stem.strip_prefix("core") else {
        return false;
    };
    let suffix = suffix.strip_prefix('d').unwrap_or(suffix);
    suffix.is_empty() || (suffix.len() == 1 && suffix.as_bytes()[0].is_ascii_digit())
}
#[cfg(test)]
mod tests {
    #[test]
    fn version_metadata_never_follows_an_import_path() {
        for n in ["Qt5Core.dll", "Qt6Cored.dll", "QtCore4.dll"] {
            assert!(super::qt_core_name(n));
        }
        for n in [
            "QtGui.dll",
            "../Qt5Core.dll",
            "Qt5Core.dll:ads",
            "C:\\Qt6Core.dll",
            "Qt5Core.exe",
            "qt5core..dll",
        ] {
            assert!(!super::qt_core_name(n));
        }
    }
}
