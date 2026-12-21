use crate::{ScanChild, ScanOptions, ScanReport, archive, formats, scan_data, scan_data_as};
use std::path::Path;
struct Child {
    label: String,
    part: &'static str,
    method: String,
    offset: usize,
    bytes: Vec<u8>,
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(off..)?.first_chunk::<2>().copied()?,
    ))
}

fn zip_child(data: &[u8], e: &archive::ArchiveEntry) -> Option<Child> {
    use std::io::Read;
    if e.encrypted || e.directory || e.name_truncated {
        return None;
    }
    let start = usize::try_from(e.offset?).ok()?;
    let header = data.get(start..)?;
    if !header.starts_with(b"PK\x03\x04") {
        return None;
    }
    let method = read_u16(header, 8)?;
    if !matches!(method, 0 | 8) || read_u16(header, 6)? & 1 != 0 {
        return None;
    }
    let start =
        start.checked_add(30 + read_u16(header, 26)? as usize + read_u16(header, 28)? as usize)?;
    let packed = usize::try_from(e.compressed_size?).ok()?;
    let size = usize::try_from(e.uncompressed_size?).ok()?;
    if size == 0 || size > 16 * 1024 * 1024 {
        return None;
    }
    let input = data.get(start..start.checked_add(packed)?)?;
    let bytes = if method == 0 {
        input.to_vec()
    } else {
        let mut v = Vec::new();
        flate2::read::DeflateDecoder::new(input)
            .take(size as u64 + 1)
            .read_to_end(&mut v)
            .ok()?;
        v
    };
    if bytes.len() != size
        || u32::from_str_radix(e.crc32.as_deref()?, 16).ok()? != crc32fast::hash(&bytes)
    {
        return None;
    }
    Some(Child {
        label: e.name.clone(),
        part: "Stream",
        method: if method == 0 { "Store" } else { "Deflate" }.into(),
        offset: start,
        bytes,
    })
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(off..)?.first_chunk::<4>().copied()?,
    ))
}

fn pe_children(data: &[u8], pe: &formats::PeMetadata, budget: &mut usize) -> Vec<Child> {
    let Some(directory) = pe.directories.iter().find(|d| d.index == 2) else {
        return Vec::new();
    };
    let Some(root) = directory
        .offset
        .and_then(|off| data.get(off..)?.get(..directory.size as usize))
    else {
        return Vec::new();
    };
    let mut pending = vec![(0usize, 0usize, Vec::<String>::new())];
    let mut seen = std::collections::BTreeSet::new();
    let mut children = Vec::new();
    while let Some((at, level, parents)) = pending.pop() {
        if level > 4 || !seen.insert(at) || seen.len() > 512 || children.len() == 128 {
            continue;
        }
        let count = match (
            read_u16(root, at.saturating_add(12)),
            read_u16(root, at.saturating_add(14)),
        ) {
            (Some(named), Some(ids)) => (usize::from(named) + usize::from(ids)).min(1024),
            _ => continue,
        };
        let mut next = Vec::new();
        for index in 0..count {
            let at = at.saturating_add(16).saturating_add(index * 8);
            let Some(name) = read_u32(root, at) else {
                break;
            };
            let Some(pointer) = read_u32(root, at.saturating_add(4)) else {
                break;
            };
            let id = (name & 0x7fff_ffff) as usize;
            let name = if name & 0x8000_0000 != 0 {
                let Some(length) = read_u16(root, id).map(usize::from).filter(|n| *n <= 256) else {
                    continue;
                };
                let Some(bytes) = root.get(id + 2..).and_then(|b| b.get(..length * 2)) else {
                    continue;
                };
                String::from_utf16_lossy(
                    &bytes
                        .chunks_exact(2)
                        .map(|p| u16::from_le_bytes([p[0], p[1]]))
                        .collect::<Vec<_>>(),
                )
                .chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
            } else {
                id.to_string()
            };
            let mut path = parents.clone();
            path.push(name);
            let to = (pointer & 0x7fff_ffff) as usize;
            if pointer & 0x8000_0000 != 0 {
                next.push((to, level + 1, path));
                continue;
            }
            let Some(rva) = read_u32(root, to) else {
                continue;
            };
            let Some(size) = read_u32(root, to.saturating_add(4))
                .map(|n| n as usize)
                .filter(|&n| n > 0 && n <= *budget && n <= 16 * 1024 * 1024)
            else {
                continue;
            };
            let Some(offset) = pe.section_headers.iter().find_map(|s| {
                let delta = rva.checked_sub(s.rva)?;
                if delta >= s.raw_size || size > (s.raw_size - delta) as usize {
                    return None;
                }
                s.raw_offset.checked_add(delta).map(|n| n as usize)
            }) else {
                continue;
            };
            let Some(bytes) = data.get(offset..).and_then(|d| d.get(..size)) else {
                continue;
            };
            *budget -= size;
            children.push(Child {
                label: path.join("/"),
                part: "Resource",
                method: String::new(),
                offset,
                bytes: bytes.to_vec(),
            });
            if children.len() >= 128 {
                break;
            }
        }
        pending.extend(next.into_iter().rev());
    }
    children
}

fn archive_eligible(info: &formats::FileInfo) -> bool {
    matches!(
        info.format.as_str(),
        "PE" | "ELF"
            | "MACH"
            | "MACHOFAT"
            | "MSDOS"
            | "NE"
            | "LE"
            | "LX"
            | "DEX"
            | "ZIP"
            | "JAR"
            | "APK"
            | "IPA"
            | "NPM"
            | "RAR"
            | "CFBF"
            | "PDF"
            | "JavaClass"
    )
}

fn dos_stub(data: &[u8]) -> formats::FileInfo {
    let len = data.len();
    let header = usize::from(read_u16(data, 8).unwrap_or(0)) * 16;
    let segment = usize::from(read_u16(data, 22).unwrap_or(0)) * 16;
    let entry = segment + usize::from(read_u16(data, 20).unwrap_or(0));
    formats::FileInfo {
        format: "MSDOS".into(),
        architecture: Some("x86".into()),
        bitness: Some(16),
        entry_offset: header.checked_add(entry).filter(|off| *off < len),
        entry_address: Some(entry as u64),
        sections: (header < len)
            .then(|| formats::Section {
                name: "Load module".into(),
                offset: header,
                size: len - header,
                address: 0,
            })
            .into_iter()
            .collect(),
        ..formats::FileInfo::default()
    }
}

pub fn member_reports(parent: &ScanReport, data: &[u8], options: &ScanOptions) -> Vec<ScanChild> {
    let mut budget = 64 * 1024 * 1024;
    let mut count = 128;
    let mut nested = options.clone();
    nested.nested = false;
    nested.all_types = false;
    nested.signature_options.library_root = None;
    nested.force_file_type = None;
    scan_children(parent, data, &nested, 0, &mut budget, &mut count)
}
fn scan_children(
    parent: &ScanReport,
    data: &[u8],
    options: &ScanOptions,
    depth: usize,
    budget: &mut usize,
    count: &mut usize,
) -> Vec<ScanChild> {
    if depth >= 3
        || *budget == 0
        || *count == 0
        || options
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
    {
        return Vec::new();
    }
    let flags = &options.signature_options;
    let mut pending = Vec::new();
    if (flags.archives || flags.deep)
        && let Some(a) = parent.archive.as_ref().filter(|a| a.format == "ZIP")
    {
        for entry in a.entries.iter().take(128) {
            if let Some(size) = entry
                .uncompressed_size
                .and_then(|n| usize::try_from(n).ok())
                && size <= *budget
                && let Some(child) = zip_child(data, entry)
            {
                *budget -= size;
                pending.push(child);
            }
        }
    }
    if flags.overlay
        && let Some(overlay) = parent.pe_metadata.as_ref().and_then(|pe| pe.overlay)
        && overlay.size <= *budget
        && overlay.size <= 16 * 1024 * 1024
        && let Some(bytes) = data
            .get(overlay.offset..)
            .and_then(|x| x.get(..overlay.size))
    {
        *budget -= overlay.size;
        pending.push(Child {
            label: String::new(),
            part: "Overlay",
            method: String::new(),
            offset: overlay.offset,
            bytes: bytes.to_vec(),
        });
    }
    if flags.resources
        && let Some(pe) = &parent.pe_metadata
    {
        pending.extend(pe_children(data, pe, budget));
    }
    let mut result = Vec::new();
    for child in pending {
        if *count == 0 {
            break;
        }
        let path = Path::new(&child.label);
        if !archive_eligible(&formats::inspect_path(&child.bytes, path)) {
            continue;
        }
        let Ok(mut report) = scan_data(path, &child.bytes, options) else {
            continue;
        };
        *count -= 1;
        report.children = scan_children(&report, &child.bytes, options, depth + 1, budget, count);
        result.push(ScanChild {
            part: child.part,
            name: child.label,
            method: child.method,
            offset: child.offset,
            report: Box::new(report),
        });
    }
    result
}
pub fn alternate_reports(r: &ScanReport, data: &[u8], options: &ScanOptions) -> Vec<ScanReport> {
    let other: &[&str] = match r.format.format.as_str() {
        "PE" | "LE" | "LX" | "NE" => &["MSDOS"],
        "APK" | "IPA" => &["JAR", "ZIP"],
        "JAR" => &["ZIP"],
        "DOS4G" => &["DOS16M"],
        _ => &[],
    };
    let mut options = options.clone();
    let nested = options.nested;
    options.nested = false;
    options.all_types = false;
    other
        .iter()
        .filter_map(|&name| {
            let view = if name == "MSDOS" {
                dos_stub(data)
            } else {
                formats::FileInfo {
                    format: name.into(),
                    ..Default::default()
                }
            };
            let mut a = scan_data_as(&r.file, data, &options, Some(view)).ok()?;
            if nested {
                a.children = member_reports(&a, data, &options);
            }
            Some(a)
        })
        .collect()
}
