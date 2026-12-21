//! PE auxiliaries used by the DiE API. Views are always bounds-checked
//! against the original file, never mapped as executable pages.
use super::{u16le, u32le};
use crate::formats::FileInfo;
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn wide(data: &[u8]) -> String {
    String::from_utf16_lossy(
        &data
            .chunks_exact(2)
            .map(|w| u16::from_le_bytes([w[0], w[1]]))
            .take_while(|&w| w != 0)
            .take(16_384)
            .collect::<Vec<_>>(),
    )
}

fn key(data: &[u8], raw: u32) -> Option<(u32, String)> {
    if raw & 0x80000000 == 0 {
        return Some((raw, String::new()));
    }
    let start = (raw & 0x7fff_ffff) as usize;
    let len = u16le(data, start) as usize;
    if len > 1024 {
        return None;
    }
    Some((0, wide(data.get(start + 2..start + 2 + 2 * len)?)))
}
fn group_name(id: u32, name: &str) -> String {
    if !name.is_empty() {
        return name.to_owned();
    }
    match id {
        1 => "RT_CURSOR",
        2 => "RT_BITMAP",
        3 => "RT_ICON",
        4 => "RT_MENU",
        5 => "RT_DIALOG",
        6 => "RT_STRING",
        7 => "RT_FONTDIR",
        8 => "RT_FONT",
        9 => "RT_ACCELERATOR",
        10 => "RT_RCDATA",
        11 => "RT_MESSAGETABLE",
        12 => "RT_GROUP_CURSOR",
        14 => "RT_GROUP_ICON",
        16 => "RT_VERSION",
        17 => "RT_DLGINCLUDE",
        19 => "RT_PLUGPLAY",
        20 => "RT_VXD",
        21 => "RT_ANICURSOR",
        22 => "RT_ANIICON",
        23 => "RT_HTML",
        24 => "RT_MANIFEST",
        _ => return id.to_string(),
    }
    .to_owned()
}

fn versions(data: &[u8], fields: &mut BTreeMap<String, String>, depth: u8, budget: &mut usize) {
    if depth > 4 || *budget == 0 || data.len() < 8 {
        return;
    }
    *budget -= 1;
    let len = (u16le(data, 0) as usize).min(data.len());
    if len < 8 {
        return;
    }
    let text = u16le(data, 4) == 1;
    let value_len = u16le(data, 2) as usize * if text { 2 } else { 1 };
    let Some(end) = data[6..len]
        .chunks_exact(2)
        .take(512)
        .position(|v| v == [0, 0])
    else {
        return;
    };
    let name = wide(&data[6..6 + end * 2]);
    let value_at = (8 + end * 2 + 3) & !3;
    if value_at + value_len > len {
        return;
    }
    if text && value_len > 0 && !name.is_empty() && fields.len() < 128 {
        let v = wide(&data[value_at..value_at + value_len]);
        fields.entry(name).or_insert(v);
    }
    let mut at = (value_at + value_len + 3) & !3;
    while at + 8 <= len && *budget > 0 {
        let n = u16le(data, at) as usize;
        if n < 8 || n > len - at {
            break;
        }
        versions(&data[at..at + n], fields, depth + 1, budget);
        at += (n + 3) & !3;
    }
}

pub(super) fn resources(buf: &[u8], info: &FileInfo, base: u64, dir: (u32, u32), m: &mut Value) {
    let Some(root) = base
        .checked_add(dir.0 as u64)
        .and_then(|v| info.address_to_offset(v))
    else {
        return;
    };
    let end = root.saturating_add(dir.1 as usize).min(buf.len());
    let Some(tree) = buf.get(root..end) else {
        return;
    };
    let mut queue = vec![(0usize, 0u8, 0u32, String::new(), 0u32, String::new())];
    let mut all = Vec::new();
    let mut version = BTreeMap::new();
    let mut version_budget = 1024;
    let mut manifest = String::new();
    let mut budget = 16_384;
    while let Some((at, level, group, group_text, id, label)) = queue.pop() {
        if at + 16 > tree.len() || level > 2 {
            continue;
        }
        let count = u16le(tree, at + 12) as usize + u16le(tree, at + 14) as usize;
        if count > budget {
            return;
        }
        budget -= count;
        if count > (tree.len() - at - 16) / 8 {
            continue;
        }
        for j in 0..count {
            let p = at + 16 + j * 8;
            let name_raw = u32le(tree, p);
            let ptr = u32le(tree, p + 4);
            let offset = (ptr & 0x7fff_ffff) as usize;
            if offset + 16 > tree.len() {
                continue;
            }
            if ptr & 0x8000_0000 != 0 {
                if level == 0 {
                    if let Some((g, n)) = key(tree, name_raw) {
                        queue.push((offset, 1, g, n, 0, String::new()));
                    }
                } else if level == 1 {
                    if let Some((i, n)) = key(tree, name_raw) {
                        queue.push((offset, 2, group, group_text.clone(), i, n));
                    }
                }
                continue;
            }
            if level != 2 {
                continue;
            }
            let rva = u32le(tree, offset);
            let size = u32le(tree, offset + 4) as usize;
            let Some(file) = base
                .checked_add(rva as u64)
                .and_then(|v| info.address_to_offset(v))
            else {
                continue;
            };
            let Some(dat) = buf.get(file..file.saturating_add(size)) else {
                continue;
            };
            if group == 16 && size <= 1 << 20 {
                versions(dat, &mut version, 0, &mut version_budget);
            }
            if group == 24 && size <= 1 << 20 && manifest.is_empty() {
                manifest = if dat.starts_with(&[255, 254]) {
                    wide(&dat[2..])
                } else {
                    String::from_utf8_lossy(dat).into_owned()
                };
            }
            if all.len() >= 4096 {
                return;
            }
            all.push(
                json!({"offset":file,"size":size,"kind":group_name(group,&group_text),
              "group_id":group,"group_name":group_text,"id":id,"name":label}),
            );
        }
    }
    all.sort_by_key(|r| r["offset"].as_u64().unwrap_or_default());
    m["resources"] = json!(all);
    m["version"] = json!(version);
    m["manifest"] = json!(manifest);
    m["resources_complete"] = json!(true);
}

fn rich(buf: &[u8], nt: usize) -> Vec<(u16, u16, u32)> {
    let mut result = Vec::new();
    let Some(stub) = buf.get(0..nt.min(1024 * 1024)) else {
        return result;
    };
    let Some(pos) = memchr::memmem::rfind(stub, b"Rich") else {
        return result;
    };
    if pos + 8 > stub.len() || pos < 0x50 {
        return result;
    }
    let mask = u32le(buf, pos + 4);
    let Some(start) = (0x40..=pos - 16).rev().step_by(4).find(|&p| {
        u32le(buf, p) ^ mask == 0x536e_6144 && (1..=3).all(|n| u32le(buf, p + n * 4) == mask)
    }) else {
        return result;
    };
    if (pos - start - 16) % 8 != 0 {
        return result;
    }
    for p in (start + 16..pos).step_by(8).take(4096) {
        let key = u32le(buf, p) ^ mask;
        result.push(((key >> 16) as u16, key as u16, u32le(buf, p + 4) ^ mask));
    }
    result
}

fn cli_streams(data: &[u8], info: &FileInfo, base: u64, dir: (u32, u32), m: &mut Value) {
    let locate = |rva: u32| {
        base.checked_add(rva as u64)
            .and_then(|p| info.address_to_offset(p))
    };
    let Some(cli) = locate(dir.0) else {
        return;
    };
    if u32le(data, cli) != 0x48 || cli.checked_add(0x48).is_none_or(|p| p > data.len()) {
        return;
    }
    // XCLIAssembly marks the CLI header valid only when both the metadata
    // RVA and its declared length are present. A bare PE directory is not enough.
    let metadata_rva = u32le(data, cli + 8);
    let size = u32le(data, cli + 12) as usize;
    if metadata_rva == 0 || size == 0 {
        return;
    }
    m["net_entry"] = json!(u32le(data, cli + 20));
    let Some(start) = locate(metadata_rva) else {
        return;
    };
    let Some(meta) = data.get(start..start.saturating_add(size)) else {
        return;
    };
    if !meta.starts_with(b"BSJB") {
        return;
    }
    let n = u32le(meta, 12) as usize;
    if n > 4096 || n + 20 > meta.len() {
        return;
    }
    let version = String::from_utf8_lossy(&meta[16..16 + n])
        .trim_end_matches('\0')
        .to_owned();
    m["net_version"] = json!(version);
    let mut at = 16 + ((n + 3) & !3);
    let count = u16le(meta, at + 2) as usize;
    at += 4;
    for _ in 0..count.min(64) {
        if at + 9 > meta.len() {
            break;
        }
        let off = u32le(meta, at) as usize;
        let size = u32le(meta, at + 4) as usize;
        let Some(end) = meta[at + 8..].iter().take(32).position(|&b| b == 0) else {
            break;
        };
        let name = String::from_utf8_lossy(&meta[at + 8..at + 8 + end]);
        if off.checked_add(size).is_some_and(|x| x <= meta.len())
            && matches!(&*name, "#Strings" | "#US" | "#Blob" | "#~" | "#-")
        {
            m["streams"][name.as_ref()] = json!([start + off, size]);
        }
        at += 8 + ((end + 4) & !3);
    }
}

pub(super) fn fill(
    data: &[u8],
    info: &FileInfo,
    base: u64,
    nt: usize,
    dirs: &[(u32, u32)],
    m: &mut Value,
) {
    m["rich"] = json!(rich(data, nt));
    symbols(data, m);
    m["version"] = json!({});
    m["manifest"] = json!("");
    m["streams"] = json!({});
    if let Some(r) = dirs.get(2).copied().filter(|d| d.0 != 0) {
        resources(data, info, base, r, m);
    }
    if let Some(r) = dirs.get(14).copied().filter(|d| d.0 != 0) {
        cli_streams(data, info, base, r, m);
    }
}

// Matches the source algorithms from horsicq/Formats: XBinary::getStringCustomCRC32
// (unusual initial value 0 for reflected CRC32C), XPE::getImportHash32,
// XPE::getImportHash64, and the per-library getImportPositionHashes(false).
fn update_crc(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
        }
    }
    crc
}
/// Returns DiE's 32-bit and 64-bit import hashes, then each normal import
/// library and its position hash. Delayed imports are not part of this table.
/// An incomplete import table is not a trusted hash source for the hash view.
pub fn import_hashes(data: &[u8]) -> Option<(u32, u64, Vec<(String, u32)>)> {
    let pe = crate::formats::pe_metadata(data)?;
    (!pe.limits_reached).then(|| import_data(&pe, None))
}
fn import_data(
    pe: &crate::formats::PeMetadata,
    mut functions: Option<&mut Vec<Vec<String>>>,
) -> (u32, u64, Vec<(String, u32)>) {
    let mut hash32 = 0u32;
    let mut hash64 = 0u64;
    let mut pos = Vec::new();
    for import in pe.imports.iter().filter(|x| !x.delayed) {
        let mut func = Vec::new();
        let mut local = 0u32;
        // The format engine normalizes import library names to lower case.
        let lib = import.library.to_ascii_lowercase();
        let prefix = update_crc(update_crc(0, lib.as_bytes()), b" ");
        for s in &import.symbols {
            let name = s
                .name
                .clone()
                .unwrap_or_else(|| s.ordinal.map_or(String::new(), |v| format!("#{v}")));
            let b = name.as_bytes();
            local = update_crc(local, b);
            hash32 = update_crc(update_crc(hash32, lib.as_bytes()), b);
            hash64 = hash64.wrapping_add(u64::from(!update_crc(prefix, b)));
            if functions.is_some() {
                func.push(name);
            }
        }
        pos.push((lib, !local));
        if let Some(list) = functions.as_mut() {
            list.push(func);
        }
    }
    (!hash32, hash64, pos)
}

fn symbols(data: &[u8], m: &mut Value) {
    let Some(pe) = crate::formats::pe_metadata(data) else {
        return;
    };
    let mut functions = Vec::new();
    let (hash32, hash64, hashes) = import_data(&pe, Some(&mut functions));
    let (libs, pos): (Vec<_>, Vec<_>) = hashes.into_iter().unzip();
    let base = pe.export_base.unwrap_or(0);
    let mut exports = Vec::<String>::new();
    let mut complete = !pe.limits_reached;
    for export in pe.exports {
        let Some(idx) = export.ordinal.checked_sub(base).map(|p| p as usize) else {
            continue;
        };
        if idx >= 65536 {
            complete = false;
            continue;
        }
        if exports.len() <= idx {
            exports.resize(idx + 1, String::new());
        }
        if let Some(name) = export.name {
            exports[idx] = name;
        }
    }
    m["imports_complete"] = json!(!pe.limits_reached);
    m["exports_complete"] = json!(complete);
    m["imports"] = json!(libs);
    m["exports"] = json!(exports);
    m["functions"] = json!(functions);
    m["hash32"] = json!(hash32);
    m["hash64"] = json!(hash64);
    m["position_hashes"] = json!(pos);
    m["overlay"] = json!(pe.overlay.map_or(-1., |o| o.offset as f64));
}
