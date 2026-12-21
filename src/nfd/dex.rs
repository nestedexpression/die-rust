//! Android bytecode metadata. Only bounded table, string and map reads;
//! no bytecode is loaded or interpreted.
use super::{Scanner, crc, dword, word};

const MAX_ITEMS: usize = 131_072;
const DX: &[u16] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 0x1002, 0x1003, 0x2001, 0x2006, 0x1001, 0x2002, 0x2003, 0x2004,
    0x2005, 0x2000, 0x1000,
];
const DEXLIB2: &[u16] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 0x2002, 0x1001, 0x2005, 0x2004, 0x1003, 0x1002, 0x2006, 0x2003,
    0x2001, 0x2000, 0xf000, 0x1000,
];
const DEXLIB2_PARTIAL: &[u16] = &[0, 1, 2, 3, 4, 5, 6, 0x2002];
const R8: &[u16] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 0x2001, 0x2003, 0x1001, 0x2002, 0x2004, 0x2000, 0x2005, 0x1003,
    0x1002, 0x2006, 0x1000,
];
const MERGE: &[u16] = &[
    0, 1, 2, 3, 4, 5, 6, 0x1000, 0x1001, 0x1002, 0x1003, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004,
    0x2005, 0x2006,
];
const PROXY: &[u16] = &[0, 1, 2, 3, 4, 5, 6, 0x2002, 0x1001, 0x2001, 0x2000, 0x1000];

// XDEX::compareMapItems allows optional entries in the reference sequence.
// When more actual items are present, an exact reference prefix suffices.
fn sequence(actual: &[u16], reference: &[u16]) -> bool {
    if actual.is_empty() {
        return false;
    }
    let mut matched = 0;
    for &id in reference {
        if actual.get(matched) == Some(&id) {
            matched += 1;
            if matched == actual.len().min(reference.len()) {
                return true;
            }
        }
    }
    false
}

fn marker(data: &[u8]) -> Option<(&str, &str)> {
    let at = memchr::memmem::find(data, br#""compilation-mode":""#)?;
    let start = at.checked_sub(21)?;
    let p = start + memchr::memmem::find(data.get(start..at - 1)?, b"~~")?;
    let tail = data.get(p..)?;
    let n = memchr::memchr(0, &tail[..tail.len().min(4096)]).unwrap_or(tail.len().min(4096));
    let text = std::str::from_utf8(&tail[..n]).ok()?;
    if !(text.starts_with("~~D8") || text.starts_with("~~R8")) {
        return None;
    }
    let prop = |key: &str| {
        text.split_once(key)
            .and_then(|(_, v)| v.split_once('"'))
            .map_or("", |x| x.0)
    };
    Some((prop(r#""version":""#), prop(r#""compilation-mode":""#)))
}

fn compiler(s: &mut Scanner<'_>, map: &[u16], sorted: bool, jack: Option<&str>) {
    let r8 = sequence(map, R8);
    if let Some((version, mode)) = marker(s.data) {
        let extra = if r8 {
            mode.to_owned()
        } else if mode.is_empty() {
            "CHECK !!!".into()
        } else {
            format!("{mode}, CHECK !!!")
        };
        s.add("Compiler", s.db.name("R8"), version, &extra, None);
    } else {
        let id = if !sorted {
            Some("DEXLIB")
        } else if sequence(map, DX) {
            Some("DX")
        } else if sequence(map, DEXLIB2) {
            Some("DEXLIB2")
        } else if r8 {
            Some("R8")
        } else if sequence(map, DEXLIB2_PARTIAL) {
            Some("DEXLIB2")
        } else if sequence(map, PROXY) {
            Some("FASTPROXY")
        } else {
            None
        };
        if let Some(id) = id {
            s.add("Compiler", s.db.name(id), "", "", None);
        }
    }
    if sequence(map, MERGE) {
        s.add("Compiler", s.db.name("DEXMERGE"), "", "", None);
    }
    if let Some(version) = jack {
        s.add("Compiler", s.db.name("JACK"), version, "", None);
    }
    if !s.results.iter().any(|r| r.kind == "Compiler") {
        let mut digest = crc32fast::Hasher::new();
        for entry in map {
            digest.update(&entry.to_le_bytes());
        }
        s.add(
            "Compiler",
            s.db.name("UNKNOWN"),
            &digest.finalize().to_string(),
            "",
            None,
        );
    }
}

fn string(data: &[u8], p: usize) -> Option<&str> {
    let d = data.get(p..)?;
    let n = d.iter().take(5).position(|v| v & 0x80 == 0)? + 1;
    let d = d.get(n..)?;
    let end = memchr::memchr(0, &d[..d.len().min(1024)])?;
    std::str::from_utf8(&d[..end]).ok()
}

pub(super) fn inspect(s: &mut Scanner<'_>) {
    let data = s.data;
    let Some(version) = data
        .get(4..7)
        .and_then(|b| std::str::from_utf8(b).ok())
        .filter(|v| v.parse::<u16>().is_ok_and(|n| n >= 35))
    else {
        return;
    };
    if !data.starts_with(b"dex\n") || data.get(7) != Some(&0) {
        return;
    }
    let be = dword(data, 40) == Some(0x78563412);
    let decode = |row: &[u8; 4]| {
        if be {
            u32::from_be_bytes(*row)
        } else {
            u32::from_le_bytes(*row)
        }
    };
    let read = |p: usize| data.get(p..)?.first_chunk::<4>().map(decode);
    let (api, os) = match version {
        "035" => ("API 14", "4.0.1-4.0.2"),
        "037" => ("API 24", "7.0"),
        "038" => ("API 26", "8.0"),
        "039" => ("API 28", "9.0"),
        "040" => ("API 29", "10.0"),
        _ => (version, version),
    };
    s.add("Tool", s.db.name("ANDROIDSDK"), api, "", None);
    s.add(
        "Operation system",
        s.db.name("ANDROID"),
        os,
        if be {
            "Dalvik, 32-bit, Main module, BE"
        } else {
            "Dalvik, 32-bit, Main module"
        },
        None,
    );
    let table = |at| -> Option<&[[u8; 4]]> {
        let count = (read(at)? as usize).min(MAX_ITEMS);
        let offset = read(at + 4)? as usize;
        let rows = data.get(offset..)?.as_chunks::<4>().0;
        Some(&rows[..count.min(rows.len())])
    };
    let mut map = Vec::new();
    if let Some(p) = read(52).filter(|v| *v != 0).map(|p| p as usize)
        && let Some(n) = read(p)
        && let Some(rows) = data.get(p + 4..)
    {
        for row in rows
            .as_chunks::<12>()
            .0
            .iter()
            .take((n as usize).min(65536))
        {
            let value = word(row, 0).unwrap();
            map.push(if be { value.swap_bytes() } else { value });
        }
    }
    let strings = table(56).unwrap_or_default();
    let mut sorted = true;
    let mut last = 0;
    let deep = s.options.deep;
    let mut jack = None;
    let mut apk = false;
    let mut aes = false;
    let mut guard = false;
    let mut protect = false;
    let mut proguard = false;
    let string_hashes = strings.iter().filter_map(|row| {
        let p = decode(row);
        if p < last {
            sorted = false;
        }
        last = p;
        let text = string(data, p as usize)?;
        if deep {
            if jack.is_none() && text.starts_with("emitter: jack") {
                jack = Some(text.split_once('-').map_or("", |v| v.1));
            }
            apk |= text.contains("http://www.apkprotect.net/");
            aes |= text.contains("licensing/AESObfuscator;");
        }
        Some(crc(text))
    });
    s.indexed_strings("g_DEX_string_records", string_hashes);
    if s.cancelled() {
        return;
    }
    let types = table(64).unwrap_or_default();
    let type_hashes = types.iter().filter_map(|row| {
        let addr = strings.get(decode(row) as usize)?;
        let text = string(data, decode(addr) as usize)?;
        if deep {
            guard |= text.contains("dexguard/");
            protect |= text.contains("/dexprotector/");
            proguard |= text.contains("/proguard/");
        }
        Some(crc(text))
    });
    s.indexed_strings("g_DEX_type_records", type_hashes);
    compiler(s, &map, sorted, jack);
    let overlay = read(32)
        .filter(|&n| n >= 112)
        .and_then(|n| data.len().checked_sub(n as usize))
        .unwrap_or_default();
    for (enabled, id) in [
        (guard, "DEXGUARD"),
        (apk, "APKPROTECT"),
        (aes && s.options.heuristic, "AESOBFUSCATOR"),
        (overlay == 96 || (overlay == 0 && protect), "DEXPROTECTOR"),
        (
            proguard && !s.results.iter().any(|r| r.name == s.db.name("PROGUARD")),
            "PROGUARD",
        ),
    ] {
        if enabled {
            s.add("Protector", s.db.name(id), "", "", None);
        }
    }
}
