//! Read-only platform metadata for ELF and Mach-O scripted signatures.
//! Reference: XELF::getTagStructs / getRunPath and XMACH::_readLibraryRecord.
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn value(d: &[u8], p: usize, n: usize, big: bool) -> Option<u64> {
    let s = d.get(p..p.checked_add(n)?)?;
    if n > 8 {
        return None;
    }
    Some(s.iter().enumerate().fold(0, |v, (i, x)| {
        v | ((*x as u64) << ((if big { n - 1 - i } else { i }) * 8))
    }))
}

fn cstring(slice: &[u8]) -> String {
    String::from_utf8_lossy(slice.split(|b| *b == 0).next().unwrap_or_default()).into_owned()
}

#[derive(Clone, Copy)]
struct Segment {
    kind: u32,
    start: u64,
    address: u64,
    size: u64,
}
impl Segment {
    fn bytes<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        let start = usize::try_from(self.start).ok()?;
        let size = usize::try_from(self.size).ok()?;
        data.get(start..start.checked_add(size)?)
    }
}

/// Follow PT_DYNAMIC via PT_LOAD mappings, including stripped images that
/// have no section table. A DT_RPATH entry is not a DT_RUNPATH.
fn dynamic_strings(
    data: &[u8],
    segments: &[Segment],
    width: usize,
    big: bool,
) -> Option<(String, Vec<String>)> {
    let (mut strtab, mut strsz, mut runpath) = (None, None, None);
    let mut needed = Vec::new();
    let mut budget = 65536usize;
    for seg in segments.iter().filter(|s| s.kind == 2) {
        let Some(table) = seg.bytes(data) else {
            continue;
        };
        for record in table.chunks_exact(2 * width) {
            budget = budget.checked_sub(1)?;
            let tag = value(record, 0, width, big)?;
            let val = value(record, width, width, big)?;
            match tag {
                0 => break,
                1 if needed.len() < 4096 => needed.push(val),
                5 if strtab.is_none() => strtab = Some(val),
                10 if strsz.is_none() => strsz = Some(val),
                29 if runpath.is_none() => runpath = Some(val),
                _ => {}
            }
        }
    }
    let (Some(address), Some(size)) = (strtab, strsz) else {
        return Some(Default::default());
    };
    let Some(strings) = segments.iter().filter(|s| s.kind == 1).find_map(|s| {
        let p = usize::try_from(address.checked_sub(s.address)?).ok()?;
        let n = usize::try_from(size).ok()?;
        s.bytes(data)?.get(p..p.checked_add(n)?)
    }) else {
        return Some(Default::default());
    };
    let read = |offset: u64| {
        usize::try_from(offset)
            .ok()
            .and_then(|i| strings.get(i..))
            .map(|d| cstring(&d[..d.len().min(4096)]))
            .unwrap_or_default()
    };
    let path = runpath.map(read).unwrap_or_default();
    let libraries = needed
        .into_iter()
        .map(read)
        .filter(|s| !s.is_empty())
        .collect();
    Some((path, libraries))
}

pub(super) fn elf(data: &[u8], m: &mut Value) {
    let big = data.get(5) == Some(&2);
    let wide = data.get(4) == Some(&2);
    let width = if wide { 8 } else { 4 };
    let get = |position, n| value(data, position, n, big).unwrap_or_default();
    let row = get(if wide { 54 } else { 42 }, 2) as usize;
    let num = get(if wide { 56 } else { 44 }, 2) as usize;
    let start = usize::try_from(get(if wide { 32 } else { 28 }, width)).unwrap_or(usize::MAX);
    let mut segments = Vec::new();
    if row >= if wide { 56 } else { 32 } {
        for i in 0..num.min(4096) {
            let Some(p) = start
                .checked_add(row * i)
                .filter(|&p| p.checked_add(row).is_some_and(|end| end <= data.len()))
            else {
                break;
            };
            segments.push(Segment {
                kind: get(p, 4) as u32,
                start: get(p + width, width),
                address: get(p + 2 * width, width),
                size: get(p + width * 4, width),
            });
        }
    }
    m["programs"] = json!(
        segments
            .iter()
            .map(|s| (s.start, s.size, s.address, s.kind))
            .collect::<Vec<_>>()
    );
    if let Some((path, libraries)) = dynamic_strings(data, &segments, width, big) {
        m["runpath"] = json!(path);
        m["imports"] = json!(libraries);
    }
    m["elf"] = json!({
        "entry":get(24,width),"shstrndx":get(if wide{62}else{50},2),
        "shnum":get(if wide{60}else{48},2),"shentsize":get(if wide{58}else{46},2),
        "phnum":num,"phentsize":row,"phoff":start,"type":get(16,2),"machine":get(18,2),
        "version":get(20,4),"shoff":get(if wide{40}else{32},width),
        "flags":get(if wide{48}else{36},4),"ehsize":get(if wide{52}else{40},2)
    });
}

pub(super) fn mach(data: &[u8], m: &mut Value) {
    let big = data.first() == Some(&0xfe);
    let wide = if big {
        data.get(3) == Some(&0xcf)
    } else {
        data.first() == Some(&0xcf)
    };
    let get = |position| value(data, position, 4, big).unwrap_or_default() as u32;
    let mut p: usize = if wide { 32 } else { 28 };
    let n = get(16) as usize;
    let Some(end) = p.checked_add(get(20) as usize).filter(|&e| e <= data.len()) else {
        return;
    };
    if n > 4096 {
        return;
    }
    let (mut os, mut version) = match (get(4), get(8)) {
        (6, _) => ("Mac OS", "1.0-8.1"),
        (18, _) => ("Mac OS", "7.1.2-9.22"),
        (0x01000012, _) => ("Mac OS X", "10.4-10.6"),
        (7 | 0x01000007, _) => ("Mac OS X", "10.4-10.14"),
        (12, 6) => ("iPhone OS", "1.0-4.2.1"),
        (12, 9) => ("iPhone OS", "3.0-10.3.4"),
        (12, _) => ("iOS", ""),
        (0x0100000c, _) => ("iOS", "7.0-16.0"),
        _ => ("Mac OS", ""),
    };
    let mut min_version = None;
    let mut build = None;
    let mut commands = Vec::new();
    let mut libraries = BTreeMap::new();
    for _ in 0..n {
        if end.saturating_sub(p) < 8 {
            return;
        }
        let cmd = get(p);
        let len = get(p + 4) as usize;
        if len < 8 || len > end - p {
            return;
        }
        commands.push(cmd);
        if cmd == 0x32 && len >= 24 && build.is_none() {
            build = Some((get(p + 8), get(p + 12)));
        } else if matches!(cmd, 0x24 | 0x25 | 0x2f | 0x30) && len >= 16 && min_version.is_none() {
            min_version = Some((cmd, get(p + 8)));
        }
        // MACH_Script specifically indexes LC_LOAD_DYLIB; ID, weak and
        // reexport commands must not be reported as regular imports.
        if cmd == 12 && len >= 24 {
            let idx = get(p + 8) as usize;
            if (24..len).contains(&idx) {
                let name = cstring(&data[p + idx..p + len.min(idx + 4096)]);
                let base = name.rsplit('/').next().unwrap_or_default();
                if !base.is_empty() {
                    libraries
                        .entry(base.to_owned())
                        .or_insert_with(|| get(p + 16));
                }
            }
        }
        p += len;
    }
    let mut marker = 0;
    if let Some((platform, minos)) = build {
        os = match platform {
            1 => "macOS",
            2 | 7 => "iOS",
            3 | 8 => "tvOS",
            4 | 9 => "watchOS",
            5 => "bridgeOS",
            6 => "Mac Catalyst",
            10 => "DriverKit",
            _ => os,
        };
        marker = minos;
    } else if let Some((cmd, minos)) = min_version {
        os = match cmd {
            0x24 => "Mac OS X",
            0x25 => "iOS",
            0x2f => "tvOS",
            0x30 => "watchOS",
            _ => os,
        };
        marker = minos;
    }
    let formatted;
    if marker != 0 {
        formatted = format!("{}.{}.{}", marker >> 16, (marker >> 8) & 255, marker & 255);
        version = &formatted;
    }
    m["os_name"] = json!(os);
    m["os_version"] = json!(version);
    m["commands"] = json!(commands);
    m["imports"] = json!(libraries.keys().collect::<Vec<_>>());
    m["dylibs"] = json!(libraries);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runpath_requires_dynamic_segment_and_real_string_boundaries() {
        for width in [4usize, 8] {
            for big in [true, false] {
                let mut d = vec![0u8; 320];
                let put = |d: &mut [u8], p: usize, n: usize, x: u64| {
                    let bytes = if big {
                        x.to_be_bytes()
                    } else {
                        x.to_le_bytes()
                    };
                    let q = if big { 8 - n } else { 0 };
                    d[p..p + n].copy_from_slice(&bytes[q..q + n]);
                };
                d[4] = if width == 4 { 1 } else { 2 };
                d[5] = if big { 2 } else { 1 };
                let row = if width == 4 { 32 } else { 56 };
                let n = if width == 4 { 42 } else { 54 };
                put(&mut d, if width == 4 { 28 } else { 32 }, width, 64);
                put(&mut d, n, 2, row as u64);
                put(&mut d, n + 2, 2, 2);
                for (idx, kind, start, size) in [(0, 1, 0, 320), (1, 2, 176, 80)] {
                    let p = 64 + row * idx;
                    put(&mut d, p, 4, kind);
                    put(&mut d, p + width, width, start);
                    put(&mut d, p + 2 * width, width, 0x1000 + start);
                    put(&mut d, p + 4 * width, width, size);
                }
                for (i, (tag, val)) in [(5, 0x1100), (10, 32), (29, 1), (1, 9), (0, 0)]
                    .into_iter()
                    .enumerate()
                {
                    let at = 176 + i * width * 2;
                    put(&mut d, at, width, tag);
                    put(&mut d, at + width, width, val);
                }
                d[256..273].copy_from_slice(b"\0$ORIGIN\0libx.so\0");
                let mut m = json!({});
                elf(&d, &mut m);
                assert_eq!(m["runpath"], "$ORIGIN");
                assert_eq!(m["imports"], json!(["libx.so"]));
                put(&mut d, 176 + 4 * width, width, 15);
                elf(&d, &mut m);
                assert_eq!(m["runpath"], "");
            }
        }
    }
    #[test]
    fn mach_uses_dylib_basename_and_current_version() {
        for big in [true, false] {
            let mut d = [0u8; 80];
            let mut put = |p: usize, x: u32| {
                d[p..p + 4].copy_from_slice(&if big {
                    x.to_be_bytes()
                } else {
                    x.to_le_bytes()
                })
            };
            put(0, 0xfeedfacf);
            put(16, 1);
            put(20, 48);
            put(32, 12);
            put(36, 48);
            put(40, 24);
            put(48, 0x010203);
            d[56..72].copy_from_slice(b"/usr/Foundation\0");
            let mut m = json!({});
            mach(&d, &mut m);
            assert_eq!(m["dylibs"]["Foundation"], 0x010203);
            assert_eq!(m["commands"], json!([12]));
        }
    }
}
