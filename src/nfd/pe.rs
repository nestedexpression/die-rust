//! Windows-specific NFD table scans. Only native parser output and bounded
//! views of the original file are consumed, including when inspecting .NET.
use super::{Check, Scanner, bytes, crc, dword, formats, managed, update, word};
use crate::formats::PeMetadata;

pub(super) fn inspect(s: &mut Scanner<'_>) {
    s.os();
    s.prefix("g_MSDOS_linker_header_records", 0);
    s.prefix("_PE_header_records", 0);
    if let Some(ep) = s.file.entry_offset {
        s.prefix("_PE_entrypoint_records", ep);
        s.prefix("_PE_entrypointExp_records", ep);
    }
    let owned;
    let pe = match s.options.metadata {
        Some(pe) => pe,
        None => {
            let Some(parsed) = formats::pe_metadata(s.data) else {
                return;
            };
            owned = parsed;
            &owned
        }
    };
    rich(s);
    import_records(s, pe);
    resources(s, pe);
    let sections = s.file.sections.iter().map(|x| crc(&x.name)).collect();
    s.strings("_PE_sectionNames_records", &sections);
    if let Some(overlay) = &pe.overlay
        && overlay.size > 0
    {
        for table in [
            "g_binary_records",
            "g_archive_records",
            "g_PE_overlay_records",
        ] {
            s.prefix(table, overlay.offset);
        }
    }
    for record in &pe.debug {
        if let Some(offset) = record.offset
            && record.size >= 4
        {
            s.prefix("g_debugdata_records", offset);
        }
    }
    if let Some(clr) = &pe.clr {
        managed::clr(s, clr);
    }
    if let Some(code) = s
        .file
        .sections
        .iter()
        .find(|x| x.name == ".text")
        .or_else(|| {
            s.file
                .sections
                .iter()
                .zip(&pe.section_headers)
                .find(|(_, h)| h.executable)
                .map(|(x, _)| x)
        })
    {
        let table = if pe.has_clr {
            "_PE_dot_codesection_records"
        } else {
            "_PE_codesection_records"
        };
        s.memory(table, code.offset, code.size);
    }
    microsoft(s, pe);
    if !pe.has_clr
        && let Some(ep) = s.file.entry_offset
        && let Some(sec) = s
            .file
            .sections
            .iter()
            .find(|x| ep.checked_sub(x.offset).is_some_and(|p| p < x.size))
    {
        s.memory("_PE_entrypointsection_records", sec.offset, sec.size);
    }
}

fn import_records(s: &mut Scanner<'_>, pe: &PeMetadata) {
    let mut total = 0u64;
    let mut stream = 0u32;
    let mut positions = Vec::new();
    let mut count = 0usize;
    for dll in pe.imports.iter().filter(|dll| !dll.delayed) {
        let mut position = 0u32;
        let library = update(0, &dll.library);
        let spaced = update(library, " ");
        for symbol in &dll.symbols {
            let ordinal;
            let name = if let Some(name) = &symbol.name {
                name.as_str()
            } else if let Some(value) = symbol.ordinal {
                ordinal = value.to_string();
                &ordinal
            } else {
                continue;
            };
            total = total.wrapping_add(u64::from(!update(spaced, name)));
            stream = update(update(stream, &dll.library), name);
            position = update(position, name);
            count += 1;
        }
        positions.push(!position);
    }
    if count == 0 || pe.limits_reached {
        return;
    }
    s.constants("_PE_importhash_records", total, u64::from(!stream));
    s.constants(
        "_PE_importhash_records_armadillo",
        total,
        u64::from(!stream),
    );
    for (index, hash) in positions.into_iter().enumerate() {
        s.constants(
            "_PE_importpositionhash_records",
            index as u64,
            u64::from(hash),
        );
    }
}

// Decode type/name pairs, not resource payloads. Offsets are relative to the
// root of IMAGE_DIRECTORY_ENTRY_RESOURCE. Depth and fan-out are bounded.
fn resource_entries(data: &[u8], offset: usize) -> Option<&[u8]> {
    let header = bytes(data, offset, 16)?;
    let count = usize::from(word(header, 12)?) + usize::from(word(header, 14)?);
    bytes(data, offset.checked_add(16)?, count.checked_mul(8)?)
}
fn resource_name(data: &[u8], raw: u32) -> Option<String> {
    if raw & 0x8000_0000 == 0 {
        return Some(raw.to_string());
    }
    let offset = (raw & 0x7fff_ffff) as usize;
    let size = usize::from(word(data, offset)?);
    if size > 255 {
        return None;
    }
    let words = bytes(data, offset + 2, size * 2)?.as_chunks::<2>().0;
    String::from_utf16(
        &words
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect::<Vec<_>>(),
    )
    .ok()
}
fn resources(s: &mut Scanner<'_>, pe: &PeMetadata) {
    let Some(dir) = pe.directories.iter().find(|d| d.index == 2) else {
        return;
    };
    let Some(start) = dir.offset else { return };
    let Some(raw) = bytes(s.data, start, dir.size as usize) else {
        return;
    };
    let Some(top) = resource_entries(raw, 0) else {
        return;
    };
    let mut budget = 16384;
    for head in top.as_chunks::<8>().0.iter().take(4096) {
        let Some(ty) = resource_name(raw, dword(head, 0).unwrap()) else {
            continue;
        };
        let second = dword(head, 4).unwrap();
        if second & 0x8000_0000 == 0 {
            continue;
        }
        let Some(entries) = resource_entries(raw, (second & 0x7fff_ffff) as usize) else {
            continue;
        };
        for row in entries.as_chunks::<8>().0 {
            if budget == 0 {
                return;
            }
            budget -= 1;
            let Some(name) = resource_name(raw, dword(row, 0).unwrap()) else {
                continue;
            };
            for r in s.db.table("_PE_resources_records") {
                if let Check::Resource(a, b) = r.check
                    && a == ty
                    && (b == name || b == "(quint32)-1")
                {
                    s.emit(r, Some(start));
                }
            }
        }
    }
}

fn rich(s: &mut Scanner<'_>) {
    let Some(nt) = dword(s.data, 0x3c).map(|n| n as usize) else {
        return;
    };
    let Some(stub) = s.data.get(0x40..nt.min(1024 * 1024)) else {
        return;
    };
    let Some(pos) = memchr::memmem::rfind(stub, b"Rich") else {
        return;
    };
    let Some(key) = dword(stub, pos + 4) else {
        return;
    };
    let Some(begin) = (0..pos.saturating_sub(15)).step_by(4).rev().find(|p| {
        dword(stub, *p) == Some(0x536e_6144 ^ key)
            && [4, 8, 12].iter().all(|n| dword(stub, *p + n) == Some(key))
    }) else {
        return;
    };
    let minor = s.data.get(nt + 27).copied().unwrap_or_default();
    let mut picks = std::collections::BTreeMap::new();
    for row in stub[begin + 16..pos].as_chunks::<8>().0.iter().take(4096) {
        let encoded = dword(row, 0).unwrap() ^ key;
        let id = u64::from(encoded >> 16);
        let build = encoded as u16;
        for r in s.db.table("g_MS_rich_records") {
            if !matches!(r.kind, "Compiler" | "Linker") {
                continue;
            }
            let Check::Constants(code, ver) = r.check else {
                continue;
            };
            if id != code || (ver != 0xffff_ffff && ver != u64::from(build)) {
                continue;
            }
            let name = match r.id {
                "UNIVERSALTUPLECOMPILER" if r.info == "Basic" => "VISUALBASIC",
                "UNIVERSALTUPLECOMPILER" => "VISUALCCPP",
                id => id,
            };
            let version = if ver == 0xffff_ffff {
                rich_version(r.version, build, minor, name)
            } else {
                r.version.to_owned()
            };
            let picked = picks.entry(name).or_insert((r, version.clone()));
            if version > picked.1 {
                *picked = (r, version);
            }
        }
    }
    if picks.contains_key("VISUALBASIC") {
        picks.remove("VISUALCCPP");
    }
    if picks.contains_key("VISUALBASIC") || picks.contains_key("VISUALCCPP") {
        picks.remove("MASM");
    }
    for (name, (r, version)) in picks {
        s.add(
            r.kind,
            s.db.name(name),
            &version,
            r.info,
            Some(0x40 + begin),
        );
    }
}

fn rich_version(base: &str, build: u16, linker_minor: u8, name: &str) -> String {
    let major = base
        .split('.')
        .next()
        .and_then(|v| v.parse::<u8>().ok())
        .unwrap_or_default();
    if build <= 25000 || major < 14 {
        return format!("{base}.{build}");
    }
    let ranges = [
        (25506, 10),
        (25830, 11),
        (26128, 12),
        (26428, 13),
        (26726, 14),
        (26926, 15),
        (27508, 16),
        (27702, 20),
        (27905, 21),
        (28105, 22),
        (28314, 23),
        (28610, 24),
        (28805, 25),
        (29110, 26),
        (29333, 27),
        (30133, 28),
        (30401, 29),
        (30818, 30),
        (31114, 31),
        (31424, 32),
        (31721, 33),
        (32019, 34),
        (32323, 35),
        (32822, 36),
        (33130, 37),
        (33520, 38),
        (33811, 39),
        (34120, 40),
        (34436, 41),
        (34808, 42),
        (35000, 43),
        (35214, 44),
        (36000, 50),
    ];
    let minor = if name == "MICROSOFTLINKER" && (10..=40).contains(&linker_minor) {
        linker_minor
    } else {
        ranges
            .into_iter()
            .find(|(limit, _)| build < *limit)
            .map(|(_, n)| n)
            .unwrap_or(50)
    };
    format!("{major}.{minor:02}.{build}")
}

fn microsoft(s: &mut Scanner<'_>, pe: &PeMetadata) {
    let label = s.db.name("MICROSOFTLINKER");
    if let Some(linker) = s
        .results
        .iter_mut()
        .find(|r| r.kind == "Linker" && r.name == label && r.version.is_empty())
        && let Some(pos) = dword(s.data, 0x3c).and_then(|pos| (pos as usize).checked_add(26))
        && let Some(pair) = bytes(s.data, pos, 2)
    {
        linker.version = format!("{}.{:02}", pair[0], pair[1]);
    }
    for dll in pe.imports.iter().filter(|x| !x.delayed) {
        let library = dll.library.to_ascii_uppercase();
        if !pe.has_clr {
            let vb = match library.as_str() {
                "VB40032.DLL" => Some("4.0"),
                "MSVBVM50.DLL" => Some("5.0"),
                "MSVBVM60.DLL" => Some("6.0"),
                _ => None,
            };
            if let Some(ver) = vb {
                s.add("Compiler", s.db.name("VISUALBASIC"), ver, "", None);
            }
        }
        if library.starts_with("MFC") && library.ends_with(".DLL") {
            let number = library[3..]
                .bytes()
                .take_while(u8::is_ascii_digit)
                .fold(0u32, |a, n| {
                    a.saturating_mul(10).saturating_add(u32::from(n - b'0'))
                });
            if number > 0 {
                let version = format!("{}.{:02}", number / 10, (number % 10) * 10);
                s.add(
                    "Library",
                    s.db.name("MFC"),
                    &version,
                    if library.ends_with("U.DLL") {
                        "Unicode"
                    } else {
                        ""
                    },
                    None,
                );
            }
        }
    }
    if let Some(compiler) = s
        .results
        .iter()
        .find(|r| r.kind == "Compiler" && r.name == s.db.name("VISUALCCPP"))
    {
        let linker = s
            .results
            .iter()
            .find(|r| r.kind == "Linker" && r.name == label)
            .map(|r| r.version.as_str())
            .unwrap_or("");
        let version = s.db.studio(&compiler.version, linker);
        if !version.is_empty() {
            s.add(
                "Tool",
                s.db.name("MICROSOFTVISUALSTUDIO"),
                version,
                "",
                None,
            );
        }
    }
    let contains = |kind: &str, key: &str| {
        s.results
            .iter()
            .any(|r| r.kind == kind && r.name == s.db.name(key))
    };
    let blocked = contains("Packer", "RLPACK") || contains("Packer", "BACKDOORPECOMPRESSPROTECTOR");
    let has_msvc = contains("Compiler", "VISUALCCPP");
    let has_linker = contains("Linker", "MICROSOFTLINKER");
    let has_studio = contains("Tool", "MICROSOFTVISUALSTUDIO");
    let simple = contains("Packer", "SIMPLEPACK");
    s.results.retain(|r| {
        let is = |kind: &str, id: &str| r.kind == kind && r.name == s.db.name(id);
        !(is("Packer", "AHPACKER")
            || blocked
                && (is("Linker", "MICROSOFTLINKER")
                    || is("Compiler", "MASM")
                    || is("Tool", "MASM32"))
            || has_msvc && is("Compiler", "BORLANDOBJECTPASCALDELPHI")
            || has_linker && is("Linker", "TURBOLINKER")
            || has_studio && is("Tool", "BORLANDDELPHI")
            || simple && is("Compiler", "FASM"))
    });
}
