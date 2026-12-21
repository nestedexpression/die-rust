//! NFD executable dispatch and selected per-format inference handlers.
use super::{Check, Scanner, bytes, contains, dword};

pub(super) fn inspect(s: &mut Scanner<'_>) {
    // Header-only ELF probes without any section/program payload fall back
    // to the generic root in the 4.1 desktop scanner.
    if s.file.format == "ELF"
        && s.file.sections.is_empty()
        && s.data.len() <= if s.file.bitness == Some(64) { 64 } else { 52 }
    {
        return;
    }
    if s.file.format != "COM" || s.options.verbose {
        s.os();
    }
    match s.file.format.as_str() {
        "COM" => {
            s.prefix("g_COM_records", 0);
            s.prefix("g_COM_Exp_records", 0);
            if !s.options.verbose
                && s.results
                    .iter()
                    .any(|r| matches!(r.kind.as_str(), "Protector" | "Packer" | "Tool"))
            {
                s.os();
            }
        }
        "MSDOS" | "DOS4G" | "DOS16M" => {
            s.prefix("g_MSDOS_linker_header_records", 0);
            s.prefix("g_MSDOS_header_records", 0);
            if let Some(ep) = s.file.entry_offset {
                s.prefix("g_MSDOS_entrypoint_records", ep);
                s.prefix("g_MSDOS_entrypointExp_records", ep);
            }
            let end = s.file.sections.first().map_or(s.data.len(), |x| {
                x.offset.saturating_add(x.size).min(s.data.len())
            });
            for r in s.db.table("vintage") {
                if let Check::String(text, _) = r.check
                    && let Some(p) = memchr::memmem::find(&s.data[..end], text.as_bytes())
                {
                    s.emit(r, Some(p));
                }
            }
        }
        "NE" => {
            if let Some(p) = s.file.entry_offset {
                s.prefix("g_NE_entrypoint_records", p);
            }
            if contains(s.data, b"Borland C++ - Copyright 1995 Borland Intl.") {
                s.add("Compiler", s.db.name("BORLANDCPP"), "1995", "", None);
            }
        }
        "ELF" => elf(s),
        "MACH" => mach(s),
        _ => {}
    }
}

fn elf(s: &mut Scanner<'_>) {
    if let Some(ep) = s.file.entry_offset {
        s.prefix("g_ELF_entrypoint_records", ep);
    }
    let mut budget = 1024 * 1024;
    for sec in &s.file.sections {
        let Some(data) = bytes(s.data, sec.offset, sec.size) else {
            continue;
        };
        match sec.name.as_str() {
            ".comment" => {
                let n = data.len().min(budget);
                budget -= n;
                for line in data[..n]
                    .split(|b| *b == 0)
                    .filter(|v| !v.is_empty() && v.len() <= 1024)
                    .take(4096)
                {
                    if let Ok(text) = std::str::from_utf8(line) {
                        comment(s, text, sec.offset);
                    }
                }
            }
            ".note.go.buildid" | ".note.go.build-id" if contains(data, b"Go\0") => {
                s.add("Compiler", s.db.name("GO"), "", "", Some(sec.offset));
            }
            ".note.gnu.gold-version" => {
                let version = data
                    .split(|b| *b == 0)
                    .find_map(|x| {
                        std::str::from_utf8(x)
                            .ok()?
                            .split_once("gold ")
                            .map(|p| p.1)
                    })
                    .unwrap_or("");
                s.add("Linker", s.db.name("GOLD"), version, "", Some(sec.offset));
            }
            _ => {}
        }
    }
}

fn comment(s: &mut Scanner<'_>, text: &str, offset: usize) {
    let first = |v: &str| v.split_whitespace().next().unwrap_or("").to_string();
    if text.contains("GCC:") {
        let detail = ["MinGW", "MSYS2", "Cygwin"]
            .into_iter()
            .find(|x| text.contains(x))
            .unwrap_or("");
        let version = if let Some((_, v)) = text.split_once("(GNU) c ") {
            v
        } else if text.contains("GNU") {
            text.splitn(3, ' ').nth(2).unwrap_or("")
        } else if text.contains("(Ubuntu ") {
            text.split_once(") ")
                .map_or("", |(_, v)| v.split_whitespace().next().unwrap_or(""))
        } else if let Some((_, v)) = text.split_once("GCC: (c) ") {
            v
        } else {
            text.split_whitespace().next_back().unwrap_or("")
        };
        s.add("Compiler", s.db.name("GCC"), version, detail, Some(offset));
    }
    for (needle, key) in [
        ("Android clang", "ANDROIDCLANG"),
        ("Alipay clang", "ALIPAYCLANG"),
        ("Alpine clang", "ALPINECLANG"),
        ("Alibaba clang", "ALIBABACLANG"),
        ("Plex clang", "PLEXCLANG"),
        ("Ubuntu clang", "UBUNTUCLANG"),
        ("Debian clang", "DEBIANCLANG"),
        ("Apportable clang", "APPORTABLECLANG"),
        ("Apple LLVM version", "APPLELLVM"),
    ] {
        if let Some((_, tail)) = text.split_once(needle) {
            let ver = tail.trim_start().strip_prefix("version ").unwrap_or(tail);
            s.add("Compiler", s.db.name(key), &first(ver), "", Some(offset));
        }
    }
    for (prefix, kind, key) in [
        ("Linker: LLD ", "Linker", "LLD"),
        ("mold ", "Linker", "MOLD"),
        ("rustc version ", "Compiler", "RUST"),
        ("rustc ", "Compiler", "RUST"),
        ("clang version ", "Compiler", "CLANG"),
        ("The Netwide Assembler ", "Compiler", "NASM"),
        ("DynASM ", "Compiler", "DYNASM"),
        (
            "Snapdragon LLVM ARM Compiler ",
            "Compiler",
            "SNAPDRAGONLLVMARM",
        ),
    ] {
        if let Some(v) = text.strip_prefix(prefix) {
            s.add(kind, s.db.name(key), &first(v), "", Some(offset));
        }
    }
    for (label, kind, key) in [
        ("ARM Assembler, ", "Compiler", "ARMASSEMBLER"),
        ("ARM Linker, ", "Linker", "ARMLINKER"),
        ("ARM C Compiler, ", "Compiler", "ARMC"),
        ("ARM C/C++ Compiler, ", "Compiler", "ARMCCPP"),
        ("ARM NEON C/C++ Compiler, ", "Compiler", "ARMNEONCCPP"),
        ("ARM/Thumb C/C++ Compiler, ", "Compiler", "ARMTHUMBCCPP"),
        ("Thumb C Compiler, ", "Compiler", "THUMBC"),
    ] {
        if let Some((_, ver)) = text.split_once(label) {
            s.add(
                kind,
                s.db.name(key),
                ver.trim_end_matches(']'),
                "",
                Some(offset),
            );
        }
    }
}

fn version(raw: u32) -> String {
    let (a, b, c) = (raw >> 16, (raw >> 8) & 255, raw & 255);
    format!("{a}.{b}.{c}")
}

type SdkRow = ((&'static str, &'static str), [&'static str; 3]);
include!("apple.inc");

fn apple_sdk(s: &mut Scanner<'_>, id: &str, raw: u32, detail: &str) {
    let version = if raw == 0 {
        String::new()
    } else {
        version(raw)
    };
    s.add("Tool", s.db.name(id), &version, "", None);
    let key = version.trim_end_matches(".0");
    let [xcode, clang, swift] = APPLE_SDK
        .binary_search_by(|(item, _)| item.cmp(&(id, key)))
        .ok()
        .map_or(["", "", ""], |i| APPLE_SDK[i].1);
    s.add("Tool", s.db.name("XCODE"), xcode, "", None);
    if !clang.is_empty() {
        s.add("Compiler", s.db.name("CLANG"), clang, detail, None);
    }
    if !swift.is_empty() {
        s.add("Compiler", s.db.name("SWIFT"), swift, "", None);
    }
}

fn mach(s: &mut Scanner<'_>) {
    let import = |name: &str| {
        s.file
            .imports
            .iter()
            .any(|lib| lib.rsplit('/').next() == Some(name))
    };
    let section = |name: &str| s.file.sections.iter().any(|x| x.name == name);
    let objc = section("__objc_selrefs") || section("__OBJC") || import("libobjc.A.dylib");
    let swift = section("__swift5_proto")
        || section("__swift5_types")
        || section("__swift2_proto")
        || import("libswiftCore.dylib");
    let has_gcc = import("libgcc_s.1.dylib");
    let foundation = import("Foundation");
    let detail = if objc { "Objective-C" } else { "" };
    for (enabled, id) in [
        (foundation, "FOUNDATION"),
        (import("QtCore") || section(".qtmimedatabase"), "QT"),
        (import("Carbon"), "CARBON"),
        (import("Cocoa"), "COCOA"),
    ] {
        if enabled {
            s.add("Library", s.db.name(id), "", "", None);
        }
    }
    if has_gcc {
        s.add("Compiler", s.db.name("GCC"), "", detail, None);
    }
    let be = s.data.first() == Some(&0xfe);
    let val = |data: &[u8], p| dword(data, p).map(|v| if be { v.swap_bytes() } else { v });
    let start = if s.file.bitness == Some(64) { 32 } else { 28 };
    let count = val(s.data, 16).unwrap_or_default().min(65536);
    let Some(mut rows) = bytes(s.data, start, val(s.data, 20).unwrap_or_default() as usize) else {
        return;
    };
    let mut sdk: Option<(&str, u32)> = None;
    for _ in 0..count {
        let Some(n) = val(rows, 4).filter(|v| *v >= 8).map(|v| v as usize) else {
            break;
        };
        let Some(row) = rows.get(..n) else { break };
        rows = &rows[n..];
        let cmd = val(row, 0).unwrap();
        match cmd {
            0x1d => s.add("Sign tool", s.db.name("CODESIGN"), "", "", None),
            0x0c | 0x80000018 | 0x8000001f | 0x80000023 => {
                if let Some(path) = val(row, 8).and_then(|p| row.get(p as usize..)) {
                    let path = path.split(|&v| v == 0).next().unwrap_or_default();
                    let lib = path.rsplit(|&v| v == b'/').next().unwrap_or_default();
                    let id = match lib {
                        b"Foundation" => "FOUNDATION",
                        b"QtCore" => "QT",
                        _ => "",
                    };
                    if !id.is_empty()
                        && let Some(n) = val(row, 16)
                    {
                        s.add("Library", s.db.name(id), &version(n), "", None);
                    }
                }
            }
            0x24 | 0x25 | 0x2f | 0x30 | 0x32 => {
                let platform = match cmd {
                    0x24 => 1,
                    0x25 => 2,
                    0x2f => 3,
                    0x30 => 4,
                    _ => val(row, 8).unwrap_or_default(),
                };
                let id = match platform {
                    1 => "MACOSSDK",
                    2 | 7 => "IOSSDK",
                    3 | 8 => "TVOSSDK",
                    4 | 9 => "WATCHOSSDK",
                    5 => "BRIDGEOS",
                    _ => "",
                };
                if !id.is_empty()
                    && (cmd == 0x32 || sdk.is_none())
                    && let Some(n) = val(row, if cmd == 0x32 { 16 } else { 12 })
                {
                    sdk = Some((id, n));
                }
                if cmd == 0x32
                    && let Some(tools) = row.get(24..)
                {
                    for tool in tools
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .take(val(row, 20).unwrap_or_default().min(256) as usize)
                    {
                        let Some(kind) = val(tool, 0) else { continue };
                        let ver = version(val(tool, 4).unwrap_or_default());
                        match kind {
                            1 => s.add("Compiler", s.db.name("CLANG"), &ver, detail, None),
                            2 => s.add("Compiler", s.db.name("SWIFT"), &ver, "", None),
                            3 => s.add("Linker", s.db.name("XCODELINKER"), &ver, "", None),
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    // Explicit tool versions are inserted first and override SDK inference.
    if let Some((id, raw)) = sdk {
        apple_sdk(s, id, raw, detail);
    }
    // nfd_mach.cpp assigns clang when neither compiler was identified.
    if !has_gcc
        && !s
            .results
            .iter()
            .any(|r| r.kind == "Compiler" && r.name == s.db.name("CLANG"))
    {
        s.add("Compiler", s.db.name("CLANG"), "", detail, None);
    }
    if swift {
        s.add("Compiler", s.db.name("SWIFT"), "", "", None);
    }
}
