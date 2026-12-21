//! Bounded readers for the NFD APK, ZIP, DEX and .NET record families.
use super::{BTreeSet, Check, Scanner, bytes, crc, dword, word};
use crate::formats::{ClrMetadata, ClrStream};
use std::io::Read;

const MAX_ITEMS: usize = 131072;
const MAX_MANIFEST: usize = 16384;

pub(super) fn inspect(s: &mut Scanner<'_>) {
    match s.file.format.as_str() {
        "JavaClass" => {} // The pinned JavaClass module adds no specific detections.
        _ => {
            if s.file.format == "JAR" {
                // NFD_JAR derives its OS record from the underlying XZip.
                s.add(
                    "Operation system",
                    "Unknown",
                    "",
                    "NOEXEC, Data, Archive",
                    None,
                );
            }
            if s.file.format == "APK" {
                apk(s);
            }
            archive(s);
        }
    }
}

fn apk(s: &mut Scanner<'_>) {
    s.add(
        "Operation system",
        s.db.name("ANDROID"),
        "",
        "Universal, Data, Package",
        None,
    );
    s.indexed_strings(
        "g_APK_file_records",
        s.file.sections.iter().map(|x| crc(&x.name)),
    );
    static APK_EXPRESSIONS: std::sync::OnceLock<Vec<Option<regex::Regex>>> =
        std::sync::OnceLock::new();
    let expressions = APK_EXPRESSIONS.get_or_init(|| {
        s.db.table("g_APK_fileExp_records")
            .iter()
            .map(|row| {
                if let Check::String(expr, _) = row.check {
                    regex::Regex::new(expr).ok()
                } else {
                    None
                }
            })
            .collect()
    });
    for (r, expr) in s.db.table("g_APK_fileExp_records").iter().zip(expressions) {
        if let Some(re) = expr
            && let Some(entry) = s.file.sections.iter().find(|m| re.is_match(&m.name))
        {
            s.emit(r, Some(entry.offset));
        }
    }
    let kotlin = s.file.sections.iter().any(|e| {
        matches!(
            e.name.as_str(),
            "META-INF/androidx.core_core-ktx.version" | "kotlin/kotlin.kotlin_builtins"
        )
    });
    s.add(
        "Language",
        if kotlin { "Kotlin" } else { "Java" },
        "",
        "",
        None,
    );
}

// Read only selected package metadata in memory, never extract file paths.
fn manifest(data: &[u8], central: &[u8]) -> Option<String> {
    if word(central, 8)? & 1 != 0 {
        return None;
    }
    let offset = dword(central, 42)? as usize;
    let local = bytes(data, offset, 30)?;
    if !local.starts_with(b"PK\x03\x04") || word(local, 6)? & 1 != 0 {
        return None;
    }
    let len = dword(central, 24)? as usize;
    let packed = dword(central, 20)? as usize;
    if !(1..=MAX_MANIFEST).contains(&len) || packed > 65536 {
        return None;
    }
    let start =
        offset.checked_add(30 + usize::from(word(local, 26)?) + usize::from(word(local, 28)?))?;
    let payload = bytes(data, start, packed)?;
    let raw = match word(central, 10)? {
        0 => payload.to_vec(),
        8 => {
            let mut out = Vec::with_capacity(len);
            flate2::read::DeflateDecoder::new(payload)
                .take((len + 1) as u64)
                .read_to_end(&mut out)
                .ok()?;
            out
        }
        _ => return None,
    };
    if raw.len() != len || crc32fast::hash(&raw) != dword(central, 16)? {
        return None;
    }
    String::from_utf8(raw).ok()
}

fn jar_manifest(s: &mut Scanner<'_>, text: &str) {
    let field = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap_or("")
            .trim()
    };
    let maker = field("Created-By:");
    let jdk = field("Build-Jdk:");
    if !jdk.is_empty() {
        s.add("Tool", "JDK", jdk, "", None);
    }
    let vendors = [
        ("Apple Inc.", "APPLEJDK"),
        ("IBM Corporation", "IBMJDK"),
        ("AdoptOpenJdk", "OPENJDK"),
        ("JetBrains s.r.o", "JETBRAINS"),
        ("Jeroen Frijters", "IKVMDOTNET"),
        ("BEA Systems, Inc.", "BEAWEBLOGIC"),
        ("Oracle Corporation", ""),
        ("Sun Microsystems Inc.", ""),
        ("The FreeBSD Foundation", ""),
        ("Google Inc.", ""),
        ("Alibaba", ""),
    ];
    for (name, id) in vendors {
        if maker.contains(&format!("({name})")) {
            if !id.is_empty() {
                s.add("Tool", s.db.name(id), "", "", None);
            }
            if id != "OPENJDK" {
                s.add(
                    "Tool",
                    "JDK",
                    maker.split_whitespace().next().unwrap_or(""),
                    "",
                    None,
                );
            }
        }
    }
    // NFD_JAR collects Ant-Version internally but does not promote that
    // entry to its public list of tool records.
}

fn office(s: &mut Scanner<'_>, data: &str) {
    let prop = |key: &str| {
        data.split_once(&format!("<{key}>"))
            .and_then(|(_, v)| v.split_once(&format!("</{key}>")))
            .map(|p| p.0)
            .unwrap_or("")
    };
    let app = prop("Application");
    let id = match app {
        "Microsoft Office Word" => "MICROSOFTOFFICEWORD",
        "Microsoft Excel" | "SheetJS" => "MICROSOFTEXCEL",
        "Microsoft Visio" => "MICROSOFTVISIO",
        _ => "MICROSOFTOFFICE",
    };
    s.add(
        "Format",
        s.db.name(id),
        prop("AppVersion"),
        if app == "SheetJS" { "SheetJS" } else { "" },
        None,
    );
}
// NFD_ZIP deliberately handles APKS as a ZIP container, not as the first
// embedded APK. Outer metadata and member detections must remain separate.
fn archive(s: &mut Scanner<'_>) {
    let data = s.data;
    let tail = &data[data.len().saturating_sub(65557)..];
    let Some(end) = memchr::memmem::rfind(tail, b"PK\x05\x06").and_then(|p| bytes(tail, p, 22))
    else {
        return;
    };
    let Some(central) = dword(end, 16).map(|p| p as usize) else {
        return;
    };
    if s.file.format == "APK" {
        signatures(s, central);
    }
    let Some(mut rows) = data.get(central..) else {
        return;
    };
    let mut count = 0;
    let mut version = 0;
    let mut encrypted = false;
    let mut manifests = 0;
    for index in 0..usize::from(word(end, 10).unwrap_or(0)).min(20000) {
        if index & 255 == 0 && s.cancelled() {
            return;
        }
        let Some(row) = rows.get(..46) else { break };
        if !row.starts_with(b"PK\x01\x02") {
            break;
        }
        let n = usize::from(word(row, 28).unwrap());
        let next =
            46 + n + usize::from(word(row, 30).unwrap()) + usize::from(word(row, 32).unwrap());
        let Some(rest) = rows.get(next..) else { break };
        let name = &rows[46..46 + n];
        version = version.max(row[6]);
        encrypted |= row[8] & 1 != 0;
        count += 1;
        if manifests < 8
            && matches!(
                name,
                b"META-INF/MANIFEST.MF"
                    | b"docProps/app.xml"
                    | b"meta.xml"
                    | b"META-INF/androidx.core_core.version"
            )
        {
            manifests += 1;
            if let Some(text) = manifest(data, row) {
                match name {
                    b"META-INF/MANIFEST.MF" if s.file.format == "JAR" => jar_manifest(s, &text),
                    b"META-INF/androidx.core_core.version" if s.file.format == "APK" => {
                        let v = text.lines().next().unwrap_or("").trim();
                        if v.len() <= 128 && !v.chars().any(char::is_control) {
                            s.add("Library", s.db.name("ANDROIDJETPACK"), v, "", None);
                        }
                    }
                    b"docProps/app.xml" if s.file.format == "ZIP" => office(s, &text),
                    b"meta.xml" if s.file.format == "ZIP" && text.contains(":opendocument:") => {
                        s.add("Format", s.db.name("OPENDOCUMENT"), "", "", None)
                    }
                    _ => {}
                }
            }
        }
        rows = rest;
    }
    if s.options.all_types && matches!(s.file.format.as_str(), "JAR" | "APK") {
        return; // the driver already runs a separate ZIP view
    }
    let mut info = format!("{count} records inspected");
    if version > 0 {
        info.push_str(&format!(
            ", Declared minimum reader version: {}.{} (inspected entries)",
            version / 10,
            version % 10
        ));
    }
    if encrypted {
        info.push_str(", Encrypted");
    }
    s.add("Format", "ZIP", "", &info, Some(0));
}

// ECMA-335 II.24.2.4 #US strings carry a compressed byte count and a final
// flag byte; it is not part of the string to compare.
fn compressed(d: &[u8]) -> Option<(usize, usize)> {
    let b = usize::from(*d.first()?);
    if b < 128 {
        Some((b, 1))
    } else if b < 192 {
        Some((((b & 63) << 8) | usize::from(*d.get(1)?), 2))
    } else if b < 224 {
        Some((
            (u32::from_be_bytes(d.get(..4)?.try_into().ok()?) & 0x1fff_ffff) as usize,
            4,
        ))
    } else {
        None
    }
}

fn heaps(s: &mut Scanner<'_>, streams: &[ClrStream], raw: bool) {
    for stream in streams.iter().take(64) {
        let Some(data) = bytes(s.data, stream.offset, stream.size) else {
            continue;
        };
        let (table, values) = match stream.name.as_str() {
            "#Strings" => {
                let strings = data
                    .split(|b| *b == 0)
                    .take(MAX_ITEMS)
                    .filter(|v| !v.is_empty() && v.len() <= 1024)
                    .filter_map(|x| std::str::from_utf8(x).ok().map(crc))
                    .collect();
                (
                    if raw {
                        "_DOTNET_dot_ansistrings_records"
                    } else {
                        "_PE_dot_ansistrings_records"
                    },
                    strings,
                )
            }
            "#US" => {
                let mut d = data.get(1..).unwrap_or_default();
                let mut strings = BTreeSet::new();
                for _ in 0..MAX_ITEMS {
                    let Some((n, len)) = compressed(d) else { break };
                    let Some(value) = bytes(d, len, n) else { break };
                    d = &d[len + n..];
                    if !(3..=2049).contains(&n) || n % 2 == 0 {
                        continue;
                    }
                    let units: Vec<_> = value[..n - 1]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|u| u16::from_le_bytes(*u))
                        .collect();
                    if let Ok(text) = String::from_utf16(&units) {
                        strings.insert(crc(&text));
                    }
                }
                (
                    if raw {
                        "_DOTNET_dot_unicodestrings_records"
                    } else {
                        "_PE_dot_unicodestrings_records"
                    },
                    strings,
                )
            }
            _ => continue,
        };
        s.strings(table, &values);
    }
}
pub(super) fn clr(s: &mut Scanner<'_>, clr: &ClrMetadata) {
    s.add("Library", s.db.name("DOTNET"), &clr.version, "", None);
    heaps(s, &clr.streams, false);
}

pub(super) fn standalone(s: &mut Scanner<'_>) {
    let d = s.data;
    let Some(n) = dword(d, 12) else { return };
    let Some(mut p) = (n as usize).checked_add(19).map(|v| v & !3) else {
        return;
    };
    if bytes(d, p, 4).is_none() {
        return;
    }
    let count = word(d, p + 2).unwrap_or(0);
    p += 4;
    let mut streams = Vec::new();
    for _ in 0..count.min(64) {
        let Some(header) = bytes(d, p, 8) else { return };
        let Some(name) = d.get(p + 8..) else { return };
        let Some(n) = name.iter().take(32).position(|b| *b == 0) else {
            return;
        };
        streams.push(ClrStream {
            name: String::from_utf8_lossy(&name[..n]).into_owned(),
            offset: dword(header, 0).unwrap() as usize,
            size: dword(header, 4).unwrap() as usize,
        });
        p += 8 + ((n + 4) & !3);
    }
    heaps(s, &streams, true);
}

// APK Signing Block v2/v3: the two size words and the footer magic must
// agree. Only block IDs are read. Certificates and signatures are not
// interpreted, trusted or extracted.
fn signatures(s: &mut Scanner<'_>, central: usize) {
    let Some(input) = s.data.get(..central) else {
        return;
    };
    let Some(footer) = input.len().checked_sub(24) else {
        return;
    };
    if input.get(footer + 8..) != Some(b"APK Sig Block 42") {
        return;
    }
    let read = |b: &[u8]| {
        b.first_chunk::<8>()
            .and_then(|v| usize::try_from(u64::from_le_bytes(*v)).ok())
    };
    let Some(size) = read(&input[footer..]).filter(|n| *n >= 24) else {
        return;
    };
    let Some(start) = central.checked_sub(size).and_then(|v| v.checked_sub(8)) else {
        return;
    };
    if read(&input[start..]) != Some(size) {
        return;
    }
    let mut body = &input[start + 8..footer];
    let mut v2 = false;
    let mut v3 = false;
    let mut walle = false;
    let mut play = false;
    let mut unknown = None;
    for _ in 0..4096 {
        if body.is_empty() {
            break;
        }
        let Some(n) = read(body).filter(|n| *n >= 4 && *n <= body.len().saturating_sub(8)) else {
            return;
        };
        let Some(id) = dword(body, 8) else { return };
        match id {
            0x7109_871a => v2 = true,
            0xf053_68c0 => v3 = true,
            0x4272_6577 => {}
            _ => {
                walle |= id == 0x7177_7777;
                play |= id == 0x2146_444e;
                if id > 65535 && unknown.is_none() {
                    unknown = Some(id);
                }
            }
        }
        body = &body[8 + n..];
    }
    if !body.is_empty() {
        return;
    }
    if v2 || v3 {
        s.add(
            "Sign tool",
            s.db.name("APKSIGNATURESCHEME"),
            if v2 { "v2" } else { "v3" },
            "",
            Some(start),
        );
    }
    if walle {
        s.add("Tool", s.db.name("WALLE"), "", "", Some(start));
    }
    if play {
        s.add("Tool", s.db.name("GOOGLEPLAY"), "", "", Some(start));
    }
    if s.options.verbose
        && let Some(id) = unknown
    {
        s.add(
            "Sign tool",
            s.db.name("UNKNOWN0"),
            &format!("{id:08x}"),
            "",
            Some(start),
        );
    }
}
