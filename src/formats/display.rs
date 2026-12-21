//! DiE 4.1.0 presentation is not the same as the signature dispatch name.
//! --info also identifies several container/text families whose rules run
//! through the generic Binary module in normal scans.
use super::{FileInfo, View, content_hint};
use std::collections::BTreeMap;
use std::path::Path;

impl FileInfo {
    /// Label used in the original detect.filetype field, not a database path.
    pub fn raw_label(&self) -> String {
        match self.format.as_str() {
            "PE" | "ELF" => format!("{}{}", self.format, self.bitness.unwrap_or(32)),
            "MACH" => format!("Mach-O{}", self.bitness.unwrap_or(32)),
            "MACHOFAT" => "Mach-O FAT".into(),
            "JavaClass" => "Java Class".into(),
            "PYC" => "Python Bytecode".into(),
            "Amiga" => "Amiga Hunk".into(),
            "DOS4G" | "DOS16M" => "MSDOS".into(),
            "IPA" | "CFBF" | "ISO9660" | "FAT" | "RAR" | "" => "Binary".into(),
            _ => self.format.clone(),
        }
    }
}

type Fields = BTreeMap<String, String>;
fn put(m: &mut Fields, key: &str, value: impl Into<String>) {
    let val = value.into();
    if !val.is_empty() {
        m.insert(key.into(), val);
    }
}
fn kind(m: &mut Fields, name: &str, ext: &str, mime: &str) {
    put(m, "File type", name);
    put(m, "Extension", ext);
    put(m, "MIME", mime);
}

/// Fields inside the original --info JSON data.Info object. The display
/// pathname follows Qt's forward slash convention even on Windows.
pub fn native_info(data: &[u8], path: &Path, info: &FileInfo) -> BTreeMap<String, String> {
    let mut m = Fields::new();
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut normalized = std::path::PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => (),
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            _ => normalized.push(component),
        }
    }
    put(
        &mut m,
        "File name",
        normalized.to_string_lossy().replace('\\', "/"),
    );
    put(&mut m, "Size", data.len().to_string());
    let label = info.raw_label();
    let mut extra = None;
    let v = View::le(data);
    match info.format.as_str() {
        "PE" | "MSDOS" | "NE" | "LE" | "LX" | "DOS4G" | "DOS16M" => {
            kind(&mut m, &label, "", "application/x-msdos-program");
            put(&mut m, "Endianness", "LE");
            let h = v
                .u32(0x3c)
                .and_then(|p| v.at(p as usize))
                .unwrap_or(View::le(&[]));
            let (arch, mode, os, ty, ext) = if info.format == "PE" {
                let wide = info.bitness == Some(64);
                let machine = h.u16(4).unwrap_or_default();
                let arch = match machine {
                    0 => "UNKNOWN",
                    0x014c => "I386",
                    0x8664 => "AMD64",
                    0x1c0 => "ARM",
                    0x1c4 => "ARMNT",
                    0xaa64 => "ARM64",
                    0x0200 => "IA64",
                    0x1f0 => "POWERPC",
                    0x5064 => "RISCV64",
                    0x1c2 => "THUMB",
                    0x1f1 => "POWERPCFP",
                    0x162 => "R3000",
                    0x166 => "R4000",
                    0x168 => "R10000",
                    0x169 => "WCEMIPSV2",
                    0x184 => "ALPHA",
                    0x284 => "ALPHA64",
                    0x1a2 => "SH3",
                    0x1a3 => "SH3DSP",
                    0x1a6 => "SH4",
                    0x1a8 => "SH5",
                    0x266 => "MIPS16",
                    0x366 => "MIPSFPU",
                    0x466 => "MIPSFPU16",
                    0xebc => "EBC",
                    0x5032 => "RISCV32",
                    0x5128 => "RISCV128",
                    0x6232 => "LOONGARCH32",
                    0x6264 => "LOONGARCH64",
                    0x9041 => "M32R",
                    _ => "Unknown",
                };
                let major = h.u16(64).unwrap_or_default();
                let minor = h.u16(66).unwrap_or_default();
                let windows = match (major, minor) {
                    (0..=5, _) if wide => "Server 2003",
                    (3, 10) => "NT 3.1",
                    (3, 50) => "NT 3.5",
                    (3, 51) => "NT 3.51",
                    (4, 0) => "95",
                    (4, 1) => "98",
                    (4, 9) => "Millenium",
                    (5, 0) => "2000",
                    (5, 1) => "XP",
                    (5, 2) => "Server 2003",
                    (6, 0) => "Vista",
                    (6, 1) => "7",
                    (6, 2) => "8",
                    (6, 3) => "8.1",
                    (10, 0) => "10",
                    _ if wide => "Server 2003",
                    _ => "XP",
                };
                let subsystem = h.u16(92).unwrap_or_default();
                let os = match subsystem {
                    5 => "OS/2".into(),
                    7 => "Posix".into(),
                    9 => "Windows CE".into(),
                    10..=13 => "UEFI".into(),
                    14 => "XBOX".into(),
                    _ => format!("Windows({windows})"),
                };
                let (ty, ext) = if matches!(subsystem, 1 | 8) {
                    ("Driver", "sys")
                } else if h.u16(22).unwrap_or_default() & 0x2000 != 0 {
                    ("DLL", "dll")
                } else {
                    match subsystem {
                        2 => ("GUI", "exe"),
                        3 | 7 => ("Console", "exe"),
                        9 => ("CE GUI", "exe"),
                        10 => ("EFI Application", "efi"),
                        11 => ("EFI Boot service driver", "efi"),
                        12 => ("EFI Runtime driver", "efi"),
                        14 => ("XBOX Application", "exe"),
                        _ => ("Application", "exe"),
                    }
                };
                (arch, if wide { "64-bit" } else { "32-bit" }, os, ty, ext)
            } else {
                match info.format.as_str() {
                    "NE" => {
                        let code = h.bytes.get(0x36).copied().unwrap_or_default();
                        let arch = if matches!(code, 4 | 5) { "386" } else { "286" };
                        let os = match code {
                            1 => "OS/2",
                            2 | 4 => "Windows",
                            3 => "MS-DOS(4.x)",
                            5 => "Borland OS Services",
                            _ => "Unknown",
                        };
                        let ty = if h.u16(12).unwrap_or_default() & 0x8000 != 0 {
                            "DLL"
                        } else {
                            "EXE"
                        };
                        (arch, "16SEG", os.into(), ty, "")
                    }
                    "LE" | "LX" => {
                        let arch = match h.u16(8) {
                            Some(1) => "80286",
                            Some(2) => "80386",
                            Some(3) => "80486",
                            Some(4) => "80586",
                            _ => "Unknown",
                        };
                        let os = match h.u16(10) {
                            Some(1) => "OS/2",
                            Some(2) => "Windows",
                            Some(3) => "MS-DOS(4.X)",
                            Some(4) => "Windows(386)",
                            _ => "Unknown",
                        };
                        (
                            arch,
                            if info.format == "LE" {
                                "16SEG"
                            } else {
                                "32-bit"
                            },
                            os.into(),
                            "EXE",
                            "",
                        )
                    }
                    _ => ("8086", "16-bit", "MS-DOS".into(), "EXE", ""),
                }
            };
            put(&mut m, "Architecture", arch);
            put(&mut m, "Mode", mode);
            put(&mut m, "Operation system", os);
            put(&mut m, "Type", ty);
            put(&mut m, "Extension", ext);
        }
        "ELF" => {
            let v = View {
                be: data.get(5) == Some(&2),
                ..v
            };
            let t = v.u16(16).unwrap_or_default();
            kind(
                &mut m,
                &label,
                if t == 3 { "so" } else { "elf" },
                "application/x-elf",
            );
            put(
                &mut m,
                "Endianness",
                match data.get(5) {
                    Some(1) => "LE",
                    Some(2) => "BE",
                    _ => "Unknown",
                },
            );
            put(
                &mut m,
                "Mode",
                format!("{}-bit", info.bitness.unwrap_or(32)),
            );
            put(
                &mut m,
                "Type",
                match t {
                    1 => "REL",
                    2 => "EXEC",
                    3 => "DYN",
                    4 => "CORE",
                    _ => "Unknown",
                },
            );
            put(
                &mut m,
                "Architecture",
                match v.u16(18).unwrap_or_default() {
                    0 => "NONE",
                    1 => "M32",
                    2 => "SPARC",
                    3 => "386",
                    4 => "68K",
                    5 => "88K",
                    6 => "486",
                    7 => "860",
                    8 => "MIPS",
                    9 => "S370",
                    10 => "MIPS_RS3_LE",
                    11 => "RS6000",
                    20 => "PPC",
                    21 => "PPC64",
                    22 => "S390",
                    40 => "ARM",
                    42 => "SH",
                    50 => "IA_64",
                    62 => "AMD64",
                    83 => "AVR",
                    183 => "AARCH64",
                    243 => "RISC_V",
                    258 => "LOONGARCH",
                    _ => "Unknown",
                },
            );
            put(
                &mut m,
                "Operation system",
                match data.get(7).copied().unwrap_or_default() {
                    1 => "Hewlett-Packard HP-UX".into(),
                    2 => "NetBSD".into(),
                    3 => "Linux".into(),
                    6 => "Sun Solaris".into(),
                    7 => "AIX".into(),
                    8 => "IRIX".into(),
                    9 => "FreeBSD".into(),
                    10 => "Compaq TRU64 UNIX".into(),
                    11 => "Novell Modesto".into(),
                    12 => "OpenBSD".into(),
                    13 => "Open VMS".into(),
                    14 => "Hewlett-Packard Non-Stop Kernel".into(),
                    15 => "Amiga Research OS".into(),
                    16 => "FenixOS".into(),
                    18 => "Open VOS".into(),
                    n => format!("Unix({n})"),
                },
            );
        }
        "MACH" | "MACHOFAT" => {
            let v = View {
                be: matches!(data.first(), Some(0xfe | 0xca)),
                ..v
            };
            let arch = |c| match c {
                7 => "I386",
                0x01000007 => "X86_64",
                12 => "ARM",
                0x0100000c => "ARM64",
                18 => "POWERPC",
                0x01000012 => "POWERPC64",
                _ => "Unknown",
            };
            put(&mut m, "Endianness", if v.be { "BE" } else { "LE" });
            if info.format == "MACHOFAT" {
                kind(&mut m, &label, "", "application/x-mach-binary");
                put(&mut m, "Type", "Bundle");
                put(&mut m, "Operation system", "macOS");
                put(&mut m, "Mode", "Data");
                let stride = if v.u32(0) == Some(0xcafebabf) { 32 } else { 20 };
                let names = (0..info.sections.len())
                    .filter_map(|i| v.u32(8 + stride * i).map(arch))
                    .collect::<Vec<_>>()
                    .join(", ");
                put(&mut m, "Architecture", names);
            } else {
                let cpu = v.u32(4).unwrap_or_default();
                let t = v.u32(12).unwrap_or_default();
                let ext = match t {
                    1 => "o",
                    6 => "dylib",
                    8 => "bundle",
                    _ => "macho",
                };
                kind(&mut m, &label, ext, "application/x-mach-o");
                put(
                    &mut m,
                    "Type",
                    match t {
                        1 => "OBJECT",
                        2 => "EXECUTE",
                        3 => "FVMLIB",
                        4 => "CORE",
                        5 => "PRELOAD",
                        6 => "DYLIB",
                        7 => "DYLINKER",
                        8 => "BUNDLE",
                        9 => "DYLIB_STUB",
                        10 => "DSYM",
                        11 => "KEXT_BUNDLE",
                        12 => "FILESET",
                        _ => "Unknown",
                    },
                );
                let subtype = v.u32(8).unwrap_or_default() & 0x00ff_ffff;
                let arm = matches!(cpu, 12 | 0x0100000c);
                let name = if arm {
                    match subtype {
                        1 => "ARM_A500_ARCH",
                        2 => "ARM_A500",
                        3 => "ARM_A440",
                        4 => "ARM_M4",
                        5 => "ARM_V4T",
                        6 => "ARM_V6",
                        7 => "ARM_V5TEJ",
                        8 => "ARM_XSCALE",
                        9 => "ARM_V7",
                        10 => "ARM_V7F",
                        11 => "ARM_V7S",
                        12 => "ARM_V7K",
                        14 => "ARM_V6M",
                        15 => "ARM_V7M",
                        _ => arch(cpu),
                    }
                } else {
                    arch(cpu)
                };
                put(&mut m, "Architecture", name);
                put(
                    &mut m,
                    "Operation system",
                    match cpu {
                        _ if arm && subtype == 6 => "iPhone OS(1.0-4.2.1)",
                        _ if arm && subtype == 9 => "iPhone OS(3.0-10.3.4)",
                        12 => "iOS",
                        0x0100000c => "iOS(7.0-16.0)",
                        18 => "Mac OS(7.1.2-9.22)",
                        0x01000012 => "Mac OS X(10.4-10.6)",
                        _ => "Mac OS X(10.4-10.14)",
                    },
                );
                put(
                    &mut m,
                    "Mode",
                    format!("{}-bit", info.bitness.unwrap_or(32)),
                );
            }
        }
        "Amiga"=>{
            kind(&mut m,&label,"","application/x-amiga-hunk");
            put(&mut m,"Architecture","68K");
            put(&mut m,"Endianness","BE");
            put(&mut m,"Mode","16-bit");
            put(&mut m,"Operation system","Amiga");
            put(&mut m,"Type",if data.get(3)==Some(&0xe7) {"Object"}else{"EXE"});
        }
        "MSA"=>kind(&mut m,"MSA","msa","application/x-msa-disk-image"),
        "COM" => kind(&mut m, "COM", "com", "application/x-dosexec"),
        "JPEG" => {
            kind(&mut m, "JPEG", "jpeg", "image/jpeg");
            if data.get(6..11) == Some(b"JFIF\0")
                && let Some(n) = data.get(11..13)
            {
                put(&mut m, "Version", format!("{}.{}", n[0], n[1]));
            }
        }
        "PNG" => {
            kind(&mut m, "PNG", "png", "image/png");
            if let Some(details) = png_details(v, info) {
                put(&mut m, "Info", details);
            }
        }
        "PDF" => {
            kind(&mut m, "PDF", "pdf", "application/pdf");
            if let Some(offset) = data[..data.len().min(1024)]
                .windows(5)
                .position(|w| w == b"%PDF-")
            {
                put(&mut m, "Version", v.fixed(offset + 5, 3));
            }
        }
        "ZIP" => {
            kind(&mut m, "ZIP", "zip", "application/zip");
            if data.starts_with(b"PK\x03\x04")
                && let Some(n) = v.u16(4)
            {
                let ver = n & 0xff;
                if ver != 0 {
                    put(&mut m, "Version", format!("{}.{}", ver / 10, ver % 10));
                }
                extra=super::misc::zip_details(v);
            }
        }
        "JAR" | "APK" | "IPA" => kind(&mut m, &info.format, &info.format.to_ascii_lowercase(), ""),
        "DEX" => {
            kind(&mut m, "DEX", "dex", "application/vnd.android.dex");
            put(&mut m, "Version", v.fixed(4, 3));
        }
        "JavaClass" => {
            kind(&mut m, &label, "class", "application/java-vm");
            if let Some(version) = (View { be: true, ..v }).u16(6) {
                match version {
                    45..=48 => put(&mut m, "Version", format!("JDK 1.{}", version - 44)),
                    49 => put(&mut m, "Version", "Java SE 5.0"),
                    50..=74 => put(&mut m, "Version", format!("Java SE {}", version - 44)),
                    _ => {}
                }
            }
        }
        "PYC" => {
            kind(&mut m, &label, "pyc", "application/x-python-code");
            if let Some(version) = v.u16(0).and_then(super::misc::pyc_version) {
                put(&mut m, "Version", version);
            }
        }
        _ => match content_hint(data) {
            Some("GIF") if data.get(13..).is_some_and(|b|b.contains(&0x3b)) => kind(&mut m, "GIF", "gif", "image/gif"),
            Some("BMP") if data.len() >= 26 => {
                kind(&mut m, "BMP", "bmp", "image/bmp");
                if v.u32(14) == Some(40) {
                    put(&mut m, "Version", "Windows NT, 3.1x");
                }
            }
            Some("WAVE") if data.len()>=32 => kind(&mut m, "WAV", "wav", "audio/x-wav"),
            Some("AVI") if data.len()>=32 =>kind(&mut m,"AVI","avi","video/x-msvideo"),
            _ if data.starts_with(b"RIFF") && data.len()>=32 => kind(&mut m,"RIFF","","audio/x-wav"),
            _ if data.starts_with(b"ID3") && data.len()>=32 && matches!(data.get(3),Some(2..=4)) && data[4]==0 =>{
                kind(&mut m,"MP3","mp3","audio/mpeg");
                put(&mut m,"Version",format!("3.{}",data[3]));
            }
            Some("GZIP") if data.len()>=18 => kind(&mut m, "GZIP", "gz", "application/gzip"),
            Some("TAR") => kind(&mut m, "tar", "tar", "application/x-tar"),
            Some("WebAssembly") => {
                kind(&mut m, "WebAssembly", "wasm", "application/wasm");
                put(&mut m, "Version", "1");
            }
            _ if label == "Binary" => text_details(&mut m, data),
            _ => kind(&mut m, &label, "", "application/octet-stream"),
        },
    }
    let mut string = m["File type"].clone();
    if let Some(version) = m.get("Version") {
        string.push_str(&format!("({version})"));
    }
    if let Some(details) = m.get("Info").map(String::as_str).or(extra.as_deref()) {
        string.push_str(&format!("[{details}]"));
    }
    put(&mut m, "String", string);
    m
}

// DiE's format probe classifies text separately from its signature rules.
// Work on a prefix so the cost of the presentation pass is bounded.
fn text_details(m: &mut Fields, data: &[u8]) {
    let b = &data[..data.len().min(0x4000)];
    let ascii = |x: &u8| matches!(x, 9 | 10 | 13 | 32..=126);
    let valid16 = |be: bool| {
        b.len().is_multiple_of(2)
            && char::decode_utf16(b.as_chunks::<2>().0.iter().map(|&p| {
                if be {
                    u16::from_be_bytes(p)
                } else {
                    u16::from_le_bytes(p)
                }
            }))
            .all(|c| c.is_ok_and(|c| c != '\0'))
    };
    let (label, mime, version) = if b.is_empty() {
        kind(m, "Binary", "", "application/octet-stream");
        return;
    } else if b.starts_with(b"\xff\xfe\0\0") || b.starts_with(b"\0\0\xfe\xff") {
        (
            "Text",
            "text/plain",
            if b[0] == 0xff {
                "UTF-32 LE"
            } else {
                "UTF-32 BE"
            },
        )
    } else if b.starts_with(b"\xff\xfe") || b.starts_with(b"\xfe\xff") {
        (
            "Unicode",
            "text/plain; charset=utf-16",
            if b[0] == 0xff {
                "UTF-16 LE"
            } else {
                "UTF-16 BE"
            },
        )
    } else if b.starts_with(b"\xef\xbb\xbf") {
        ("UTF8", "text/plain; charset=utf-8", "UTF-8 with BOM")
    } else if b.iter().all(ascii) {
        ("Text", "text/plain", "ASCII")
    } else if std::str::from_utf8(b).is_ok() {
        ("UTF8", "text/plain; charset=utf-8", "UTF-8")
    } else if !b.contains(&0)
        && b.iter().filter(|x| !x.is_ascii()).count() * 10 <= b.len()
        && b.iter().filter(|x| x.is_ascii() && !ascii(x)).count() * 20 <= b.len()
    {
        ("Text", "text/plain", "ASCII")
    } else if valid16(false) {
        ("Unicode", "text/plain; charset=utf-16", "UTF-16 LE")
    } else if valid16(true) {
        ("Unicode", "text/plain; charset=utf-16", "UTF-16 BE")
    } else {
        kind(m, "Binary", "", "application/octet-stream");
        return;
    };
    kind(m, label, "txt", mime);
    put(m, "Version", version);
}

fn png_details(v: View<'_>, info: &FileInfo) -> Option<String> {
    let be = View { be: true, ..v };
    let (w, h) = (be.u32(16)?, be.u32(20)?);
    let bits = be.bytes.get(24)?;
    let color = match be.bytes.get(25)? {
        0 => "Grayscale",
        2 => "RGB",
        3 => "Indexed",
        4 => "Grayscale+Alpha",
        6 => "RGBA",
        _ => return None,
    };
    let mut result = format!("{w}x{h}, {bits} bits, {color}");
    if let Some(p) = info
        .sections
        .iter()
        .find(|s| s.name == "pHYs" && s.size == 9)
        && let Some(block) = be.get(p.offset, 9)
    {
        let (x, y) = (block.u32(0)?, block.u32(4)?);
        let unit = if block.bytes[8] == 1 { " meter" } else { "" };
        result.push_str(&format!(", pHYs: {x}x{y}{unit}"));
    }
    Some(result)
}


