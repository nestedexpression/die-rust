use super::*;
use crate::formats::{Section, inspect};

fn scan_bytes(data: &[u8]) -> Vec<NfdMatch> {
    scan(data, &inspect(data)).unwrap()
}

#[test]
fn catalog_matches_pinned_tables() {
    let db = Catalog::instance();
    assert_eq!(record_count(), Ok(1745));
    assert_eq!(db.table("_PE_entrypoint_records").len(), 235);
    assert_eq!(db.table("g_MS_rich_records").len(), 270);
    assert_eq!(db.table("g_APK_file_records").len(), 124);
    assert_eq!(db.name("GNULINKER"), "GNU ld");
}

#[test]
fn nibble_literal_and_relative_records_stay_bounded() {
    let pat = pattern::Pattern::compile("'ABC'4...$$'Z'").unwrap();
    let mut image = FileInfo {
        format: "COM".into(),
        ..Default::default()
    };
    let raw = b"ABC@\0\x02--Z";
    assert!(pat.matches(raw, &image, 0));
    for n in 0..raw.len() {
        assert!(!pat.matches(&raw[..n], &image, 0));
    }
    assert!(!pat.matches(raw, &image, usize::MAX));
    let va = pattern::Pattern::compile("'A'####'Z'").unwrap();
    image.sections.push(Section {
        name: "data".into(),
        offset: 0,
        address: 0x100,
        size: 6,
    });
    assert!(va.matches(b"A\x04\x01-Z", &image, 0));
    assert!(!va.matches(b"A\xff\xff-Z", &image, 0));
}

#[test]
fn text_and_archive_are_matched_without_die_engine() {
    let txt = scan_bytes(b"#!/usr/bin/env python3\r\nprint('hello')\r\n");
    assert!(txt.iter().any(|d| d.kind == "Format" && d.info == "CRLF"));
    assert!(
        txt.iter()
            .any(|d| d.kind == "Script" && d.name == "Python3")
    );
    let xml = scan_bytes(br#"<?xml version="1.0"?><sample/>"#);
    assert!(xml.iter().any(|d| d.name == "XML" && d.version == "1.0"));
    let gif = scan_bytes(b"GIF89a\x01\0\x01\0\0\0\0;");
    assert!(gif.iter().any(|d| d.name == "GIF"));
    let xz = scan_bytes(&[b"\xfd7zXZ\0".as_slice(), &[0; 32]].concat());
    assert!(xz.iter().any(|d| d.name == "XZ"));
    assert!(scan_bytes(&[]).is_empty());
}

#[test]
fn custom_crc_has_distinct_initial_state() {
    assert_eq!(crc(""), 0xffff_ffff);
    assert_eq!(crc("123456789"), 0xa71c_05df);
    assert_eq!(!update(update(0, "abc"), "def"), crc("abcdef"));
}

#[test]
fn package_members_not_payload_text() {
    let data = b"lib/armeabi-v7a/libunity.so";
    let mut info = FileInfo {
        format: "APK".into(),
        ..Default::default()
    };
    assert!(!scan(data, &info).unwrap().iter().any(|r| r.name == "Unity"));
    info.sections.push(Section {
        name: "lib/armeabi-v7a/libunity.so".into(),
        ..Default::default()
    });
    info.sections.push(Section {
        name: "kotlin/kotlin.kotlin_builtins".into(),
        ..Default::default()
    });
    let hits = scan(data, &info).unwrap();
    assert!(hits.iter().any(|r| r.name.to_lowercase().contains("unity")));
    assert!(hits.iter().any(|r| r.name == "Kotlin"));
}

#[test]
fn valid_dex_string_record_and_bad_offsets() {
    let mut dex = vec![0u8; 144];
    dex[..8].copy_from_slice(b"dex\n039\0");
    dex[56..60].copy_from_slice(&1u32.to_le_bytes());
    dex[60..64].copy_from_slice(&112u32.to_le_bytes());
    dex[112..116].copy_from_slice(&120u32.to_le_bytes());
    let string = b"ALLATORIxDEMO";
    dex[120] = string.len() as u8;
    dex[121..121 + string.len()].copy_from_slice(string);
    let valid = scan_bytes(&dex);
    assert!(valid.iter().any(|x| x.version == "API 28"));
    assert!(
        valid
            .iter()
            .any(|x| x.name.to_lowercase().contains("allatori"))
    );
    dex[112..116].fill(0xff);
    assert!(
        !scan_bytes(&dex)
            .iter()
            .any(|x| x.name.to_lowercase().contains("allatori"))
    );
}

#[test]
fn malformed_prefixes_are_safe() {
    for raw in [
        b"BSJB".as_slice(),
        b"MZ",
        b"dex\n039\0",
        b"\x7fELF\x02\x01",
        b"PK\x05\x06",
        b"\xff\xfe",
        b"\xcf\xfa\xed\xfe",
    ] {
        let full = [raw, &[0xff; 160]].concat();
        for n in 0..=full.len() {
            let bytes = &full[..n];
            let out = scan_bytes(bytes);
            assert!(out.iter().all(|item| item.offset.is_none_or(|o| o < n)));
        }
    }
}

#[test]
fn universal_mach_and_apks_use_own_container_not_ordinary_binary_rules() {
    let info = FileInfo {
        format: "MACHOFAT".into(),
        ..Default::default()
    };
    let hits = scan(b"\xca\xfe\xba\xbe\0\0\0\x02", &info).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].name, "Mach-O FAT");
    let info = FileInfo {
        format: "APKS".into(),
        ..Default::default()
    };
    let mut raw = vec![0; 46 + 8 + 22];
    raw[..4].copy_from_slice(b"PK\x01\x02");
    raw[6] = 20;
    raw[28] = 8;
    raw[46..54].copy_from_slice(b"base.apk");
    raw[54..58].copy_from_slice(b"PK\x05\x06");
    raw[62] = 1;
    raw[64] = 1;
    raw[66] = 54;
    let hits = scan(&raw, &info).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].name, "ZIP");
    assert_eq!(
        hits[0].info,
        "1 records inspected, Declared minimum reader version: 2.0 (inspected entries)"
    );
}

#[test]
fn native_dotnet_string_heap_requires_metadata_bounds() {
    let mut raw = vec![0u8; 96];
    raw[0..4].copy_from_slice(b"BSJB");
    raw[12] = 4;
    raw[22] = 1;
    raw[24] = 48;
    raw[28] = 32;
    raw[32..41].copy_from_slice(b"#Strings\0");
    let marker = b"DotfuscatorAttribute\0";
    raw[49..49 + marker.len()].copy_from_slice(marker);
    let hits = scan_bytes(&raw);
    assert!(
        hits.iter()
            .any(|r| r.name.to_lowercase().contains("dotfuscator"))
    );
    raw[24..28].fill(0xff);
    assert!(
        !scan_bytes(&raw)
            .iter()
            .any(|r| r.name.to_lowercase().contains("dotfuscator"))
    );
}

#[test]
fn elf_comments_are_bounded_by_section() {
    let bytes = b"GCC: (GNU) 13.2.0\0Linker: LLD 17.0.4\0";
    let mut info = FileInfo {
        format: "ELF".into(),
        bitness: Some(64),
        ..Default::default()
    };
    assert!(!scan(bytes, &info).unwrap().iter().any(|x| x.name == "GCC"));
    info.sections.push(Section {
        name: ".comment".into(),
        size: bytes.len(),
        ..Default::default()
    });
    let hits = scan(bytes, &info).unwrap();
    assert!(
        hits.iter()
            .any(|x| x.name == "GCC" && x.version == "13.2.0")
    );
    assert!(
        hits.iter()
            .any(|x| x.kind == "Linker" && x.version == "17.0.4")
    );
    assert!(hits.iter().any(|x| x.name == "C/C++"));
}

#[test]
fn pe_rich_metadata_build_and_studio_mapping() {
    let mut b = vec![0u8; 1024];
    b[..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0xc0u32.to_le_bytes());
    let key = 0x78563412u32;
    for (i, value) in [
        0x536e_6144,
        0,
        0,
        0,
        (258 << 16) | 33811,
        1,
        (261 << 16) | 33811,
        4,
    ]
    .into_iter()
    .enumerate()
    {
        b[64 + i * 4..68 + i * 4].copy_from_slice(&(value ^ key).to_le_bytes());
    }
    b[96..100].copy_from_slice(b"Rich");
    b[100..104].copy_from_slice(&key.to_le_bytes());
    b[192..196].copy_from_slice(b"PE\0\0");
    b[196..198].copy_from_slice(&0x14cu16.to_le_bytes());
    b[212..214].copy_from_slice(&224u16.to_le_bytes());
    b[216..218].copy_from_slice(&0x10bu16.to_le_bytes());
    b[218] = 14;
    b[219] = 40;
    b[276..280].copy_from_slice(&512u32.to_le_bytes());
    let hits = scan_bytes(&b);
    assert!(
        hits.iter()
            .any(|x| x.name == "Microsoft linker" && x.version == "14.40.33811"),
        "{hits:?}"
    );
    assert!(
        hits.iter()
            .any(|x| x.name == "Visual C/C++" && x.version == "19.40.33811"),
        "{hits:?}"
    );
    assert!(
        hits.iter()
            .any(|x| x.name == "Microsoft Visual Studio" && x.version.contains("2022")),
        "{hits:?}"
    );
    b[100] ^= 1;
    assert!(
        !scan_bytes(&b)
            .iter()
            .any(|x| x.name == "Microsoft Visual Studio")
    );
}

#[test]
fn mach_default_compiler_and_explicit_gcc_are_exclusive() {
    let mut b = [0u8; 56];
    for (i, n) in [
        0xfeed_facfu32,
        0x01000007,
        3,
        1,
        1,
        24,
        0,
        0,
        0x24,
        24,
        0x0a0400,
    ]
    .into_iter()
    .enumerate()
    {
        b[i * 4..i * 4 + 4].copy_from_slice(&n.to_le_bytes());
    }
    let mut info = FileInfo {
        format: "MACH".into(),
        bitness: Some(64),
        ..Default::default()
    };
    let hits = scan(&b, &info).unwrap();
    assert!(
        hits.iter()
            .any(|r| r.kind == "Compiler" && r.name == "clang"),
        "{hits:?}"
    );
    assert!(
        hits.iter()
            .any(|r| r.kind == "Language" && r.name == "C/C++"),
        "{hits:?}"
    );
    info.imports.push("/usr/lib/libgcc_s.1.dylib".to_owned());
    let hits = scan(&b, &info).unwrap();
    assert!(
        hits.iter().any(|r| r.kind == "Compiler" && r.name == "GCC"),
        "{hits:?}"
    );
    assert!(!hits.iter().any(|r| r.name == "clang"));
}

#[test]
fn crc_accelerator_preserves_literal_non_ascii_and_stream_cases() {
    for sample in [
        "text",
        "élève déjà",
        "abcde界😊",
        "0123456789abcdef0",
        "01234567切换123456789012345677",
    ] {
        let n = sample.encode_utf16().count();
        let mut state = 0x9b21f077;
        for &b in &sample.as_bytes()[..n] {
            state ^= u32::from(b);
            for _ in 0..8 {
                state = (state >> 1) ^ if state & 1 == 1 { 0x82f6_3b78 } else { 0 };
            }
        }
        assert_eq!(update(0x9b21f077, sample), state);
    }
}

#[test]
fn cancellation_and_display_priority_are_independent() {
    let data = b"Hello\n";
    let c = AtomicBool::new(true);
    let options = NfdOptions {
        cancel: Some(&c),
        ..Default::default()
    };
    assert!(scan_with_options(data, &inspect(data), &options).is_err());
    c.store(false, Ordering::Relaxed);
    assert_eq!(
        scan_with_options(data, &inspect(data), &options).unwrap(),
        scan_bytes(data)
    );
    assert!(priority("~Protector") < priority("Packer"));
    assert!(rank("Packer") < rank("Protector"));
    assert_eq!(priority("!Protector"), priority("Protector"));
}

#[test]
fn native_nonexclusive_document_formats_and_minimum_image_info() {
    let pdf = scan_bytes(b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n");
    assert_eq!(
        pdf.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        ["PDF", "Plain text"]
    );
    let rtf = scan_bytes(b"{\\rtf1\\ansi Example}\\r\n");
    assert_eq!(
        rtf.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        ["Plain text", "Rich Text Format"]
    );
    let png = scan_bytes(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x07\0\0\0\x05");
    assert!(png.iter().any(|r| r.name == "PNG" && r.info == "7x5"));
    let jpg = FileInfo {
        format: "JPEG".into(),
        ..Default::default()
    };
    let jpeg = scan(b"\xff\xd8\xff\xe1\0\0Exif\0\0", &jpg).unwrap();
    assert_eq!(jpeg.len(), 1);
    assert!(jpeg[0].info.is_empty());
}

#[test]
fn dex_optional_map_items_and_deep_heuristic_flags() {
    let mut b = vec![0u8; 360];
    b[..8].copy_from_slice(b"dex\n039\0");
    let values = ["AESObfuscator.java", "emitter: jack-4.1"];
    b[32..36].copy_from_slice(&360u32.to_le_bytes());
    b[52..56].copy_from_slice(&200u32.to_le_bytes());
    b[56..60].copy_from_slice(&2u32.to_le_bytes());
    b[60..64].copy_from_slice(&112u32.to_le_bytes());
    for (i, v) in values.iter().enumerate() {
        let pos = 120 + 32 * i;
        b[112 + 4 * i..116 + 4 * i].copy_from_slice(&(pos as u32).to_le_bytes());
        b[pos] = v.len() as u8;
        b[pos + 1..pos + 1 + v.len()].copy_from_slice(v.as_bytes());
    }
    for (i, n) in [0u16, 1, 0x2002, 0x1000].into_iter().enumerate() {
        b[204 + i * 12..206 + i * 12].copy_from_slice(&n.to_le_bytes());
    }
    b[200..204].copy_from_slice(&4u32.to_le_bytes());
    let info = inspect(&b);
    let normal = scan(&b, &info).unwrap();
    assert!(
        normal
            .iter()
            .any(|r| r.name == "Android" && r.version == "9.0")
    );
    assert!(normal.iter().any(|r| r.name == "dx"));
    assert!(
        !normal
            .iter()
            .any(|r| matches!(r.name.as_str(), "AESObfuscator" | "Jack"))
    );
    let o = NfdOptions {
        deep: true,
        heuristic: true,
        ..Default::default()
    };
    let deep = scan_with_options(&b, &info, &o).unwrap();
    assert!(deep.iter().any(|r| r.name == "AESObfuscator"));
    assert!(deep.iter().any(|r| r.name == "Jack" && r.version == "4.1"));
    let marker = br#"~~D8{"compilation-mode":"debug","version":"8.6.1"}"#;
    b[264..264 + marker.len()].copy_from_slice(marker);
    let compiler = scan(&b, &info).unwrap();
    assert!(
        compiler
            .iter()
            .any(|r| r.name == "R8" && r.version == "8.6.1" && r.info == "debug")
    );
}

#[test]
fn jar_all_types_keeps_the_zip_record_in_the_zip_view_only() {
    let mut zip = vec![0u8; 22];
    zip[..4].copy_from_slice(b"PK\x05\x06");
    let info = FileInfo {
        format: "JAR".into(),
        ..Default::default()
    };
    let opts = NfdOptions {
        all_types: true,
        ..Default::default()
    };
    let jar = scan_with_options(&zip, &info, &opts).unwrap();
    assert!(
        jar.iter()
            .any(|r| r.kind == "Operation system" && r.info == "NOEXEC, Data, Archive")
    );
    assert!(!jar.iter().any(|r| r.name == "ZIP"));
    assert!(scan(&zip, &info).unwrap().iter().any(|r| r.name == "ZIP"));
}

#[test]
fn apple_sdk_order_and_explicit_build_tool_versions() {
    let mut b = [0u8; 72];
    for (i, n) in [
        0xfeed_facfu32,
        0x01000007,
        3,
        1,
        1,
        40,
        0,
        0,
        0x32,
        40,
        1,
        0x0d0000,
        0x0e0000,
        2,
        1,
        0x100300,
        3,
        0x030605,
    ]
    .into_iter()
    .enumerate()
    {
        b[i * 4..i * 4 + 4].copy_from_slice(&n.to_le_bytes());
    }
    let file = FileInfo {
        format: "MACH".into(),
        bitness: Some(64),
        ..Default::default()
    };
    let hits = scan(&b, &file).unwrap();
    assert!(
        hits.iter()
            .any(|r| r.name == "Xcode" && r.version == "15.0"),
        "{hits:?}"
    );
    assert!(
        hits.iter()
            .any(|r| r.name == "clang" && r.version == "16.3.0")
    );
    assert!(hits.iter().any(|r| r.name == "Swift" && r.version == "5.9"));
    assert!(
        hits.iter()
            .any(|r| r.name == "Xcode ld" && r.version == "3.6.5")
    );
}

#[test]
fn apk_directory_footer_bounds_are_checked() {
    let mut data = vec![0u8; 44 + 22];
    data[..8].copy_from_slice(&36u64.to_le_bytes());
    data[8..16].copy_from_slice(&4u64.to_le_bytes());
    data[16..20].copy_from_slice(&0x7109871au32.to_le_bytes());
    data[20..28].copy_from_slice(&36u64.to_le_bytes());
    data[28..44].copy_from_slice(b"APK Sig Block 42");
    data[44..48].copy_from_slice(b"PK\x05\x06");
    data[60..64].copy_from_slice(&44u32.to_le_bytes());
    let file = FileInfo {
        format: "APK".into(),
        ..Default::default()
    };
    let result = scan(&data, &file).unwrap();
    assert!(
        result
            .iter()
            .any(|r| r.kind == "Sign tool" && r.version == "v2")
    );
    assert!(
        result
            .iter()
            .any(|r| r.name == "Android" && r.info == "Universal, Data, Package")
    );
    data[0] ^= 1;
    assert!(
        !scan(&data, &file)
            .unwrap()
            .iter()
            .any(|r| r.kind == "Sign tool")
    );
}
