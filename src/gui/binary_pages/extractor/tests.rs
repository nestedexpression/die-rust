use super::*;

fn inert() -> Vec<u8> {
    let mut b = b"padding".to_vec();
    b.extend_from_slice(b"RIFF\x04\0\0\0WAVE");
    b.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    b
}
#[test]
fn binary_pages_extractor_native_mode_all_and_deep() {
    let b = inert();
    let mut flags = Settings::default();
    let rows = scan::run(&b, flags, "Binary").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].offset, rows[0].size), (Some(7), 12));
    assert_eq!(
        &rows[0].cells[..6],
        ["0", "00000007", "00000007", "Data", "c", "Store"]
    );
    flags.mode = 2;
    let raw = scan::run(&b, flags, "Binary").unwrap();
    assert_eq!(raw[0].cells, rows[0].cells);
    assert_eq!(raw.len(), 1, "Raw must not manufacture unverified headers");
    flags.deep = false;
    assert_eq!(scan::run(&b, flags, "Binary").unwrap().len(), 1);
    flags.selected = [false; COUNT];
    assert!(scan::run(&b, flags, "Binary").unwrap().is_empty());
    flags.all = true;
    assert_eq!(scan::run(&b, flags, "Binary").unwrap().len(), 1);
    let nested = b"RIFF\x10\0\0\0WAVERIFF\x04\0\0\0WAVE";
    assert_eq!(scan::run(nested, flags, "Binary").unwrap().len(), 1);
    flags.deep = true;
    assert_eq!(scan::run(nested, flags, "Binary").unwrap().len(), 2);
}
#[test]
fn binary_pages_extractor_incomplete_records_and_checked_extents() {
    let gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00\x3b";
    let defaults = Settings::default();
    for cut in 0..gif.len() {
        assert!(
            scan::run(&gif[..cut], defaults, "Binary")
                .unwrap()
                .is_empty()
        );
    }
    let rows = scan::run(gif, defaults, "Binary").unwrap();
    assert_eq!(rows[0].size, gif.len());
    assert_eq!(rows[0].offset, Some(0));
    let mut data = Vec::new();
    for item in [
        b"RIFF\xff\xff\xff\xffWAVE".as_slice(),
        b"MZ",
        b"\x7fELF",
        b"PK\x03\x04",
        b"\x1f\x8b\x08",
        b"%PDF-1.4",
        b"dex\n035\0",
    ] {
        data.extend_from_slice(item);
    }
    for end in 0..data.len() {
        let rows = scan::run(&data[..end], defaults, "Binary").unwrap();
        assert!(rows.iter().all(|r| r.offset.unwrap() + r.size <= end));
    }
}
#[test]
fn binary_pages_extractor_gzip_and_jar_no_file_extraction() {
    let body = b"data-only test record";
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(body).unwrap();
    let mut gzip = enc.finish().unwrap();
    let n = gzip.len();
    gzip.extend_from_slice(b"padding");
    let rows = scan::run(&gzip, Settings::default(), "Binary").unwrap();
    assert_eq!((rows[0].size, rows[0].cells[6].as_str()), (n, "GZIP"));
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file(
        "untrusted/path/record.txt",
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated),
    )
    .unwrap();
    zip.write_all(body).unwrap();
    let bytes = zip.finish().unwrap().into_inner();
    let mut flags = Settings::default();
    assert!(scan::run(&bytes, flags, "JAR").unwrap().is_empty());
    flags.all = true;
    let rows = scan::run(&bytes, flags, "JAR").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].cells[5], "Deflate");
    assert_eq!(rows[0].cells[8], "untrusted/path/record.txt");
    assert!(rows[0].offset.unwrap() + rows[0].size <= bytes.len());
}
#[test]
fn binary_pages_extractor_qt_geometry_flags() {
    for (width, height, y) in [(565., 436., 330.), (1074., 435., 329.), (1010., 870., 595.)] {
        let p = rect(239., 39., width, height);
        let (table, preview) = split(p, 0.6111111);
        assert_eq!(table.top(), 97.);
        assert_eq!(preview.top(), y);
        assert_eq!(preview.bottom(), p.bottom());
    }
    for (i, &(kind, _, _, _)) in OPTIONS.iter().enumerate() {
        assert_eq!(i, kind as usize);
    }
    let n = Settings::default().selected.iter().filter(|v| **v).count();
    assert_eq!(n, 19);
}

#[test]
fn binary_pages_extractor_dex_uses_map_type_sequence() {
    for big in [false, true] {
        let mut b = [0u8; 152];
        b[..8].copy_from_slice(b"dex\n035\0");
        for (off, value) in [
            (8, 0xd9700bbeu32),
            (32, 140),
            (36, 112),
            (40, 0x12345678),
            (52, 112),
            (112, 3),
        ] {
            let v = if big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            b[off..off + 4].copy_from_slice(&v);
        }
        let v = if big {
            0x1000u16.to_be_bytes()
        } else {
            0x1000u16.to_le_bytes()
        };
        b[128..130].copy_from_slice(&v);
        let rows = scan::run(&b, Settings::default(), "Binary").unwrap();
        assert_eq!(rows[0].size, 140);
        assert_eq!(rows[0].cells[7], "DEX(035)[3cf3cf78]");
        b[52..56].fill(0);
        let rows = scan::run(&b, Settings::default(), "Binary").unwrap();
        assert_eq!(rows[0].cells[7], "DEX(035)");
    }
}

#[test]
fn binary_pages_extractor_format_rejects_noncontainers_after_type_change() {
    let mut flags = Settings {
        mode: 1,
        ..Settings::default()
    };
    let (_, types) = policy("PE32");
    assert!(can_format(types[0]));
    assert_eq!(types[1], "Binary");
    assert_eq!(
        scan::run(&inert(), flags, types[1]).err().as_deref(),
        Some("Mode is not available for this file type")
    );
    flags.mode = 0;
    assert_eq!(scan::run(&inert(), flags, types[1]).unwrap().len(), 1);
}

#[test]
fn binary_pages_extractor_container_dex_hash_is_bounded_to_member() {
    let mut b = [0u8; 140];
    b[..8].copy_from_slice(b"dex\n035\0");
    for (i, n) in [
        (32, 140u32),
        (36, 112),
        (40, 0x12345678),
        (52, 112),
        (112, 2),
    ] {
        b[i..i + 4].copy_from_slice(&n.to_le_bytes());
    }
    b[129] = 0x10;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file(
        "classes.dex",
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated),
    )
    .unwrap();
    zip.write_all(&b).unwrap();
    let data = zip.finish().unwrap().into_inner();
    let rows = scan::run(&data, Settings::default(), "APK").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].cells[7], "DEX(035)[3cf3cf78]");
    assert_eq!(rows[0].cells[8], "classes.dex");
}
