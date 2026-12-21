use super::*;
use std::path::Path;

#[test]
fn presentation_separates_database_names_from_die_labels() {
    let path = Path::new("examples/../sample.bin");
    for (bytes, dispatch, expected, arch, mode) in [
        (pe_fixture(false), "PE", "PE32", "I386", "32-bit"),
        (pe_fixture(true), "PE", "PE64", "AMD64", "64-bit"),
        (stripped_elf(), "ELF", "ELF64", "AMD64", "64-bit"),
        (mach_fixture(), "MACH", "Mach-O64", "ARM64", "64-bit"),
    ] {
        let info = inspect(&bytes);
        let map = native_info(&bytes, path, &info);
        assert_eq!(info.format, dispatch);
        assert_eq!(info.raw_label(), expected);
        assert_eq!(map["File type"], expected);
        assert_eq!(map["String"], expected);
        assert_eq!(map["Architecture"], arch);
        assert_eq!(map["Mode"], mode);
        assert_eq!(map["Size"], bytes.len().to_string());
        assert!(Path::new(&map["File name"]).is_absolute());
        assert!(!map["File name"].contains('\\'));
        assert!(!map["File name"].contains(".."));
    }
}

#[test]
fn presentation_pe_architecture_and_subsystem_precedence() {
    let mut b = pe_fixture(true);
    u32le(&mut b, 0x98 + 56, 0x3000);
    assert_eq!(pe_metadata(&b).unwrap().size_of_image, 0x3000);
    for (code, ss, major, minor, arch, os, ty, ext) in [
        (0xaa64, 3, 10, 0, "ARM64", "Windows(10)", "Console", "exe"),
        (
            0x8664,
            2,
            5,
            1,
            "AMD64",
            "Windows(Server 2003)",
            "GUI",
            "exe",
        ),
        (
            0x5064,
            10,
            6,
            1,
            "RISCV64",
            "UEFI",
            "EFI Application",
            "efi",
        ),
        (0x14c, 1, 6, 1, "I386", "Windows(7)", "Driver", "sys"),
        (0x1c4, 9, 6, 0, "ARMNT", "Windows CE", "CE GUI", "exe"),
    ] {
        u16le(&mut b, 0x84, code);
        u16le(&mut b, 0x98 + 68, ss);
        u16le(&mut b, 0x98 + 40, major);
        u16le(&mut b, 0x98 + 42, minor);
        let f = native_info(&b, Path::new("sample.exe"), &inspect(&b));
        assert_eq!(f["Architecture"], arch);
        assert_eq!(f["Operation system"], os);
        assert_eq!(f["Extension"], ext);
        assert_eq!(f["Type"], ty);
    }
}

#[test]
fn presentation_text_and_binary_dispatch_can_differ() {
    for (b, label) in [
        (b"example\n".as_slice(), "Text(ASCII)"),
        (b"\xa7AAAAAAAA", "Binary"),
        (b"\xa7AAAAAAAAA", "Text(ASCII)"),
        (b"\xef\xbb\xbfexample", "UTF8(UTF-8 with BOM)"),
        (b"ex\xc3\xa4mple", "UTF8(UTF-8)"),
        (b"\xff\xfeA\0", "Unicode(UTF-16 LE)"),
        (b"\0\0\xfe\xff\0\0\0A", "Text(UTF-32 BE)"),
        (b"\x89PNG\r\n\x1a\n", "Unicode(UTF-16 LE)"),
        (b"\xff\xd8\xff\xe0", "Unicode(UTF-16 BE)"),
        (b"PK\x03\x04\0", "UTF8(UTF-8)"),
        (b"", "Binary"),
    ] {
        let info = inspect(b);
        assert_eq!(info.raw_label(), "Binary");
        assert_eq!(
            native_info(b, Path::new("sample.bin"), &info)["String"],
            label
        );
    }
}

#[test]
fn python_bytecode_requires_a_known_magic_and_minimum_header(){
    let mut b=[0u8;16];b[2..4].copy_from_slice(b"\r\n");
    for (magic,version) in [(3000,"3000"),(3131,"3.0b1"),(3375,"3.6b1"),(3465,"3.11a3"),(3531,"3.12b1"),(3571,"3.13b1")]{
        u16le(&mut b,0,magic);
        assert_eq!(inspect(&b[..10]).format,"Binary");
        let info=inspect(&b);
        assert_eq!(info.format,"PYC");
        assert_eq!(info.raw_label(),"Python Bytecode");
        assert_eq!(native_info(&b,Path::new("x.pyc"),&info)["Version"],version);
    }
    for magic in [3001,3100,3374,3440,3540,3580,3590,3601,62211]{
        u16le(&mut b,0,magic);assert_eq!(inspect(&b).format,"Binary");
    }
}

#[test]
fn native_png_requires_complete_chunks_and_valid_header() {
    let mut b = b"\x89PNG\r\n\x1a\n".to_vec();
    let chunk = |dst: &mut Vec<u8>, name: &[u8; 4], body: &[u8]| {
        dst.extend_from_slice(&(body.len() as u32).to_be_bytes());
        let start = dst.len();
        dst.extend_from_slice(name);
        dst.extend_from_slice(body);
        dst.extend_from_slice(&crc32fast::hash(&dst[start..]).to_be_bytes());
    };
    chunk(&mut b, b"IHDR", b"\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0");
    chunk(&mut b, b"IDAT", b"\x78\x9c\x63\x60\0\x02\0\0\x05\0\x01");
    chunk(&mut b, b"IEND", b"");
    for n in 0..b.len() {
        assert_eq!(inspect(&b[..n]).format, "Binary");
    }
    assert_eq!(inspect(&b).format, "PNG");
    assert_eq!(
        native_info(&b, Path::new("sample.png"), &inspect(&b))["String"],
        "PNG[1x1, 8 bits, RGBA]"
    );
    b[29] ^= 1;
    assert_eq!(inspect(&b).format, "Binary");
}

#[test]
fn com_hint_never_overrides_magic() {
    let p = Path::new("program.COM");
    let bytes = [0x90, 0xcd, 0x20];
    assert_eq!(inspect(&bytes).format, "Binary");
    let flat = inspect_path(&bytes, p);
    assert_eq!(flat.format, "COM");
    assert_eq!(flat.entry_offset, Some(0));
    assert_eq!(flat.entry_address, Some(0x100));
    assert_eq!(inspect_path(b"MZ", p).format, "MSDOS");
    assert_eq!(inspect_path(b"text", p).format, "COM");
    assert_eq!(inspect_path(&pe_fixture(false), p).format, "PE");
    assert_eq!(inspect_path(&vec![0x90; 0xff00], p).format, "COM");
    assert_eq!(inspect_path(&vec![0x90; 0xff01], p).format, "Binary");
    assert_eq!(inspect_path(&vec![0x90; 65536], p).format, "Binary");
    assert_eq!(inspect_path(b"", p).format, "COM");
    assert_eq!(inspect_path(b"", p).entry_offset, None);
}

fn u16le(b: &mut [u8], pos: usize, val: u16) {
    b[pos..pos + 2].copy_from_slice(&val.to_le_bytes());
}
fn u32le(b: &mut [u8], pos: usize, val: u32) {
    b[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
}
fn u64le(b: &mut [u8], pos: usize, val: u64) {
    b[pos..pos + 8].copy_from_slice(&val.to_le_bytes());
}

fn pe_fixture(wide: bool) -> Vec<u8> {
    let mut b = vec![0; 0x500];
    b[..2].copy_from_slice(b"MZ");
    u32le(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    u16le(&mut b, 0x84, if wide { 0x8664 } else { 0x14c });
    u16le(&mut b, 0x86, 1);
    let len = if wide { 240 } else { 224 };
    u16le(&mut b, 0x94, len);
    let opt = 0x98;
    u16le(&mut b, opt, if wide { 0x20b } else { 0x10b });
    u32le(&mut b, opt + 16, 0x1005);
    if wide {
        u64le(&mut b, opt + 24, 0x140000000);
    } else {
        u32le(&mut b, opt + 28, 0x400000);
    }
    u32le(&mut b, opt + 60, 0x200);
    let dir = opt + if wide { 112 } else { 96 };
    u32le(&mut b, dir - 4, 16);
    u32le(&mut b, dir + 8, 0x1040);
    u32le(&mut b, dir + 12, 40);
    let sec = opt + usize::from(len);
    b[sec..sec + 5].copy_from_slice(b".text");
    u32le(&mut b, sec + 8, 0x500);
    u32le(&mut b, sec + 12, 0x1000);
    u32le(&mut b, sec + 16, 0x300);
    u32le(&mut b, sec + 20, 0x200);
    u32le(&mut b, 0x240 + 12, 0x1090);
    b[0x290..0x29d].copy_from_slice(b"KERNEL32.dll\0");
    b
}

#[test]
fn pe_file_offsets_and_imports() {
    for wide in [false, true] {
        let mut b = pe_fixture(wide);
        let info = inspect(&b);
        assert_eq!(info.format, "PE");
        assert_eq!(info.bitness, Some(if wide { 64 } else { 32 }));
        assert_eq!(
            info.architecture.as_deref(),
            Some(if wide { "x86-64" } else { "x86" })
        );
        assert_eq!(info.entry_offset, Some(0x205));
        let va = if wide { 0x140001005 } else { 0x401005 };
        assert_eq!(info.entry_address, Some(va));
        assert_eq!(info.sections[0].name, ".text");
        assert_eq!(info.imports, ["KERNEL32.dll"]);
        assert_eq!(info.address_to_offset(va), Some(0x205));
        assert_eq!(info.offset_to_address(0x205), Some(va));
        assert_eq!(info.offset_to_address(0x500), None);
        u32le(&mut b, 0x98 + 16, 0x1400);
        assert_eq!(inspect(&b).entry_offset, None);
    }
}

fn stripped_elf() -> Vec<u8> {
    let mut b = vec![0; 0x200];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    u16le(&mut b, 16, 3);
    u16le(&mut b, 18, 62);
    u64le(&mut b, 24, 0x401020);
    u64le(&mut b, 32, 64);
    u16le(&mut b, 54, 56);
    u16le(&mut b, 56, 2);
    u32le(&mut b, 64, 1);
    u64le(&mut b, 72, 0x100);
    u64le(&mut b, 80, 0x401000);
    u64le(&mut b, 96, 0x100);
    u64le(&mut b, 104, 0x200);
    u32le(&mut b, 120, 2);
    u64le(&mut b, 128, 0x140);
    u64le(&mut b, 152, 64);
    for (i, (tag, val)) in [(1, 1), (5, 0x4010a0), (10, 32), (0, 0)]
        .into_iter()
        .enumerate()
    {
        u64le(&mut b, 0x140 + 16 * i, tag);
        u64le(&mut b, 0x148 + 16 * i, val);
    }
    b[0x1a1..0x1ab].copy_from_slice(b"libc.so.6\0");
    b
}

#[test]
fn stripped_elf_dynamic_imports_without_sections() {
    let mut b = stripped_elf();
    let info = inspect(&b);
    assert_eq!(info.format, "ELF");
    assert_eq!(info.architecture.as_deref(), Some("x86-64"));
    assert_eq!(info.entry_address, Some(0x401020));
    assert_eq!(info.entry_offset, Some(0x120));
    assert_eq!(info.imports, ["libc.so.6"]);
    assert_eq!(info.sections[0].name, "LOAD0");
    u64le(&mut b, 24, 0x401110);
    assert_eq!(inspect(&b).entry_offset, None);
}

#[test]
fn big_endian_elf32_sections() {
    let mut b = vec![0; 0x180];
    b[..7].copy_from_slice(b"\x7fELF\x01\x02\x01");
    b[18..20].copy_from_slice(&20u16.to_be_bytes());
    b[24..28].copy_from_slice(&0x1004u32.to_be_bytes());
    b[32..36].copy_from_slice(&0x40u32.to_be_bytes());
    b[46..48].copy_from_slice(&40u16.to_be_bytes());
    b[48..50].copy_from_slice(&3u16.to_be_bytes());
    b[50..52].copy_from_slice(&2u16.to_be_bytes());
    for (i, (name, ty, flags, address, offset, size)) in [
        (1u32, 1u32, 6u32, 0x1000u32, 0x100u32, 0x20u32),
        (7, 3, 0, 0, 0x140, 17),
    ]
    .into_iter()
    .enumerate()
    {
        let start = 0x40 + 40 * (i + 1);
        for (f, n) in [name, ty, flags, address, offset, size]
            .into_iter()
            .enumerate()
        {
            b[start + 4 * f..start + 4 * f + 4].copy_from_slice(&n.to_be_bytes());
        }
    }
    b[0x140..0x151].copy_from_slice(b"\0.text\0.shstrtab\0");
    let info = inspect(&b);
    assert_eq!(info.architecture.as_deref(), Some("PowerPC"));
    assert_eq!(info.entry_offset, Some(0x104));
    assert_eq!(info.sections[1].name, ".text");
    assert_eq!(info.sections[2].name, ".shstrtab");
}

fn mach_fixture() -> Vec<u8> {
    let mut b = vec![0; 0x200];
    u32le(&mut b, 0, 0xfeedfacf);
    u32le(&mut b, 4, 0x0100000c);
    u32le(&mut b, 12, 2);
    u32le(&mut b, 16, 3);
    u32le(&mut b, 20, 152 + 24 + 40);
    let p = 32;
    u32le(&mut b, p, 0x19);
    u32le(&mut b, p + 4, 152);
    b[p + 8..p + 14].copy_from_slice(b"__TEXT");
    u64le(&mut b, p + 24, 0x100000000);
    u64le(&mut b, p + 32, 0x1000);
    u64le(&mut b, p + 48, 0x200);
    u32le(&mut b, p + 64, 1);
    let s = p + 72;
    b[s..s + 6].copy_from_slice(b"__text");
    u64le(&mut b, s + 32, 0x100000100);
    u64le(&mut b, s + 40, 0x100);
    u32le(&mut b, s + 48, 0x100);
    let m = p + 152;
    u32le(&mut b, m, 0x80000028);
    u32le(&mut b, m + 4, 24);
    u64le(&mut b, m + 8, 0x104);
    let d = m + 24;
    u32le(&mut b, d, 0xc);
    u32le(&mut b, d + 4, 40);
    u32le(&mut b, d + 8, 24);
    b[d + 24..d + 40].copy_from_slice(b"libSystem.dylib\0");
    b
}

#[test]
fn mach64_main_and_dylib() {
    let info = inspect(&mach_fixture());
    assert_eq!(info.format, "MACH");
    assert_eq!(info.architecture.as_deref(), Some("ARM64"));
    assert_eq!(info.sections[0].name, "__text");
    assert_eq!(info.entry_offset, Some(0x104));
    assert_eq!(info.entry_address, Some(0x100000104));
    assert_eq!(info.imports, ["libSystem.dylib"]);
}

#[test]
fn universal_or_class() {
    let mut b = vec![0; 0x20];
    b[..4].copy_from_slice(b"\xca\xfe\xba\xbe");
    b[7] = 1;
    b[8..12].copy_from_slice(&0x0100000cu32.to_be_bytes());
    b[16..20].copy_from_slice(&0x20u32.to_be_bytes());
    b[20..24].copy_from_slice(&0x200u32.to_be_bytes());
    b.extend_from_slice(&mach_fixture());
    let info = inspect(&b);
    assert_eq!(info.format, "MACHOFAT");
    assert_eq!(info.sections.len(), 1);
    assert_eq!(info.sections[0].offset, 0x20);
    let mut class=b"\xca\xfe\xba\xbe\0\0\0\x41\0\x03".to_vec();
    assert_eq!(inspect(&class).format,"Binary");
    class.resize(24,0);
    assert_eq!(inspect(&class).format,"JavaClass");
    assert_eq!(native_info(&class,Path::new("x.class"),&inspect(&class))["String"],"Java Class(Java SE 21)");
}

fn zip_fixture(name: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 30];
    b[..4].copy_from_slice(b"PK\x03\x04");
    u16le(&mut b, 26, name.len() as u16);
    b.extend_from_slice(name);
    let off = b.len();
    let mut central = vec![0; 46];
    central[..4].copy_from_slice(b"PK\x01\x02");
    u16le(&mut central, 28, name.len() as u16);
    central.extend_from_slice(name);
    b.extend_from_slice(&central);
    let mut end = vec![0; 22];
    end[..4].copy_from_slice(b"PK\x05\x06");
    u16le(&mut end, 8, 1);
    u16le(&mut end, 10, 1);
    u32le(&mut end, 12, central.len() as u32);
    u32le(&mut end, 16, off as u32);
    b.extend_from_slice(&end);
    b
}

#[test]
fn zip_container_selection_uses_paths_not_payload_text() {
    for (name, kind) in [
        ("entry.txt", "ZIP"),
        ("META-INF/MANIFEST.MF", "JAR"),
        ("AndroidManifest.xml", "APK"),
        ("Payload/Thing.app/Info.plist", "IPA"),
    ] {
        let b = zip_fixture(name.as_bytes());
        let info = inspect(&b);
        assert_eq!(info.format, kind);
        assert_eq!(info.sections[0].name, name);
        assert_eq!(info.sections[0].size, 0);
    }
    let mut b = zip_fixture(b"not-a-manifest");
    b.extend_from_slice(b"AndroidManifest.xml");
    assert_eq!(inspect(&b).format, "ZIP");
}

#[test]
fn prefix_checks_preserve_bounds() {
    for bytes in [
        pe_fixture(true),
        pe_fixture(false),
        stripped_elf(),
        mach_fixture(),
        zip_fixture(b"classes.dex"),
    ] {
        for end in 0..=bytes.len() {
            let info = inspect(&bytes[..end]);
            assert!(info.entry_offset.is_none_or(|off| off < end));
            for s in &info.sections {
                assert!(s.offset <= end && s.size <= end - s.offset);
            }
        }
    }
}

#[test]
fn malformed_tables_are_bounded() {
    let mut b = pe_fixture(true);
    u32le(&mut b, 0x3c, u32::MAX);
    assert_eq!(inspect(&b).format, "MSDOS");
    let mut b = stripped_elf();
    u64le(&mut b, 32, u64::MAX);
    u64le(&mut b, 40, u64::MAX);
    u16le(&mut b, 60, u16::MAX);
    u16le(&mut b, 58, 64);
    assert!(inspect(&b).sections.is_empty());
    let mut b = mach_fixture();
    u32le(&mut b, 36, 0);
    assert!(inspect(&b).sections.is_empty());
    let mut b = vec![0xff; 256];
    for magic in [
        b"MZ".as_slice(),
        b"\x7fELF\x02\x01",
        b"\xcf\xfa\xed\xfe",
        b"PK\x03\x04",
        b"\xca\xfe\xba\xbf",
    ] {
        b[..magic.len()].copy_from_slice(magic);
        let info = inspect(&b);
        assert!(info.sections.len() <= MAX_SECTIONS);
    }
}

#[test]
fn identify_image_archive_document_and_bytecode_headers() {
    for (data, expected) in [
        (b"\x89PNG\r\n\x1a\n".as_slice(), "Binary"),
        (b"PK\x03\x04\0", "Binary"),
        (b"\xff\xd8\xff\xe0", "Binary"),
        (
            b"\xff\xd8\xff\xe0\0\x10JFIF\0\x01\x02\0\0\x01\0\x01\0\0\xff\xd9",
            "JPEG",
        ),
        (b"%PDF-1.6", "PDF"),
        (b"GIF89a", "Binary"),
        (b"\x1f\x8b\x08", "Binary"),
        (b"dex\n035\0", "DEX"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Binary"),
        (b"Rar!\x1a\x07\x01\x00", "Binary"),
        (b"\xa7\x0d\r\n\0\0\0\0", "Binary"),
        (b"\xa7\x0d\r\n\0\0\0\0\0\0\0\0", "PYC"),
        (b"", "Binary"),
        (b"plain text", "Binary"),
    ] {
        assert_eq!(inspect(data).format, expected);
    }
}

#[test]
#[cfg(windows)]
fn native_test_binary_is_readable_as_a_pe() {
    let b = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let info = inspect(&b);
    assert_eq!(info.format, "PE");
    assert!(info.entry_offset.is_some());
    assert!(info.sections.iter().any(|s| s.name == ".text"));
    assert!(!info.imports.is_empty());
}

fn pe_with_directories(wide: bool) -> Vec<u8> {
    let mut b = pe_fixture(wide);
    b.resize(0x520, 0);
    let opt = 0x98;
    let dir = opt + if wide { 112 } else { 96 };
    u16le(&mut b, 0x96, 0x2002);
    u16le(&mut b, opt + 68, 3);
    u16le(&mut b, opt + 70, 0x140);
    u32le(&mut b, 0x88, 0x12345678);
    for (i, p, n) in [
        (0, 0x1100, 0x80),
        (4, 0x500, 0x10),
        (13, 0x1180, 64),
        (14, 0x1200, 72),
    ] {
        u32le(&mut b, dir + 8 * i, p);
        u32le(&mut b, dir + 8 * i + 4, n);
    }
    // Normal imports, by name and ordinal.
    u32le(&mut b, 0x240, 0x10a0);
    u32le(&mut b, 0x2a0, 0x10c0);
    if wide {
        u64le(&mut b, 0x2a8, 0x8000000000000007);
    } else {
        u32le(&mut b, 0x2a4, 0x80000007);
    }
    u16le(&mut b, 0x2c0, 5);
    b[0x2c2..0x2ce].copy_from_slice(b"ExampleFunc\0");
    // Three function slots: a named export, a hole, and an ordinal-only forwarder.
    u32le(&mut b, 0x310, 10);
    u32le(&mut b, 0x314, 3);
    u32le(&mut b, 0x318, 1);
    u32le(&mut b, 0x31c, 0x1130);
    u32le(&mut b, 0x320, 0x1140);
    u32le(&mut b, 0x324, 0x1144);
    u32le(&mut b, 0x330, 0x1000);
    u32le(&mut b, 0x338, 0x1170);
    u32le(&mut b, 0x340, 0x1150);
    b[0x350..0x35a].copy_from_slice(b"ExampleFn\0");
    b[0x370..0x37a].copy_from_slice(b"Ext.Other\0");
    // Delayed library import.
    u32le(&mut b, 0x380, 1);
    u32le(&mut b, 0x384, 0x11c0);
    u32le(&mut b, 0x390, 0x11e0);
    b[0x3c0..0x3c9].copy_from_slice(b"Demo.dll\0");
    u32le(&mut b, 0x3e0, 0x10c0);
    u32le(&mut b, 0x400, 72);
    u32le(&mut b, 0x500, 0x10);
    b
}

#[test]
fn pe_metadata_maps_dynamic_and_delay_imports_exports_and_overlay() {
    for wide in [false, true] {
        let b = pe_with_directories(wide);
        let m = pe_metadata(&b).unwrap();
        assert_eq!(m.timestamp, 0x12345678);
        assert!(m.is_dll && m.has_clr && m.has_security_directory && !m.limits_reached);
        assert_eq!(m.subsystem_name, "Windows console");
        assert_eq!(m.dll_characteristics, 0x140);
        assert_eq!(
            m.directories.iter().find(|d| d.index == 4).unwrap().offset,
            Some(0x500)
        );
        assert_eq!(
            m.overlay,
            Some(PeRange {
                offset: 0x500,
                size: 32
            })
        );
        assert_eq!(m.imports.len(), 2);
        let normal = &m.imports[0];
        assert!(!normal.delayed);
        assert_eq!(normal.library, "KERNEL32.dll");
        assert_eq!(normal.symbols.len(), 2);
        assert_eq!(normal.symbols[0].name.as_deref(), Some("ExampleFunc"));
        assert_eq!(normal.symbols[0].hint, Some(5));
        assert_eq!(normal.symbols[1].ordinal, Some(7));
        assert!(m.imports[1].delayed);
        assert_eq!(m.imports[1].library, "Demo.dll");
        assert_eq!(m.imports[1].symbols[0].name.as_deref(), Some("ExampleFunc"));
        assert_eq!(m.export_base, Some(10));
        assert_eq!(m.exports.len(), 2);
        assert_eq!(m.exports[0].ordinal, 10);
        assert_eq!(m.exports[0].name.as_deref(), Some("ExampleFn"));
        assert_eq!(m.exports[1].ordinal, 12);
        assert_eq!(m.exports[1].forwarder.as_deref(), Some("Ext.Other"));
    }
}

#[test]
fn invalid_directory_ranges_do_not_report_certificate_or_clr() {
    let mut b = pe_with_directories(true);
    let dir = 0x98 + 112;
    u32le(&mut b, dir + 4 * 8, u32::MAX);
    u32le(&mut b, dir + 14 * 8, 0x12f0);
    u32le(&mut b, 0x314, u32::MAX);
    let meta = pe_metadata(&b).unwrap();
    assert!(meta.limits_reached);
    assert!(!meta.has_clr && !meta.has_security_directory);
    assert!(
        meta.directories
            .iter()
            .filter(|d| d.index == 4 || d.index == 14)
            .all(|d| d.offset.is_none())
    );
    for end in 0..=b.len() {
        if let Some(m) = pe_metadata(&b[..end]) {
            assert!(m.overlay.is_none_or(|o| o.offset + o.size == end));
            for d in m.directories {
                assert!(d.offset.is_none_or(|p| p + (d.size as usize) <= end));
            }
        }
    }
}

#[test]
fn generic_images_and_archives_follow_upstream_binary_dispatch() {
    for (bytes, kind) in [
        (b"GIF89a".as_slice(), "GIF"),
        (b"\x1f\x8b\x08", "GZIP"),
        (b"BZh1", "BZip2"),
        (b"\xfd7zXZ\0", "XZ"),
    ] {
        assert_eq!(inspect(bytes).format, "Binary");
        assert_eq!(content_hint(bytes), Some(kind));
        assert_eq!(inspect_path(bytes, Path::new("fixture.com")).format, "COM");
    }
    let header = mach_fixture();
    assert_eq!(inspect(&header[..32]).format, "Binary");
}

#[test]
fn pe_debug_tls_clr_and_section_flags_are_bounded() {
    for wide in [false, true] {
        let mut b = pe_with_directories(wide);
        let dir = 0x98 + if wide { 112 } else { 96 };
        let section = 0x98 + if wide { 240 } else { 224 };
        u32le(&mut b, section + 36, 0x60000020);
        for (i, p, n) in [(6, 0x1008, 28), (9, 0x1250, if wide { 40 } else { 24 })] {
            u32le(&mut b, dir + 8 * i, p);
            u32le(&mut b, dir + 8 * i + 4, n);
        }
        let debug = 0x208;
        u32le(&mut b, debug + 12, 2);
        u32le(&mut b, debug + 16, 48);
        u32le(&mut b, debug + 24, 0x2d0);
        b[0x2d0..0x2d4].copy_from_slice(b"RSDS");
        u32le(&mut b, 0x2d0 + 20, 7);
        let path = b"C:\\project\\tiny.pdb\0";
        b[0x2e8..0x2e8 + path.len()].copy_from_slice(path);
        let word = if wide { 8 } else { 4 };
        u32le(&mut b, 0x450, 0x1000);
        u32le(&mut b, 0x450 + word, 0x1020);
        u32le(&mut b, 0x450 + word * 3, 0x2000);
        u32le(&mut b, 0x450 + word * 4, 24);
        u16le(&mut b, 0x404, 2);
        u16le(&mut b, 0x406, 5);
        u32le(&mut b, 0x408, 0x1280);
        u32le(&mut b, 0x40c, 128);
        u32le(&mut b, 0x410, 1);
        b[0x480..0x484].copy_from_slice(b"BSJB");
        u32le(&mut b, 0x48c, 12);
        b[0x490..0x49c].copy_from_slice(b"v4.0.30319\0\0");
        u16le(&mut b, 0x49e, 1);
        u32le(&mut b, 0x4a0, 0x40);
        u32le(&mut b, 0x4a4, 8);
        b[0x4a8..0x4b1].copy_from_slice(b"#Strings\0");
        let meta = pe_metadata(&b).unwrap();
        let s = &meta.section_headers[0];
        assert!(s.readable && s.executable && !s.writable);
        let debug = &meta.debug[0];
        assert_eq!(debug.pdb_name.as_deref(), Some("tiny.pdb"));
        assert_eq!(debug.pdb_age, Some(7));
        let tls = meta.tls.unwrap();
        assert_eq!(tls.initialized_size, 0x20);
        assert!(tls.has_callback_table);
        assert_eq!(tls.zero_fill, 24);
        let clr = meta.clr.unwrap();
        assert_eq!(clr.runtime_major, 2);
        assert_eq!(clr.runtime_minor, 5);
        assert_eq!(clr.version, "v4.0.30319");
        assert_eq!(clr.streams[0].name, "#Strings");
        assert_eq!(clr.streams[0].offset, 0x4c0);
        u32le(&mut b, 0x4a0, u32::MAX);
        assert!(pe_metadata(&b).unwrap().clr.unwrap().streams.is_empty());
    }
}

#[test]
fn flat_info_prefix_preserves_text_and_rejects_late_bound_formats() {
    let path = Path::new("fixture.dat");
    assert!(!flat_info_prefix(&[]));
    for data in [
        (0..=255u8)
            .cycle()
            .take(3 * INFO_PREFIX + 9)
            .collect::<Vec<_>>(),
        vec![0u8; INFO_PREFIX + 1],
        b"sample\n".repeat(INFO_PREFIX / 3),
    ] {
        let prefix = &data[..INFO_PREFIX];
        assert!(flat_info_prefix(prefix));
        let mut partial = native_info(prefix, path, &inspect_path(prefix, path));
        partial.insert("Size".into(), data.len().to_string());
        assert_eq!(
            partial,
            native_info(&data, path, &inspect_path(&data, path))
        );
    }
    for magic in [
        b"PK".as_slice(),
        b"MZ",
        b"ZM",
        b"\x7fELF",
        b"\xfe\xed\xfa\xcf",
        b"\xca\xfe\xba\xbe",
        b"\x89PNG",
        b"\xff\xd8",
        b"dex\n",
        b"GIF89a",
        b"RIFF....WAVE",
        b"\0\0\x01\0",
        b"\x1f\x8b\x08",
    ] {
        let mut data = vec![0u8; INFO_PREFIX];
        data[..magic.len()].copy_from_slice(magic);
        assert!(!flat_info_prefix(&data), "{magic:?}");
    }
    let mut iso = vec![0u8; INFO_PREFIX];
    iso[0x9311..0x9316].copy_from_slice(b"CD001");
    assert!(!flat_info_prefix(&iso));
}
