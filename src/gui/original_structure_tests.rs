#[cfg(test)]
mod structure_checks {
    use super::*;
    fn put(b: &mut [u8], at: usize, n: usize, value: u64, be: bool) {
        if be {
            b[at..at + n].copy_from_slice(&value.to_be_bytes()[8 - n..]);
        } else {
            b[at..at + n].copy_from_slice(&value.to_le_bytes()[..n]);
        }
    }
    fn pe(wide: bool) -> Vec<u8> {
        let mut b = vec![0u8; 1024];
        b[0..2].copy_from_slice(b"MZ");
        b[60] = 128;
        b[128..130].copy_from_slice(b"PE");
        let o = if wide { 240 } else { 224 };
        for (off, n, value) in [
            (132, 2, if wide { 0x8664 } else { 0x14c }),
            (134, 2, 1),
            (148, 2, o as u64),
            (150, 2, 0x2102),
            (152, 2, if wide { 0x20b } else { 0x10b }),
            (160, 4, 512),
            (184, 4, 4096),
            (188, 4, 512),
            (208, 4, 8192),
            (212, 4, 512),
            (220, 2, 3),
            (152 + o - 132, 4, 16),
        ] {
            put(&mut b, off, n, value, false);
        }
        if wide {
            put(&mut b, 176, 8, 0x140000000, false);
        } else {
            put(&mut b, 180, 4, 0x400000, false);
        }
        let tab = 152 + o;
        b[tab..tab + 6].copy_from_slice(b".rdata");
        for (off, n) in [(8, 32), (12, 4096), (16, 512), (20, 512), (36, 0x40000040)] {
            put(&mut b, tab + off, 4, n, false);
        }
        b[512..525].copy_from_slice(b"data fixture\n");
        b
    }
    #[test]
    fn exact_coff_directories_sections_and_offsets() {
        for wide in [false, true] {
            let bytes = pe(wide);
            let b = StructureBook::parse(&bytes, "PE").unwrap();
            let page = b.find(primary_structure("PE", wide)).unwrap();
            assert_eq!(page.span, Extent { at: 132, len: 20 });
            assert_eq!(page.fields[0].name, "Machine");
            assert_eq!(page.fields[0].meaning, if wide { "AMD64" } else { "I386" });
            assert_eq!(page.fields[2].offset - page.span.at, 4);
            assert_eq!(
                b.find(Dialog::Metadata("IMAGE_NT_HEADERS"))
                    .unwrap()
                    .fields
                    .len(),
                1
            );
            assert_eq!(
                b.find(Dialog::Metadata("DOS stub")).unwrap().span,
                Extent { at: 64, len: 64 }
            );
            let header = b.find(Dialog::Metadata("IMAGE_OPTIONAL_HEADER")).unwrap();
            assert_eq!(header.span.len, if wide { 240 } else { 224 });
            assert_eq!(
                header
                    .fields
                    .iter()
                    .find(|f| f.name == "ImageBase")
                    .unwrap()
                    .size,
                if wide { 8 } else { 4 }
            );
            let dirs = b.find(Dialog::Metadata("IMAGE_DIRECTORY_ENTRIES")).unwrap();
            assert_eq!(dirs.rows.len(), 16);
            assert_eq!(
                dirs.rows[0].cells,
                ["0", "EXPORT", "00000000", "00000000", "0 Bytes", ""]
            );
            let table = b.find(Dialog::Tab(Tab::Sections)).unwrap();
            assert_eq!(table.rows[0].cells[1], ".rdata");
            assert_eq!(table.span, Extent { at: 512, len: 512 });
            assert_eq!(b.regions.len(), 4);
            assert_eq!(b.translate(0x1000, 2, 1024), Some(512));
            assert_eq!(b.translate(b.base + 0x100f, 1, 1024), Some(527));
            assert_eq!(b.translate(b.base + 0x1220, 1, 1024), None);
            assert_eq!(b.address(512), Some(b.base + 0x1000));
            let forced = StructureBook::parse(&bytes, "MSDOS").unwrap();
            assert_eq!(forced.pages.len(), 1);
            assert_eq!(forced.pages[0].title, "DOS_HEADER");
        }
    }
    #[test]
    fn directory_slots_preserve_source_header_and_separate_subdevice() {
        for wide in [false, true] {
            let bytes = debug_pe(wide);
            let b = StructureBook::parse(&bytes, "PE").unwrap();
            let page = b.find(Dialog::Metadata("IMAGE_DIRECTORY_ENTRIES")).unwrap();
            let table = 152 + if wide { 112 } else { 96 };
            assert_eq!(
                page.span,
                Extent {
                    at: table,
                    len: 128
                }
            );
            assert_eq!(
                page.rows[6].cells,
                [
                    "6",
                    "DEBUG",
                    "00001010",
                    "00000054",
                    "84 Bytes",
                    "Section (1) [\".rdata\"]"
                ]
            );
            assert_eq!(
                Extent::of(&page.rows[6]),
                Some(Extent { at: 0x210, len: 84 })
            );
            let (at, data) = directory_descriptor(page, 6, bytes.len()).unwrap();
            assert_eq!(at, table + 48);
            assert_eq!(data, ["00001010", "00000054"]);
            assert!(directory_descriptor(page, 6, table + 55).is_none());
            assert!(directory_descriptor(page, usize::MAX, bytes.len()).is_none());
            assert!(directory_descriptor(page, 16, bytes.len()).is_none());
            let mut short = bytes.clone();
            put(&mut short, table - 4, 4, 2, false);
            let b = StructureBook::parse(&short, "PE").unwrap();
            let page = b.find(Dialog::Metadata("IMAGE_DIRECTORY_ENTRIES")).unwrap();
            assert_eq!(page.rows.len(), 16);
            assert_eq!(page.span.len, 16);
            assert_eq!(page.rows[6].cells[2], "00000000");
            assert!(directory_descriptor(page, 6, bytes.len()).is_none());
            assert!(Extent::of(&page.rows[6]).is_none());
        }
    }

    #[test]
    fn security_slot_uses_file_offset_instead_of_rva_and_rejects_truncation() {
        let mut bytes = pe(false);
        let pos = 152 + 96 + 4 * 8;
        put(&mut bytes, pos, 4, 0x220, false);
        put(&mut bytes, pos + 4, 4, 8, false);
        let b = StructureBook::parse(&bytes, "PE").unwrap();
        let dirs = b.find(Dialog::Metadata("IMAGE_DIRECTORY_ENTRIES")).unwrap();
        assert_eq!(dirs.rows[4].cells[5], "Section (1) [\".rdata\"]");
        assert_eq!(
            Extent::of(&dirs.rows[4]),
            Some(Extent { at: 0x220, len: 8 })
        );
        put(&mut bytes, pos + 4, 4, 0xffff_ffff, false);
        let b = StructureBook::parse(&bytes, "PE").unwrap();
        let dirs = b.find(Dialog::Metadata("IMAGE_DIRECTORY_ENTRIES")).unwrap();
        assert!(Extent::of(&dirs.rows[4]).is_none());
        assert_eq!(directory_descriptor(dirs, 4, bytes.len()).unwrap().0, pos);
    }

    // Three data-only debug descriptors, with an intentionally absent
    // pointer in the last one. No executable section or entry point.
    fn debug_pe(wide: bool) -> Vec<u8> {
        let mut b = pe(wide);
        let dir = 152 + if wide { 112 } else { 96 } + 6 * 8;
        put(&mut b, dir, 4, 0x1010, false);
        put(&mut b, dir + 4, 4, 84, false);
        for (i, (kind, offset, rva, size)) in [
            (2, 0x280, 0x1080, 46),
            (12, 0x300, 0x1100, 23),
            (16, 0, 0, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let at = 0x210 + i * 28;
            for (shift, n, value) in [
                (0, 4, 0),
                (4, 4, 0x5e0be100),
                (8, 2, 0x0102),
                (10, 2, 0x0304),
                (12, 4, kind),
                (16, 4, size),
                (20, 4, rva),
                (24, 4, offset),
            ] {
                put(&mut b, at + shift, n, value, false);
            }
        }
        b[0x280..0x284].copy_from_slice(b"RSDS");
        b
    }
    #[test]
    fn debug_full_directory_uses_separate_descriptor_payload_and_address() {
        for wide in [false, true] {
            let b = debug_pe(wide);
            let book = StructureBook::parse(&b, "PE").unwrap();
            let page = book.find(Dialog::Metadata("Debug")).unwrap();
            assert_eq!(page.rows.len(), 2);
            assert_eq!(
                page.columns.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
                [
                    "#",
                    "Characteristics",
                    "TimeDateStamp",
                    "MajorVersion",
                    "MinorVersion",
                    "Type",
                    "SizeOfData",
                    "AddressOfRawData",
                    "PointerToRawData"
                ]
            );
            assert_eq!(
                page.rows[0].cells,
                [
                    "0", "00000000", "5e0be100", "0102", "0304", "00000002", "0000002e",
                    "00001080", "00000280"
                ]
            );
            assert_eq!(
                Extent::of(&page.rows[1]),
                Some(Extent { at: 0x300, len: 23 })
            );
            let (at, values) = debug_descriptor(page, 1, b.len()).unwrap();
            assert_eq!(at, 0x22c);
            assert_eq!(values[4], "0000000c");
            assert!(debug_descriptor(page, 1, at + 27).is_none());
            assert!(debug_descriptor(page, usize::MAX, b.len()).is_none());
            let mut view = PePageState::default();
            let mut table = DataGrid::default();
            pe_proxy(page, &mut table, &mut view, false);
            assert_eq!(table.selected, Some(0));
            table.filters[5] = "0c".into();
            table.dirty = true;
            pe_proxy(page, &mut table, &mut view, false);
            assert_eq!(table.order, [1]);
            assert_eq!(table.selected, Some(1));
            assert!(page.text(&table).contains("00000300"));
            assert!(!page.text(&table).contains("00000280"));
        }
    }
    #[test]
    fn debug_stops_at_invalid_pointer_and_bounds_payload() {
        let mut b = debug_pe(false);
        put(&mut b, 0x210 + 24, 4, 0xfffffff0, false);
        let book = StructureBook::parse(&b, "PE").unwrap();
        assert!(
            book.find(Dialog::Metadata("Debug"))
                .unwrap()
                .rows
                .is_empty()
        );
        put(&mut b, 0x210 + 24, 4, 0x3f0, false);
        let book = StructureBook::parse(&b, "PE").unwrap();
        let p = book.find(Dialog::Metadata("Debug")).unwrap();
        assert_eq!(p.rows[0].cells[8], "000003f0");
        assert_eq!(Extent::of(&p.rows[0]), None);
    }
    #[test]
    fn sections_info_tree_includes_header_and_directory_children() {
        let mut b = debug_pe(false);
        b.extend_from_slice(b"inert trailing bytes");
        let book = StructureBook::parse(&b, "PE").unwrap();
        let page = book.find(Dialog::Metadata("Section headers")).unwrap();
        assert_eq!(page.rows[0].cells[7], "Header");
        assert_eq!(page.rows[1].cells[1], "Entry point");
        assert_eq!(page.rows[2].cells[6], "R");
        assert_eq!(
            page.rows[2].cells[7],
            "(Compiler) Read-only initialized Data Section  (MS and Borland)"
        );
        assert_eq!(
            page.rows[3].cells,
            [
                "", "Debug", "00001010", "00000054", "00000210", "00000054", "", ""
            ]
        );
        assert_eq!(page.rows[4].cells[7], "Overlay");
        let mut state = PePageState::default();
        let mut table = DataGrid::default();
        pe_proxy(page, &mut table, &mut state, true);
        assert_eq!(table.order, [0, 1, 2, 4]);
        state.expanded.insert(2);
        table.dirty = true;
        pe_proxy(page, &mut table, &mut state, true);
        assert_eq!(table.order, [0, 1, 2, 3, 4]);
        state.expanded.clear();
        table.dirty = true;
        pe_proxy(page, &mut table, &mut state, true);
        assert_eq!(table.order, [0, 2, 4]);
        assert_eq!(
            pe_section_description(".debug"),
            "(Compiler) Debug info Section"
        );
        assert_eq!(pe_section_description(".data"), "(Compiler) Data Section");
        assert!(pe_section_description("NotFound").is_empty());
    }
    fn elf(wide: bool, be: bool) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        let w = if wide { 8 } else { 4 };
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = if wide { 2 } else { 1 };
        b[5] = if be { 2 } else { 1 };
        b[6] = 1;
        let h = if wide { 64 } else { 52 };
        let ps = if wide { 56 } else { 32 };
        let ss = if wide { 64 } else { 40 };
        let loc = h - 10;
        for (off, n, val) in [
            (16, 2, 4),
            (18, 2, 62),
            (20, 4, 1),
            (24 + w, w, h as u64),
            (24 + 2 * w, w, 256),
            (loc, 2, ps),
            (loc + 2, 2, 1),
            (loc + 4, 2, ss as u64),
            (loc + 6, 2, 3),
            (loc + 8, 2, 1),
        ] {
            put(&mut b, off, n, val, be);
        }
        let p = h + if wide { 8 } else { 4 };
        put(&mut b, h, 4, 4, be);
        put(&mut b, p, w, 128, be);
        put(&mut b, p + 3 * w, w, 24, be);
        put(&mut b, 128, 4, 8, be);
        put(&mut b, 132, 4, 4, be);
        put(&mut b, 136, 4, 0x1357, be);
        b[140..147].copy_from_slice(b"Fixture");
        let labels = b"\0.shstrtab\0.note.fixture\0";
        b[160..160 + labels.len()].copy_from_slice(labels);
        for (i, name, kind, off, n) in [(1, 1, 3, 160, labels.len() as u64), (2, 11, 7, 128, 24)] {
            let at = 256 + i * ss;
            put(&mut b, at, 4, name, be);
            put(&mut b, at + 4, 4, kind, be);
            put(&mut b, at + 8 + 2 * w, w, off, be);
            put(&mut b, at + 8 + 3 * w, w, n, be);
        }
        b
    }
    #[test]
    fn elf_table_order_and_inert_notes_in_both_endiannesses() {
        for (wide, be) in [(true, false), (false, true), (false, false), (true, true)] {
            let bytes = elf(wide, be);
            let b = StructureBook::parse(&bytes, "ELF").unwrap();
            assert_eq!(
                b.pages.iter().map(|p| p.title.as_str()).collect::<Vec<_>>(),
                [
                    "Elf_Ehdr",
                    "Sections",
                    "String table[.shstrtab]",
                    "Notes[.note.fixture]",
                    "Programs",
                    "Notes"
                ]
            );
            assert_eq!(b.pages[1].rows.len(), 3);
            assert_eq!(b.pages[2].span.at, 160);
            assert_eq!(b.pages[4].rows[0].cells.last().unwrap(), "NOTE");
            assert_eq!(b.pages[5].rows[0].cells, ["0", "00001357", "Fixture"]);
            assert_ne!(b.pages[3].route, b.pages[5].route);
            assert_eq!(b.pages[0].fields[1].meaning, if wide { "64" } else { "32" });
            assert_eq!(
                b.pages[0].fields[2].meaning,
                if be { "2MSB" } else { "2LSB" }
            );
        }
    }
    #[test]
    fn mach_and_dex_metadata_views() {
        let mut m = vec![0u8; 360];
        for (p, n, val) in [
            (0, 4, 0xfeedfacf),
            (4, 4, 0x1000007),
            (8, 4, 3),
            (12, 4, 1),
            (16, 4, 1),
            (20, 4, 72),
            (32, 4, 25),
            (36, 4, 72),
            (64, 8, 256),
            (72, 8, 104),
            (80, 8, 256),
        ] {
            put(&mut m, p, n, val, false);
        }
        m[40..46].copy_from_slice(b"__DATA");
        let book = StructureBook::parse(&m, "MACH").unwrap();
        assert_eq!(book.pages[0].title, "mach_header_64");
        assert_eq!(book.pages[1].rows[0].cells[3], "SEGMENT_64");
        assert_eq!(book.pages[2].span, Extent { at: 104, len: 256 });
        let mut dex = vec![0u8; 140];
        dex[..8].copy_from_slice(b"dex\n035\0");
        for (at, n, val) in [
            (32, 4, 140),
            (36, 4, 112),
            (40, 4, 0x12345678),
            (52, 4, 112),
            (112, 4, 2),
            (120, 4, 1),
            (128, 2, 0x1000),
            (132, 4, 1),
            (136, 4, 112),
        ] {
            put(&mut dex, at, n, val, false);
        }
        let d = StructureBook::parse(&dex, "DEX").unwrap();
        assert_eq!(d.pages[0].fields[1].meaning, "035");
        assert_eq!(d.pages[1].rows[1].cells[5], "MAP_LIST");
        for (family, data) in [
            ("MACH", m),
            ("DEX", dex),
            ("PE", pe(false)),
            ("ELF", elf(true, false)),
        ] {
            for cutoff in 0..=data.len() {
                if let Ok(book) = StructureBook::parse(&data[..cutoff], family) {
                    for page in book.pages {
                        assert!(page.span.end() <= cutoff);
                        assert!(page.fields.iter().all(|f| f.offset + f.size <= cutoff));
                        assert!(
                            page.rows
                                .iter()
                                .all(|row| row.cells.len() == page.columns.len()
                                    && Extent::of(row).is_none_or(|s| s.end() <= cutoff))
                        );
                    }
                }
            }
        }
    }
}
