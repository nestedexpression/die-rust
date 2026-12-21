// ELF, Mach-O and DEX layout viewers. Every table is read from the
// selected file with the byte order and word width declared in its header.
impl StructureBook {
    fn elf(&mut self, mut v: InspectorBytes<'_>) -> Result<(), String> {
        if !v.data.starts_with(b"\x7fELF") {
            return Err("Missing ELF identification.".into());
        }
        let wide = match v.data.get(4) {
            Some(1) => false,
            Some(2) => true,
            _ => return Err("Unknown ELF class.".into()),
        };
        v.be = match v.data.get(5) {
            Some(1) => false,
            Some(2) => true,
            _ => return Err("Unknown ELF byte order.".into()),
        };
        let w = if wide { 8 } else { 4 };
        let mut h = StructurePage::new(
            "Elf_Ehdr",
            v.span(0, if wide { 64 } else { 52 })
                .ok_or("Truncated ELF header.")?,
            StructureMode::Fields,
        );
        let ty = |n| match (n, v.be) {
            (1, _) => "unsigned char",
            (2, true) => "uint16 BE",
            (2, false) => "uint16 LE",
            (4, true) => "uint32 BE",
            (4, false) => "uint32 LE",
            (8, true) => "uint64 BE",
            _ => "uint64 LE",
        };
        h.field(v, 0, 4, "ei_mag", ty(4), "ELFMAG");
        h.field(v, 4, 1, "ei_class", ty(1), if wide { "64" } else { "32" });
        h.field(
            v,
            5,
            1,
            "ei_data",
            ty(1),
            if v.be { "2MSB" } else { "2LSB" },
        );
        h.field(
            v,
            6,
            1,
            "ei_version",
            ty(1),
            if v.data[6] == 1 { "CURRENT" } else { "" },
        );
        h.field(
            v,
            7,
            1,
            "ei_osabi",
            ty(1),
            match v.data[7] {
                0 => "SYSV",
                1 => "HPUX",
                2 => "NETBSD",
                3 => "LINUX",
                6 => "SOLARIS",
                9 => "FREEBSD",
                12 => "OPENBSD",
                _ => "",
            },
        );
        h.field(v, 8, 1, "ei_abiversion", ty(1), "");
        for i in 0..7 {
            h.field(v, 9 + i, 1, &format!("ei_pad_{i}"), ty(1), "");
        }
        let mut at = 16;
        for (name, n) in [
            ("e_type", 2),
            ("e_machine", 2),
            ("e_version", 4),
            ("e_entry", w),
            ("e_phoff", w),
            ("e_shoff", w),
            ("e_flags", 4),
            ("e_ehsize", 2),
            ("e_phentsize", 2),
            ("e_phnum", 2),
            ("e_shentsize", 2),
            ("e_shnum", 2),
            ("e_shstrndx", 2),
        ] {
            let val = v.number(at, n);
            let meaning = match name {
                "e_type" => match val {
                    1 => "REL",
                    2 => "EXEC",
                    3 => "DYN",
                    4 => "CORE",
                    _ => "",
                },
                "e_machine" => match val {
                    3 => "386",
                    8 => "MIPS",
                    20 => "PPC",
                    21 => "PPC64",
                    40 => "ARM",
                    62 => "X86_64",
                    183 => "AARCH64",
                    243 => "RISCV",
                    _ => "",
                },
                "e_version" if val == 1 => "CURRENT",
                _ => "",
            };
            h.field(v, at, n, name, ty(n), meaning);
            if matches!(name, "e_phoff" | "e_shoff") && val != 0 && val < v.data.len() {
                h.fields
                    .last_mut()
                    .expect("ELF header verified above")
                    .target = Some(val);
            }
            at += n;
        }
        self.push(h);
        let ph = v.number(24 + w, w);
        let sh = v.number(24 + w * 2, w);
        let head = if wide { 54 } else { 42 };
        let ps = v.number(head, 2);
        let mut pn = v.number(head + 2, 2);
        let ss = v.number(head + 4, 2);
        let mut sn = v.number(head + 6, 2);
        let mut names = v.number(head + 8, 2);
        let min_sec = if wide { 64 } else { 40 };
        if sh > 0 && v.span(sh, min_sec).is_some() {
            if sn == 0 {
                sn = v.number(sh + 8 + 3 * w, w);
            }
            if names == 0xffff {
                names = v.number(sh + 8 + 4 * w, 4);
            }
            if pn == 0xffff {
                pn = v.number(sh + 12 + 4 * w, 4);
            }
        }
        self.limited |= pn > INSPECT_ROWS || sn > INSPECT_ROWS;
        let program_names = if wide {
            [
                "p_type", "p_flags", "p_offset", "p_vaddr", "p_paddr", "p_filesz", "p_memsz",
                "p_align",
            ]
        } else {
            [
                "p_type", "p_offset", "p_vaddr", "p_paddr", "p_filesz", "p_memsz", "p_flags",
                "p_align",
            ]
        };
        let hex_width = if wide { 112. } else { 80. };
        let all = Extent {
            at: 0,
            len: v.data.len(),
        };
        let mut programs = Vec::new();
        if ph != 0 && pn > 0 {
            let mut list = StructurePage::new("Programs", all, StructureMode::Table);
            list.columns.push(("", -32.));
            list.columns.extend(program_names.map(|s| {
                (
                    s,
                    -if s == "p_type" || s == "p_flags" {
                        72.
                    } else {
                        hex_width
                    },
                )
            }));
            list.columns.push(("Type", -112.));
            let mut base = None;
            for (i, p) in v.array(ph, ps, pn, if wide { 56 } else { 32 }).enumerate() {
                let at = p + if wide { 8 } else { 4 };
                let offset = v.number(at, w);
                let addr = v.get(at + w, w).unwrap_or_default();
                let len = v.number(at + 3 * w, w);
                let mem = v.number(at + 4 * w, w);
                let span = v.span(offset, len);
                let kind = v.number(p, 4);
                let label = match kind {
                    0 => "NULL",
                    1 => "LOAD",
                    2 => "DYNAMIC",
                    3 => "INTERP",
                    4 => "NOTE",
                    5 => "SHLIB",
                    6 => "PHDR",
                    7 => "TLS",
                    0x6474e550 => "GNU_EH_FRAME",
                    0x6474e551 => "GNU_STACK",
                    0x6474e552 => "GNU_RELRO",
                    _ => "Segment",
                };
                let mut cells = vec![i.to_string()];
                let mut col = p;
                for name in program_names {
                    let n = if name == "p_flags" || name == "p_type" {
                        4
                    } else {
                        w
                    };
                    cells.push(format!("{:0width$x}", v.number(col, n), width = n * 2));
                    col += n;
                }
                cells.push(label.into());
                list.row(cells, span);
                if kind == 4
                    && let Some(data) = span.filter(|s| s.len > 0)
                {
                    let mut notes = Self::elf_notes(v, data).child("Programs");
                    notes.route = Dialog::Structure(INSPECT_ROWS + i);
                    programs.push(notes);
                }
                if kind == 1 {
                    base = Some(base.map_or(addr, |b: u64| b.min(addr)));
                    self.region(
                        &format!("Segment ({}) [{label}]", i + 1),
                        span,
                        Some(addr),
                        mem,
                    );
                }
            }
            self.base = base.unwrap_or_default();
            if !list.rows.is_empty() {
                list.span = list.rows.first().and_then(Extent::of).unwrap_or(all);
                programs.insert(0, list);
            } else {
                self.limited = true;
            }
        }
        if sh != 0 && sn > 0 {
            let entries: Vec<usize> = v.array(sh, ss, sn, min_sec).collect();
            let strings = entries
                .get(names)
                .and_then(|&p| v.span(v.number(p + 8 + 2 * w, w), v.number(p + 8 + 3 * w, w)));
            let mut list = StructurePage::new("Sections", all, StructureMode::Table);
            list.columns.push(("", -32.));
            let names = [
                "sh_name",
                "sh_type",
                "sh_flags",
                "sh_addr",
                "sh_offset",
                "sh_size",
                "sh_link",
                "sh_info",
                "sh_addralign",
                "sh_entsize",
            ];
            let sizes = [4, 4, w, w, w, w, 4, 4, w, w];
            list.columns.extend(
                names
                    .into_iter()
                    .zip(sizes)
                    .map(|(s, n)| (s, -if n == 4 { 65. } else { hex_width })),
            );
            list.columns.push(("Name", 180.));
            let mut children = Vec::new();
            for (i, &p) in entries.iter().enumerate() {
                let name_at = v.number(p, 4);
                let name = strings
                    .filter(|s| name_at < s.len)
                    .map(|s| v.string(s.at + name_at, s.len - name_at))
                    .unwrap_or_default();
                let kind = v.number(p + 4, 4);
                let off = v.number(p + 8 + 2 * w, w);
                let len = v.number(p + 8 + 3 * w, w);
                let span = v
                    .span(off, len)
                    .filter(|s| s.len > 0 && !matches!(kind, 0 | 8));
                let mut cells = vec![i.to_string()];
                let mut at = p;
                for n in sizes {
                    cells.push(format!("{:0width$x}", v.number(at, n), width = n * 2));
                    at += n;
                }
                cells.push(name.clone());
                list.row(cells, span);
                let title = match kind {
                    2 => "Symbol table",
                    3 => "String table",
                    4 | 9 => "Relocations",
                    6 => "Dynamic",
                    7 => "Notes",
                    11 => "Dynamic symbols",
                    _ => continue,
                };
                if let Some(span) = span {
                    let mut child = if kind == 7 {
                        Self::elf_notes(v, span)
                    } else {
                        StructurePage::new("ELF section", span, StructureMode::Raw)
                    }
                    .child("Sections");
                    child.title = format!("{title}[{name}]");
                    child.route = Dialog::Structure(i);
                    children.push(child);
                }
            }
            if list.rows.len() != sn {
                self.limited = true;
            }
            if !list.rows.is_empty() {
                self.push(list);
                for child in children {
                    self.push(child);
                }
            }
        }
        for page in programs {
            self.push(page);
        }
        Ok(())
    }

    fn elf_notes(v: InspectorBytes<'_>, span: Extent) -> StructurePage {
        let mut table = StructurePage::new("Notes", span, StructureMode::Table);
        table.columns = vec![("", -32.), ("Type", -64.), ("Name", 398.)];
        let mut at = span.at;
        let padded = |n: usize| n.checked_add(3).map(|v| v & !3);
        while at.saturating_add(12) <= span.end() && table.rows.len() < INSPECT_ROWS {
            let namesz = v.number(at, 4);
            let descsz = v.number(at + 4, 4);
            let Some(name) = padded(namesz) else { break };
            let Some(desc) = padded(descsz) else { break };
            let Some(len) = name
                .checked_add(desc)
                .and_then(|n| n.checked_add(12))
                .filter(|n| *n <= span.end() - at)
            else {
                break;
            };
            let name = v.string(at + 12, namesz);
            table.row(
                vec![
                    table.rows.len().to_string(),
                    format!("{:08x}", v.number(at + 8, 4)),
                    name,
                ],
                v.span(at, len),
            );
            at += len;
        }
        table
    }

    fn mach(&mut self, mut v: InspectorBytes<'_>) -> Result<(), String> {
        let (wide, big) = match v.get(0, 4) {
            Some(0xfeedface) => (false, false),
            Some(0xfeedfacf) => (true, false),
            Some(0xcefaedfe) => (false, true),
            Some(0xcffaedfe) => (true, true),
            _ => return Err("Unsupported Mach-O header.".into()),
        };
        v.be = big;
        let size = if wide { 32 } else { 28 };
        let mut h = StructurePage::new(
            if wide {
                "mach_header_64"
            } else {
                "mach_header"
            },
            v.span(0, size).ok_or("Truncated Mach-O header.")?,
            StructureMode::Fields,
        );
        for (i, name) in [
            "magic",
            "cputype",
            "cpusubtype",
            "filetype",
            "ncmds",
            "sizeofcmds",
            "flags",
            "reserved",
        ]
        .into_iter()
        .take(size / 4)
        .enumerate()
        {
            let value = v.number(i * 4, 4);
            let meaning = match name {
                "magic" => {
                    if wide {
                        "MAGIC 64"
                    } else {
                        "MAGIC"
                    }
                }
                "cputype" => match value {
                    7 => "X86",
                    0x1000007 => "X86 64",
                    12 => "ARM",
                    0x100000c => "ARM64",
                    18 => "POWERPC",
                    _ => "",
                },
                "cpusubtype" if value == 3 && v.number(4, 4) & 0xffffff == 7 => "386 ALL",
                "filetype" => match value {
                    1 => "OBJECT",
                    2 => "EXECUTE",
                    4 => "CORE",
                    6 => "DYLIB",
                    7 => "DYLINKER",
                    8 => "BUNDLE",
                    10 => "DSYM",
                    _ => "",
                },
                _ => "",
            };
            h.field(v, i * 4, 4, name, "uint32", meaning);
        }
        self.push(h);
        let count = v.number(16, 4);
        let end = size.saturating_add(v.number(20, 4)).min(v.data.len());
        let mut at = size;
        let mut commands = StructurePage::new(
            "Commands",
            Extent {
                at: size,
                len: end - size,
            },
            StructureMode::Table,
        );
        commands.columns = vec![("", 120.), ("cmd", 120.), ("cmdsize", 120.), ("", 120.)];
        let mut segments = StructurePage::new("Segments", Extent::default(), StructureMode::Table)
            .child("Commands");
        segments.columns = [
            "", "segname", "vmaddr", "vmsize", "fileoff", "filesize", "maxprot", "initprot",
            "nsects", "flags",
        ]
        .map(|s| (s, 120.))
        .to_vec();
        let mut sections = StructurePage::new("Sections", Extent::default(), StructureMode::Table)
            .child("Commands");
        sections.columns = [
            "",
            "sectname",
            "segname",
            "addr",
            "size",
            "offset",
            "align",
            "reloff",
            "nreloc",
            "flags",
            "reserved1",
            "reserved2",
        ]
        .map(|s| (s, 120.))
        .to_vec();
        let mut libs = StructurePage::new("Libraries", Extent::default(), StructureMode::Table)
            .child("Commands");
        libs.columns = vec![
            ("", 72.),
            ("Name", 384.),
            ("Timestamp", 128.),
            ("Current version", 142.),
            ("Compatibility version", 172.),
        ];
        for i in 0..count.min(INSPECT_ROWS) {
            if at.saturating_add(8) > end {
                break;
            }
            let command = v.number(at, 4);
            let len = v.number(at + 4, 4);
            if len < 8 || len > end - at {
                break;
            }
            let kind = command & 0x7fff_ffff;
            let name = match kind {
                1 => "SEGMENT",
                2 => "SYMTAB",
                11 => "DYSYMTAB",
                12 => "LOAD_DYLIB",
                13 => "ID_DYLIB",
                14 => "LOAD_DYLINKER",
                24 => "LOAD_WEAK_DYLIB",
                25 => "SEGMENT_64",
                27 => "UUID",
                28 => "RPATH",
                29 => "CODE_SIGNATURE",
                31 => "REEXPORT_DYLIB",
                34 => "DYLD_INFO",
                36 => "VERSION_MIN_MACOSX",
                38 => "FUNCTION_STARTS",
                40 => "MAIN",
                50 => "BUILD_VERSION",
                _ => "",
            };
            commands.row(
                vec![
                    i.to_string(),
                    format!("{command:08x}"),
                    format!("{len:08x}"),
                    name.into(),
                ],
                v.span(at, len),
            );
            if matches!(kind, 1 | 25) {
                let w = if kind == 25 { 8 } else { 4 };
                let start = 40 + 4 * w;
                let stride = if w == 8 { 80 } else { 68 };
                if len >= start {
                    let seg = v.string(at + 8, 16);
                    let addr = v.get(at + 24, w).unwrap_or_default();
                    let mem = v.number(at + 24 + w, w);
                    let file = v.span(v.number(at + 24 + 2 * w, w), v.number(at + 24 + 3 * w, w));
                    let nm = v.number(at + 32 + 4 * w, 4);
                    let mut row = vec![segments.rows.len().to_string(), seg.clone()];
                    for j in 0..4 {
                        row.push(format!(
                            "{:0width$x}",
                            v.number(at + 24 + j * w, w),
                            width = w * 2
                        ));
                    }
                    for j in 0..4 {
                        row.push(format!("{:08x}", v.number(at + 24 + 4 * w + j * 4, 4)));
                    }
                    segments.row(row, file);
                    if file.is_some_and(|s| s.len > 0) && self.regions.is_empty() {
                        self.base = addr;
                    }
                    self.region(&seg, file, Some(addr), mem);
                    for p in v.array(at + start, stride, nm.min((len - start) / stride), stride) {
                        if sections.rows.len() == INSPECT_ROWS {
                            self.limited = true;
                            break;
                        }
                        let mut row = vec![
                            sections.rows.len().to_string(),
                            v.string(p, 16),
                            v.string(p + 16, 16),
                        ];
                        for j in 0..2 {
                            row.push(format!(
                                "{:0width$x}",
                                v.number(p + 32 + j * w, w),
                                width = w * 2
                            ));
                        }
                        for j in 0..7 {
                            row.push(format!("{:08x}", v.number(p + 32 + 2 * w + 4 * j, 4)));
                        }
                        sections.row(
                            row,
                            v.span(v.number(p + 32 + 2 * w, 4), v.number(p + 32 + w, w))
                                .filter(|s| s.at != 0),
                        );
                    }
                }
            } else if matches!(kind, 12 | 13 | 24 | 31 | 35) && len >= 24 {
                let rel = v.number(at + 8, 4);
                if rel < len {
                    libs.row(
                        vec![
                            libs.rows.len().to_string(),
                            v.string(at + rel, len - rel),
                            format!("{:08x}", v.number(at + 12, 4)),
                            format!("{:08x}", v.number(at + 16, 4)),
                            format!("{:08x}", v.number(at + 20, 4)),
                        ],
                        v.span(at, len),
                    );
                }
            }
            at += len;
        }
        self.limited |= commands.rows.len() != count;
        for mut page in [commands, segments, sections, libs] {
            if let Some(row) = page.rows.first() {
                page.span = Extent::of(row).unwrap_or_default();
                self.push(page);
            }
        }
        Ok(())
    }

    fn dex(&mut self, mut v: InspectorBytes<'_>) -> Result<(), String> {
        if !v.data.starts_with(b"dex\n") {
            return Err("Missing DEX header.".into());
        }
        let mut h = StructurePage::new(
            "Header",
            v.span(0, 112).ok_or("Truncated DEX header.")?,
            StructureMode::Fields,
        );
        h.field(v, 0, 4, "magic", "uint32 LE", "Magic");
        h.field(v, 4, 4, "version", "uint32 LE", &v.string(4, 4));
        v.be = v.get(40, 4) == Some(0x78563412);
        h.field(v, 8, 4, "checksum", "uint32", "");
        h.fields.push(HeaderField {
            offset: 12,
            size: 20,
            name: "signature".into(),
            value: String::new(),
            ty: "array".into(),
            meaning: String::new(),
            note: String::new(),
            target: None,
        });
        for (i, name) in [
            "file_size",
            "header_size",
            "endian_tag",
            "link_size",
            "link_off",
            "map_off",
            "string_ids_size",
            "string_ids_off",
            "type_ids_size",
            "type_ids_off",
            "proto_ids_size",
            "proto_ids_off",
            "field_ids_size",
            "field_ids_off",
            "method_ids_size",
            "method_ids_off",
            "class_defs_size",
            "class_defs_off",
            "data_size",
            "data_off",
        ]
        .into_iter()
        .enumerate()
        {
            let at = 32 + i * 4;
            h.field(v, at, 4, name, "uint32", "");
            let off = v.number(at, 4);
            if name.ends_with("_off") && off != 0 && off < v.data.len() {
                h.fields.last_mut().expect("DEX header verified").target = Some(off);
            }
        }
        self.push(h);
        let map = v.number(52, 4);
        if map > 0 && v.span(map, 4).is_some() {
            let count = v.number(map, 4);
            let length = 4 + count.min(INSPECT_ROWS).min((v.data.len() - map - 4) / 12) * 12;
            let mut list = StructurePage::new(
                "Map items",
                Extent {
                    at: map,
                    len: length,
                },
                StructureMode::Table,
            );
            list.columns = vec![
                ("", 72.),
                ("type", 120.),
                ("unused", 100.),
                ("size", 100.),
                ("offset", 100.),
                ("", 240.),
            ];
            for (i, p) in v.array(map + 4, 12, count, 12).enumerate() {
                let kind = v.number(p, 2);
                let name = match kind {
                    0 => "HEADER_ITEM",
                    1 => "STRING_ID_ITEM",
                    2 => "TYPE_ID_ITEM",
                    3 => "PROTO_ID_ITEM",
                    4 => "FIELD_ID_ITEM",
                    5 => "METHOD_ID_ITEM",
                    6 => "CLASS_DEF_ITEM",
                    0x1000 => "MAP_LIST",
                    0x1001 => "TYPE_LIST",
                    0x2002 => "STRING_DATA_ITEM",
                    _ => "",
                };
                let off = v.number(p + 8, 4);
                list.row(
                    vec![
                        i.to_string(),
                        format!("{kind:04x}"),
                        format!("{:04x}", v.number(p + 2, 2)),
                        format!("{:08x}", v.number(p + 4, 4)),
                        format!("{off:08x}"),
                        name.into(),
                    ],
                    v.span(
                        off,
                        if off == 0 {
                            112
                        } else if off == map {
                            length
                        } else {
                            1
                        },
                    ),
                );
            }
            self.limited |= list.rows.len() != count;
            if !list.rows.is_empty() {
                self.push(list);
            }
        }
        Ok(())
    }
}
