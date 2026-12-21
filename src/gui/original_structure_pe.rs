// PE and DOS layouts. Keep file offsets, RVAs, VAs and virtual-only
// ranges distinct. Parsing never repairs or writes any inspected image.
// Section descriptions are inert metadata from the pinned 4.1.0 Windows
// archive, info/PE.sections.txt (SHA256 32036ce8d8cfa00d...). Case matters.
fn pe_section_description(name: &str) -> String {
    use std::{collections::BTreeMap, sync::LazyLock};
    static DB: LazyLock<BTreeMap<&'static str, String>> = LazyLock::new(|| {
        let mut map = BTreeMap::new();
        for row in include_str!("original_structure_pe_sections.txt").lines() {
            let mut fields = row.split('|');
            let (Some(key), Some(category), Some(description)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let mut label = category.to_owned();
            if let Some(first) = label.get_mut(..1) {
                first.make_ascii_uppercase();
            }
            let note = map.entry(key).or_insert_with(String::new);
            if !note.is_empty() {
                note.push_str(" | ");
            }
            note.push_str(&format!("({label}) {description}"));
        }
        map
    });
    DB.get(name).cloned().unwrap_or_default()
}

// PEProcessData::TYPE_SECTIONS_INFO associates directory children by RVA,
// not by string-matching a section name. Header, section, virtual-only and
// overlay extents are kept separate; file offsets may be unavailable.
#[derive(Default)]
struct PeMarkers {
    addresses: std::collections::BTreeMap<usize, &'static str>,
    sizes: std::collections::BTreeMap<usize, &'static str>,
}
impl PeMarkers {
    fn new(v: InspectorBytes<'_>, ep: usize, base: usize, slots: usize) -> Self {
        let mut map = Self::default();
        map.addresses.insert(ep, "Entry point");
        map.sizes.insert(0, "Entry point");
        for (index, title) in [
            (0, "Export"),
            (1, "Import"),
            (2, "Resources"),
            (3, "Exceptions"),
            (5, "Relocs"),
            (6, "Debug"),
            (9, "TLS"),
            (10, "Load config"),
            (11, "Bound import"),
            (12, "IAT"),
            (13, "Delay import"),
            (14, ".NET"),
        ] {
            if index >= slots {
                continue;
            }
            let ptr = base + index * 8;
            let address = v.number(ptr, 4);
            if address == 0 {
                continue;
            }
            map.addresses.insert(address, title);
            map.sizes.insert(v.number(ptr + 4, 4), title);
        }
        map
    }
    fn append_in(
        &mut self,
        info: &mut StructurePage,
        v: InspectorBytes<'_>,
        base: usize,
        size: usize,
        file: Option<Extent>,
    ) {
        let end = base.saturating_add(size);
        while let Some((&rva, &title)) = self.addresses.range(base..end).next() {
            self.addresses.remove(&rva);
            let len = self
                .sizes
                .iter()
                .find(|(_, s)| **s == title)
                .map_or(0, |(n, _)| *n);
            let pos = file.and_then(|span| {
                (rva - base < span.len)
                    .then(|| span.at.checked_add(rva - base))
                    .flatten()
            });
            info.row(
                vec![
                    String::new(),
                    title.into(),
                    format!("{rva:08x}"),
                    format!("{len:08x}"),
                    pos.map(|n| format!("{n:08x}")).unwrap_or_default(),
                    format!("{len:08x}"),
                    String::new(),
                    String::new(),
                ],
                pos.and_then(|o| v.span(o, len.max(1))),
            );
        }
    }
}

impl StructureBook {
    fn dos(&mut self, v: InspectorBytes<'_>, family: &str) -> Result<(), String> {
        if !v.data.starts_with(b"MZ") || v.data.len() < 28 {
            return Err("Truncated or missing DOS header.".into());
        }
        let pe = family == "PE";
        if pe {
            self.push(StructurePage::new(
                "Tools",
                Extent::default(),
                StructureMode::Tools,
            ));
        }
        let mut d = StructurePage::new(
            if family == "MSDOS" {
                "DOS_HEADER"
            } else {
                "IMAGE_DOS_HEADER"
            },
            Extent {
                at: 0,
                len: v.data.len().min(64),
            },
            StructureMode::Fields,
        );
        let names = [
            "e_magic",
            "e_cblp",
            "e_cp",
            "e_crlc",
            "e_cparhdr",
            "e_minalloc",
            "e_maxalloc",
            "e_ss",
            "e_sp",
            "e_csum",
            "e_ip",
            "e_cs",
            "e_lfarlc",
            "e_ovno",
            "e_res[0]",
            "e_res[1]",
            "e_res[2]",
            "e_res[3]",
            "e_oemid",
            "e_oeminfo",
        ];
        for (i, name) in names.into_iter().enumerate() {
            d.win(v, i * 2, 2, name);
        }
        for i in 0..10 {
            d.win(v, 0x28 + i * 2, 2, &format!("e_res2[{i}]"));
        }
        d.win(v, 0x3c, 4, "e_lfanew");

        d.fields[0].meaning = "DOS SIGNATURE".into();
        let base = v.number(0x3c, 4);
        if base < v.data.len()
            && let Some(ptr) = d.fields.iter_mut().find(|f| f.name == "e_lfanew")
        {
            ptr.target = Some(base);
        }
        self.push(d);
        if !pe {
            let header = v.number(8, 2) * 16;
            let pages = v.number(4, 2);
            let rem = v.number(2, 2);
            let end = if pages > 0 && rem <= 512 {
                ((pages - 1) * 512 + if rem == 0 { 512 } else { rem }).min(v.data.len())
            } else {
                v.data.len()
            };
            self.base = 0x10000;
            if let Some(head) = v.span(0, header.min(end)) {
                self.region("Header", Some(head), None, 0);
            }
            if header < end {
                self.region(
                    "Load module",
                    v.span(header, end - header),
                    Some(self.base),
                    0,
                );
            }
            let reloc = v.number(24, 2);
            let count = v.number(6, 2);
            if count != 0
                && reloc >= 28
                && let Some(span) = v.span(reloc, count * 4)
            {
                let mut t = StructurePage::new("Relocations", span, StructureMode::Table);
                t.columns = vec![
                    ("#", -52.),
                    ("Offset", -96.),
                    ("Segment", -96.),
                    ("Address", 0.),
                ];
                for (i, p) in v.array(reloc, 4, count, 4).enumerate() {
                    let off = v.number(p, 2);
                    let seg = v.number(p + 2, 2);
                    t.row(
                        vec![
                            i.to_string(),
                            format!("{off:04x}"),
                            format!("{seg:04x}"),
                            format!("{seg:04x}:{off:04x}"),
                        ],
                        v.span(header + seg * 16 + off, 2),
                    );
                }
                self.push(t);
            }
            if end < v.data.len()
                && let Some(range) = v.span(end, v.data.len() - end)
            {
                self.region("Overlay", Some(range), None, 0);
                self.push(StructurePage::new("Overlay", range, StructureMode::Raw));
            }
            return Ok(());
        }
        let Some(nt) = v.span(base, 4).filter(|_| v.get(base, 4) == Some(0x4550)) else {
            return Err("Missing PE signature.".into());
        };
        let off = (v.number(8, 2) * 16).max(64);
        if base > off {
            self.push(StructurePage::new(
                "DOS stub",
                Extent {
                    at: off,
                    len: base - off,
                },
                StructureMode::Stub,
            ));
        }
        let mut n = StructurePage::new("IMAGE_NT_HEADERS", nt, StructureMode::Fields);
        n.field(v, base, 4, "Signature", "DWORD", "NT SIGNATURE");
        self.push(n);
        let mut h = StructurePage::new(
            "IMAGE_FILE_HEADER",
            v.span(base + 4, 20).ok_or("Truncated COFF file header.")?,
            StructureMode::Fields,
        )
        .child("IMAGE_NT_HEADERS");
        for (off, size, name) in [
            (4, 2, "Machine"),
            (6, 2, "NumberOfSections"),
            (8, 4, "TimeDateStamp"),
            (12, 4, "PointerToSymbolTable"),
            (16, 4, "NumberOfSymbols"),
            (20, 2, "SizeOfOptionalHeader"),
            (22, 2, "Characteristics"),
        ] {
            h.win(v, base + off, size, name);
            let value = v.get(base + off, size).unwrap_or_default();
            let f = h.fields.last_mut().expect("bounded COFF field");
            match name {
                "Machine" => {
                    f.meaning = match value {
                        0x14c => "I386",
                        0x8664 => "AMD64",
                        0x1c0 => "ARM",
                        0x1c4 => "ARMNT",
                        0xaa64 => "ARM64",
                        0x200 => "IA64",
                        0x5032 => "RISCV32",
                        0x5064 => "RISCV64",
                        _ => "",
                    }
                    .into()
                }
                "TimeDateStamp" => f.meaning = advanced::local_timestamp(value),
                "SizeOfOptionalHeader" => f.note = model::size(value),
                "PointerToSymbolTable" => {
                    f.target = usize::try_from(value).ok().filter(|&p| p < v.data.len())
                }
                "Characteristics" => {
                    f.note = [
                        (2, "EXECUTABLE_IMAGE"),
                        (0x20, "LARGE_ADDRESS_AWARE"),
                        (0x100, "32BIT_MACHINE"),
                        (0x2000, "DLL"),
                    ]
                    .into_iter()
                    .filter(|(mask, _)| value & mask != 0)
                    .map(|(_, n)| n)
                    .collect::<Vec<_>>()
                    .join(" | ")
                }
                _ => {}
            }
        }
        self.push(h);
        let opt = base + 24;
        let opt_size = v.number(base + 20, 2);
        let wide = v.get(opt, 2) == Some(0x20b);
        let ptr = if wide { 8 } else { 4 };
        let mut o = StructurePage::new(
            "IMAGE_OPTIONAL_HEADER",
            v.span(opt, opt_size)
                .ok_or("Truncated PE optional header.")?,
            StructureMode::Fields,
        )
        .child("IMAGE_NT_HEADERS");
        let mut at = 0;
        for (size, key) in [
            (2, "Magic"),
            (1, "MajorLinkerVersion"),
            (1, "MinorLinkerVersion"),
            (4, "SizeOfCode"),
            (4, "SizeOfInitializedData"),
            (4, "SizeOfUninitializedData"),
            (4, "AddressOfEntryPoint"),
            (4, "BaseOfCode"),
            (if wide { 0 } else { 4 }, "BaseOfData"),
            (ptr, "ImageBase"),
            (4, "SectionAlignment"),
            (4, "FileAlignment"),
            (2, "MajorOperatingSystemVersion"),
            (2, "MinorOperatingSystemVersion"),
            (2, "MajorImageVersion"),
            (2, "MinorImageVersion"),
            (2, "MajorSubsystemVersion"),
            (2, "MinorSubsystemVersion"),
            (4, "Win32VersionValue"),
            (4, "SizeOfImage"),
            (4, "SizeOfHeaders"),
            (4, "CheckSum"),
            (2, "Subsystem"),
            (2, "DllCharacteristics"),
            (ptr, "SizeOfStackReserve"),
            (ptr, "SizeOfStackCommit"),
            (ptr, "SizeOfHeapReserve"),
            (ptr, "SizeOfHeapCommit"),
            (4, "LoaderFlags"),
            (4, "NumberOfRvaAndSizes"),
        ] {
            if size != 0 && at + size <= opt_size {
                o.win(v, opt + at, size, key);
                let f = o.fields.last_mut().expect("bounded optional field");
                let value = v.get(opt + at, size).unwrap_or_default();
                if key.starts_with("SizeOf") {
                    f.note = model::size(value);
                }
                if key == "Magic" {
                    f.meaning = match value {
                        0x10b => "NT OPTIONAL HDR32 MAGIC",
                        0x20b => "NT OPTIONAL HDR64 MAGIC",
                        0x107 => "ROM OPTIONAL HDR MAGIC",
                        _ => "",
                    }
                    .into();
                } else if key == "Subsystem" {
                    f.meaning = match value {
                        1 => "NATIVE",
                        2 => "WINDOWS GUI",
                        3 => "WINDOWS CUI",
                        7 => "POSIX CUI",
                        9 => "WINDOWS CE GUI",
                        10 => "EFI APPLICATION",
                        14 => "XBOX",
                        _ => "",
                    }
                    .into();
                }
            }
            at += size;
        }

        self.push(o);
        let meta = formats::pe_metadata(v.data).ok_or("Unsupported or incomplete PE layout.")?;
        self.base = meta.image_base;
        let headers = v.number(opt + 60, 4).min(v.data.len());
        let align = v.number(opt + 32, 4);
        let align_up = |x: usize| {
            if align.is_power_of_two() && align <= 0x1000000 {
                x.saturating_add(align - 1) & !(align - 1)
            } else {
                x
            }
        };
        self.region(
            "Header",
            v.span(0, headers),
            Some(self.base),
            align_up(headers),
        );
        // PEWidget::TYPE_IMAGE_DIRECTORY_ENTRIES always has sixteen named
        // slots. Never read an undeclared slot from the following section
        // table. The on-disk descriptor and its pointed-to subdevice are
        // separate spans (especially for SECURITY, which is not an RVA).
        let slots = if at <= opt_size {
            v.number(opt + at - 4, 4).min((opt_size - at) / 8).min(16)
        } else {
            0
        };
        if at <= opt_size {
            let mut list = StructurePage::new(
                "IMAGE_DIRECTORY_ENTRIES",
                Extent {
                    at: opt + at,
                    len: slots * 8,
                },
                StructureMode::Directories,
            )
            .child("IMAGE_OPTIONAL_HEADER");
            list.columns = vec![
                ("", 33.),
                ("", 132.),
                ("Address", 88.),
                ("Size", 88.),
                ("", 88.),
                ("", 30.),
            ];
            let names = [
                "EXPORT",
                "IMPORT",
                "RESOURCE",
                "EXCEPTION",
                "SECURITY",
                "BASERELOC",
                "DEBUG",
                "ARCHITECTURE",
                "GLOBALPTR",
                "TLS",
                "LOAD_CONFIG",
                "BOUND_IMPORT",
                "IAT",
                "DELAY_IMPORT",
                "COM_DESCRIPTOR",
                "RESERVED",
            ];
            for (index, name) in names.into_iter().enumerate() {
                let (address, size) = if index < slots {
                    let p = list.span.at + index * 8;
                    (v.number(p, 4), v.number(p + 4, 4))
                } else {
                    (0, 0)
                };
                let target = meta
                    .directories
                    .iter()
                    .find(|row| row.index == index && index < slots)
                    .and_then(|rec| rec.offset)
                    .and_then(|off| v.span(off, size));
                let note = if address == 0 {
                    String::new()
                } else {
                    meta.section_headers
                        .iter()
                        .enumerate()
                        .rev()
                        .find_map(|(j, s)| {
                            let (start, width) = if index == 4 {
                                (s.raw_offset as usize, s.raw_size as usize)
                            } else {
                                (
                                    s.rva as usize,
                                    align_up(s.virtual_size.max(s.raw_size) as usize),
                                )
                            };
                            (address.checked_sub(start)? < width)
                                .then(|| format!("Section ({}) [\"{}\"]", j + 1, s.name))
                        })
                        .unwrap_or_else(|| {
                            if address < headers {
                                "Header".into()
                            } else if index == 4
                                && meta.overlay.as_ref().is_some_and(|overlay| {
                                    address
                                        .checked_sub(overlay.offset)
                                        .is_some_and(|delta| delta < overlay.size)
                                })
                            {
                                "Overlay".into()
                            } else {
                                String::new()
                            }
                        })
                };
                list.row(
                    vec![
                        index.to_string(),
                        name.into(),
                        format!("{address:08x}"),
                        format!("{size:08x}"),
                        model::size(size as u64),
                        note,
                    ],
                    target,
                );
            }
            self.push(list);
        }
        let count = v.number(base + 6, 2);
        self.limited |= count > INSPECT_ROWS || meta.limits_reached;
        let table = opt + opt_size;
        if count > 0 {
            let mut list = StructurePage::new("Sections", Extent::default(), StructureMode::Table);
            list.columns = vec![
                ("#", -120.),
                ("Name", 120.),
                ("VirtualSize", -120.),
                ("VirtualAddress", -121.),
                ("SizeOfRawData", -120.),
                ("PointerToRawData", -137.),
                ("PointerToRelocations", -169.),
                ("PointerToLinenumbers", -169.),
                ("NumberOfRelocations", -161.),
                ("NumberOfLinenumbers", -161.),
                ("Characteristics", -129.),
            ];
            let mut info =
                StructurePage::new("Section headers", Extent::default(), StructureMode::Info)
                    .child("Sections");
            info.title = "Info".into();
            info.columns = vec![
                ("#", -100.),
                ("Name", 100.),
                ("Relative address", -100.),
                ("Virtual size", -100.),
                ("File offset", -100.),
                ("Size", -100.),
                ("Flags", 100.),
                ("Info", 0.),
            ];
            info.row(
                vec![
                    "".into(),
                    "".into(),
                    "00000000".into(),
                    format!("{:08x}", align_up(headers)),
                    "00000000".into(),
                    format!("{headers:08x}"),
                    "".into(),
                    "Header".into(),
                ],
                v.span(0, headers),
            );
            let mut markers = PeMarkers::new(v, v.number(opt + 16, 4), opt + at, slots);
            markers.append_in(&mut info, v, 0, align_up(headers), v.span(0, headers));
            for (i, p) in v.array(table, 40, count, 40).enumerate() {
                let name = v.string(p, 8);
                let mut cols = vec![i.to_string(), name.clone()];
                for (offset, n) in [
                    (8, 4),
                    (12, 4),
                    (16, 4),
                    (20, 4),
                    (24, 4),
                    (28, 4),
                    (32, 2),
                    (34, 2),
                    (36, 4),
                ] {
                    cols.push(format!(
                        "{:0width$x}",
                        v.number(p + offset, n),
                        width = n * 2
                    ));
                }
                let virtual_len = v.number(p + 8, 4);
                let rva = v.number(p + 12, 4);
                let len = v.number(p + 16, 4);
                let raw = v.number(p + 20, 4);
                let flags = v.number(p + 36, 4);
                let span = v.span(raw, len).filter(|s| s.at != 0 && s.len != 0);
                let rights = [(0x40000000, "R"), (0x80000000, "W"), (0x20000000, "E")]
                    .into_iter()
                    .filter(|(mask, _)| flags & mask != 0)
                    .map(|(_, n)| n)
                    .collect::<String>();
                let label = pe_section_description(&name);
                info.row(
                    vec![
                        i.to_string(),
                        name.clone(),
                        cols[3].clone(),
                        cols[2].clone(),
                        cols[5].clone(),
                        cols[4].clone(),
                        rights,
                        label,
                    ],
                    span,
                );
                self.region(
                    &format!("Section ({}) [\"{name}\"]", i + 1),
                    span,
                    self.base.checked_add(rva as u64),
                    align_up(virtual_len.max(len)),
                );
                markers.append_in(&mut info, v, rva, align_up(virtual_len.max(len)), span);
                list.row(cols, span);
            }
            if let Some(s) = meta
                .overlay
                .and_then(|o| v.span(o.offset, o.size))
                .filter(|s| s.len > 0)
            {
                info.row(
                    vec![
                        String::new(),
                        String::new(),
                        String::new(),
                        String::new(),
                        format!("{:08x}", s.at),
                        format!("{:08x}", s.len),
                        String::new(),
                        "Overlay".into(),
                    ],
                    Some(s),
                );
            }
            list.span = list.rows.first().and_then(Extent::of).unwrap_or_default();
            self.push(list);
            self.push(info);
        }
        if let Some(p) = self
            .pages
            .iter_mut()
            .find(|p| p.route == Dialog::Metadata("IMAGE_OPTIONAL_HEADER"))
        {
            for f in &mut p.fields {
                if matches!(
                    f.name.as_str(),
                    "AddressOfEntryPoint" | "BaseOfCode" | "BaseOfData"
                ) {
                    let rva = v.number(f.offset, f.size);
                    f.target = self.regions.iter().find_map(|r| {
                        let addr = self.base.checked_add(rva as u64)?;
                        let delta = usize::try_from(addr.checked_sub(r.address?)?).ok()?;
                        (delta < r.len)
                            .then(|| r.file?.checked_add(delta))
                            .flatten()
                    });
                }
            }
        }
        self.pe_directories(v, &meta);
        Ok(())
    }

    fn pe_directories(&mut self, v: InspectorBytes<'_>, meta: &formats::PeMetadata) {
        let mut import_index = self.pages.len();
        for d in &meta.directories {
            if d.index == 1 || d.size == 0 {
                continue;
            }
            let Some(span) = d.offset.and_then(|p| v.span(p, d.size as usize)) else {
                continue;
            };
            let key = match d.index {
                0 => "Export",
                2 => "Resources",
                3 => "Exception",
                4 => "Security",
                5 => "Base relocations",
                6 => "Debug",
                7 => "Architecture",
                8 => "Global pointer",
                9 => "TLS",
                10 => "Load configuration",
                11 => "Bound import",
                12 => "IAT",
                13 => "Delay import",
                14 => ".NET",
                _ => continue,
            };
            let mut page = StructurePage::new(key, span, StructureMode::Raw);
            match d.index {
                0 if !meta.exports.is_empty() => {
                    page.mode = StructureMode::Table;
                    page.columns = vec![
                        ("Ordinal", -90.),
                        ("RVA", -108.),
                        ("Name", 300.),
                        ("Forwarder", 0.),
                    ];
                    for e in meta.exports.iter().take(INSPECT_ROWS) {
                        let point = self
                            .translate(e.rva as u64, 2, v.data.len())
                            .and_then(|at| v.span(at, 1));
                        page.row(
                            vec![
                                e.ordinal.to_string(),
                                format!("{:08x}", e.rva),
                                e.name.clone().unwrap_or_default(),
                                e.forwarder.clone().unwrap_or_default(),
                            ],
                            point,
                        );
                    }
                    self.limited |= meta.exports.len() > INSPECT_ROWS;
                }
                13 if !meta.imports.is_empty() => {
                    page.mode = StructureMode::Table;
                    page.columns = vec![
                        ("Library", 180.),
                        ("Hint", -100.),
                        ("Ordinal", -100.),
                        ("Name", 0.),
                    ];
                    for lib in meta.imports.iter().filter(|s| s.delayed == (d.index == 13)) {
                        if lib.symbols.is_empty() {
                            page.row(
                                vec![lib.library.clone(), "".into(), "".into(), "".into()],
                                None,
                            );
                        }
                        for sym in &lib.symbols {
                            if page.rows.len() == INSPECT_ROWS {
                                self.limited = true;
                                break;
                            }
                            page.row(
                                vec![
                                    lib.library.clone(),
                                    sym.hint.map(|n| format!("{n:04x}")).unwrap_or_default(),
                                    sym.ordinal.map(|n| n.to_string()).unwrap_or_default(),
                                    sym.name.clone().unwrap_or_default(),
                                ],
                                None,
                            );
                        }
                    }
                }
                6 => {
                    // PEProcessData::TYPE_DEBUG uses the full IMAGE_DEBUG_DIRECTORY,
                    // not the CLI's debug-symbol summary. Keep pointers and RVA
                    // distinct: the former indexes the file, the latter labels
                    // the payload in the embedded Strings viewer.
                    page.mode = StructureMode::Table;
                    page.columns = vec![("#", -120.)];
                    for (label, _, _) in pe_import_aux::DEBUG_FIELDS {
                        let width = ((label.len() * 8 + 9) as f32).max(120.);
                        page.columns.push((label, -width));
                    }
                    // Formats 1dd7191d: stop at the first unbacked pointer.
                    // Never read a partial physical header or a truncated payload.
                    let count = span.len.div_ceil(28);
                    self.limited |= count > INSPECT_ROWS;
                    for (index, record) in v.array(span.at, 28, count, 28).enumerate() {
                        let raw = v.number(record + 24, 4);
                        if raw == 0 || raw >= v.data.len() {
                            break;
                        }
                        let size = v.number(record + 16, 4);
                        let mut cells = vec![index.to_string()];
                        for (_, off, n) in pe_import_aux::DEBUG_FIELDS {
                            cells.push(format!(
                                "{:0width$x}",
                                v.number(record + off, n),
                                width = n * 2
                            ));
                        }
                        page.row(cells, v.span(raw, size));
                    }
                }
                9 => {
                    page.mode = StructureMode::Fields;
                    let width = if v.get(v.number(60, 4) + 24, 2) == Some(0x20b) {
                        8
                    } else {
                        4
                    };
                    for (i, name) in [
                        "StartAddressOfRawData",
                        "EndAddressOfRawData",
                        "AddressOfIndex",
                        "AddressOfCallBacks",
                    ]
                    .iter()
                    .enumerate()
                    {
                        page.win(v, span.at + i * width, width, name);
                    }
                    page.win(v, span.at + 4 * width, 4, "SizeOfZeroFill");
                    page.win(v, span.at + 4 * width + 4, 4, "Characteristics");
                }
                14 => {
                    page.mode = StructureMode::Fields;
                    for (off, n, name) in [
                        (0, 4, "cb"),
                        (4, 2, "MajorRuntimeVersion"),
                        (6, 2, "MinorRuntimeVersion"),
                        (8, 4, "MetaData.VirtualAddress"),
                        (12, 4, "MetaData.Size"),
                        (16, 4, "Flags"),
                        (20, 4, "EntryPointToken"),
                    ] {
                        page.win(v, span.at + off, n, name);
                    }
                }
                _ => {}
            }
            self.push(page);
            if d.index == 0 {
                import_index = self.pages.len();
            }
            if d.index == 14
                && let Some(clr) = &meta.clr
                && !clr.streams.is_empty()
            {
                let mut streams =
                    StructurePage::new("Streams", span, StructureMode::Table).child(".NET");
                streams.columns = vec![
                    ("#", -60.),
                    ("Offset", -112.),
                    ("Size", -112.),
                    ("Name", 0.),
                ];
                for (i, row) in clr.streams.iter().enumerate() {
                    streams.row(
                        vec![
                            i.to_string(),
                            format!("{:08x}", row.offset),
                            format!("{:08x}", row.size),
                            row.name.clone(),
                        ],
                        v.span(row.offset, row.size),
                    );
                }
                self.push(streams);
            }
        }
        // TYPE_IMPORT is present by RVA even when its size or
        // NumberOfRvaAndSizes is zero. Its own parser owns descriptor rows;
        // never flatten or duplicate the delay-import records here.
        if pe_import_model::Imports::present(v.data) {
            self.pages.insert(
                import_index,
                StructurePage::new("Import", Extent::default(), StructureMode::Raw),
            );
        }
        if let Some(overlay) = meta
            .overlay
            .and_then(|s| v.span(s.offset, s.size))
            .filter(|s| s.len > 0)
        {
            self.region("Overlay", Some(overlay), None, 0);
            self.push(StructurePage::new("Overlay", overlay, StructureMode::Raw));
        }
    }
}
