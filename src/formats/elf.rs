//! System V ELF: https://gabi.xinuos.com/elf/
use super::{FileInfo, Libraries, MAX_LIBS, MAX_SECTIONS, View};

fn architecture(machine: u16, wide: bool) -> Option<String> {
    Some(
        match machine {
            2 => "SPARC",
            3 => "x86",
            4 => "M68K",
            5 => "M88K",
            8 | 10 => "MIPS",
            15 => "PA-RISC",
            18 => "SPARC32PLUS",
            20 => "PowerPC",
            21 => "PowerPC64",
            22 => "S390",
            40 => "ARM",
            42 => "SuperH",
            43 => "SPARC64",
            50 => "IA-64",
            62 => "x86-64",
            83 => "AVR",
            92 => "OpenRISC",
            94 => "Xtensa",
            105 => "MSP430",
            113 => "Nios II",
            164 => "Hexagon",
            183 => "ARM64",
            189 => "MicroBlaze",
            190 => "CUDA",
            224 => "AMD GPU",
            243 => {
                if wide {
                    "RISC-V64"
                } else {
                    "RISC-V32"
                }
            }
            247 => "BPF",
            258 => {
                if wide {
                    "LoongArch64"
                } else {
                    "LoongArch32"
                }
            }
            0x9026 => "Alpha",
            _ => return None,
        }
        .into(),
    )
}

pub(super) fn read(mut v: View<'_>) -> FileInfo {
    let mut info = FileInfo::new("ELF");
    let wide = match v.bytes.get(4) {
        Some(1) => false,
        Some(2) => true,
        _ => return info,
    };
    info.bitness = Some(if wide { 64 } else { 32 });
    v.be = match v.bytes.get(5) {
        Some(1) => false,
        Some(2) => true,
        _ => return info,
    };
    let machine = v.u16(18).unwrap_or_default();
    info.architecture = architecture(machine, wide);
    let Some(h) = v.get(0, if wide { 64 } else { 52 }) else {
        return info;
    };
    let word = if wide { 8 } else { 4 };
    let ep = h.word(24, wide).unwrap();
    info.entry_address = (ep != 0).then_some(ep);
    let code = if machine == 40 { ep & !1 } else { ep };
    let phoff = h.word(24 + word, wide).unwrap();
    let shoff = h.word(24 + word * 2, wide).unwrap();
    let sizes = if wide { 54 } else { 42 };
    let phstep = usize::from(h.u16(sizes).unwrap());
    let mut phnum = usize::from(h.u16(sizes + 2).unwrap());
    let shstep = usize::from(h.u16(sizes + 4).unwrap());
    let mut shnum = usize::from(h.u16(sizes + 6).unwrap());
    let mut names_idx = usize::from(h.u16(sizes + 8).unwrap());
    let section_at = |index: usize| {
        if shoff == 0 || shstep < if wide { 64 } else { 40 } {
            return None;
        }
        let offset = usize::try_from(shoff)
            .ok()?
            .checked_add(index.checked_mul(shstep)?)?;
        v.get(offset, shstep)
    };
    if let Some(first) = section_at(0) {
        // Extended section/program counts reside in the null section header.
        if shnum == 0 {
            shnum = usize::try_from(first.word(8 + 3 * word, wide).unwrap()).unwrap_or_default();
        }
        if names_idx == 0xffff {
            names_idx = first.u32(8 + 4 * word).unwrap() as usize;
        }
        if phnum == 0xffff {
            phnum = first.u32(12 + 4 * word).unwrap() as usize;
        }
    }

    let mut segments: Vec<(u64, u64, u64)> = Vec::new();
    let mut dynamic = None;
    if phoff != 0
        && phstep >= (if wide { 56 } else { 32 })
        && let Some(table) = usize::try_from(phoff).ok().and_then(|off| v.at(off))
    {
        for ph in table.rows(phstep, phnum.min(MAX_SECTIONS)) {
            let offset = ph.word(word, wide).unwrap();
            let address = ph.word(2 * word, wide).unwrap();
            let size = ph.word(4 * word, wide).unwrap();
            match ph.u32(0) {
                Some(1) if offset < v.len() as u64 => {
                    segments.push((offset, address, size.min(v.len() as u64 - offset)));
                }
                Some(2) if dynamic.is_none() => dynamic = v.block(offset, size),
                _ => {}
            }
        }
    }
    let map = |va: u64| -> Option<(usize, usize)> {
        segments.iter().find_map(|&(offset, address, size)| {
            let delta = va.checked_sub(address)?;
            if delta < size {
                Some(((offset + delta) as usize, (size - delta) as usize))
            } else {
                None
            }
        })
    };
    if ep != 0 {
        info.entry_offset = map(code).map(|p| p.0);
    }
    let shdata = |index: usize| {
        if index == 0 || index >= shnum {
            return None;
        }
        let row = section_at(index)?;
        v.block(row.word(8 + 2 * word, wide)?, row.word(8 + 3 * word, wide)?)
    };
    let names = shdata(names_idx);
    let mut dynstr = None;
    for index in 0..shnum.min(MAX_SECTIONS) {
        let Some(row) = section_at(index) else { break };
        let kind = row.u32(4).unwrap();
        let name = names
            .and_then(|table| table.string(row.u32(0)? as usize))
            .unwrap_or_default();
        let address = row.word(8 + word, wide).unwrap();
        let offset = row.word(8 + 2 * word, wide).unwrap();
        let size = match kind {
            0 | 8 => 0,
            _ => row.word(8 + 3 * word, wide).unwrap(),
        };
        info.section(v.bytes, name, offset, size, address);
        if kind == 6 && dynstr.is_none() {
            if dynamic.is_none() {
                dynamic = shdata(index);
            }
            dynstr = shdata(row.u32(8 + 4 * word).unwrap() as usize);
        }
        if ep != 0 && info.entry_offset.is_none() && row.word(8, wide).unwrap() & 2 != 0 {
            let s = &info.sections[index];
            if let Some(delta) = code.checked_sub(address).filter(|&n| n < s.size as u64) {
                info.entry_offset = Some(s.offset + delta as usize);
            }
        }
    }
    if info.sections.is_empty() {
        for (i, &(offset, address, size)) in segments.iter().enumerate() {
            info.section(v.bytes, format!("LOAD{i}"), offset, size, address);
        }
    }

    // Stripped images may have no section table. Resolve DT_STRTAB through
    // the PT_LOAD mappings, and never read beyond the containing segment.
    if let Some(table) = dynamic {
        let mut va = None;
        let mut limit = None;
        let mut needed = Vec::new();
        for row in table.rows(2 * word, MAX_LIBS * 4) {
            let val = row.word(word, wide).unwrap();
            match row.word(0, wide).unwrap() {
                0 => break,
                1 if needed.len() < MAX_LIBS => needed.push(val),
                5 => va = Some(val),
                10 => limit = usize::try_from(val).ok(),
                _ => {}
            }
        }
        let strings = va
            .and_then(map)
            .and_then(|(pos, available)| v.get(pos, limit.unwrap_or(available).min(available)))
            .or(dynstr);
        let mut libs = Libraries::default();
        if let Some(strings) = strings {
            for off in needed {
                libs.push(
                    usize::try_from(off).ok().and_then(|p| strings.string(p)),
                    false,
                );
            }
        }
        info.imports = libs.names;
    }
    info
}
