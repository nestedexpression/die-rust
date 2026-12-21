//! Mach-O and universal images. Layout follows Apple's mach-o/{loader,fat}.h.
use super::{FileInfo, Libraries, MAX_SECTIONS, View};

fn architecture(cpu: u32) -> Option<String> {
    Some(
        match cpu {
            6 => "M68K",
            7 => "x86",
            0x01000007 => "x86-64",
            8 => "MIPS",
            11 => "HPPA",
            12 => "ARM",
            0x0100000c => "ARM64",
            0x0200000c => "ARM64_32",
            14 => "SPARC",
            18 => "PowerPC",
            0x01000012 => "PowerPC64",
            _ => return None,
        }
        .into(),
    )
}

pub(super) fn fat(mut v: View<'_>) -> FileInfo {
    v.be = v.bytes[0] == 0xca;
    let wide = v.u32(0) == Some(0xcafebabf);
    let count = v.u32(4).unwrap_or_default() as usize;
    let stride = if wide { 32 } else { 20 };
    // Java .class files and universal binaries share CAFEBABE. A real fat
    // table must fit, and its slice ranges must follow the table in the file.
    let bound = 8usize.saturating_add(count.saturating_mul(stride));
    let mut info = FileInfo::new("MACHOFAT");
    if count > 0 && count <= MAX_SECTIONS && bound <= v.len() {
        let mut archs = std::collections::BTreeSet::new();
        for row in v.at(8).unwrap().rows(stride, count) {
            let code = row.u32(0).unwrap();
            let offset = row.word(8, wide).unwrap();
            let size = row.word(if wide { 16 } else { 12 }, wide).unwrap();
            if offset < bound as u64 || size == 0 || v.block(offset, size).is_none() {
                info.sections.clear();
                break;
            }
            let name = architecture(code).unwrap_or_else(|| format!("CPU {code:#x}"));
            archs.insert(name.clone());
            info.section(v.bytes, name, offset, size, 0);
        }
        if info.sections.len() == count {
            info.architecture = Some(archs.into_iter().collect::<Vec<_>>().join(", "));
            return info;
        }
    }
    if v.be && !wide && v.len()>=24 && v.u16(6).is_some_and(|n| n > 10) {
        let mut class = FileInfo::new("JavaClass");
        class.architecture = Some("JVM".into());
        return class;
    }
    FileInfo::new("Binary")
}

pub(super) fn read(mut v: View<'_>) -> FileInfo {
    v.be = v.bytes[0] == 0xfe;
    let wide = v.u32(0) == Some(0xfeedfacf);
    // The upstream parser requires more than a naked Mach header; route a
    // header-only object to generic Binary rules rather than inventing a layout.
    if v.len() <= (if wide { 32 } else { 28 }) || v.u32(16) == Some(0) || v.u32(20) == Some(0) {
        return FileInfo::new("Binary");
    }
    let mut info = FileInfo::new("MACH");
    info.bitness = Some(if wide { 64 } else { 32 });
    let cpu = v.u32(4).unwrap_or_default();
    info.architecture = architecture(cpu);
    let mut libs = Libraries::default();
    let mut segments = Vec::new();
    let mut main = None;
    let mut pc = None;
    let Some(mut commands) = v.at(if wide { 32 } else { 28 }) else {
        return info;
    };
    let ncmds = v.u32(16).unwrap_or_default() as usize;
    let size = v.u32(20).unwrap_or_default() as usize;
    commands = commands.get(0, commands.len().min(size)).unwrap();
    for _ in 0..ncmds.min(65536) {
        let Some(len) = commands.u32(4).map(|n| n as usize).filter(|&n| n >= 8) else {
            break;
        };
        let Some(cmd) = commands.get(0, len) else {
            break;
        };
        commands = commands.at(len).unwrap();
        let kind = cmd.u32(0).unwrap() & 0x7fff_ffff;
        match kind {
            1 | 0x19 => {
                let w64 = kind == 0x19;
                let width = if w64 { 8 } else { 4 };
                let base = if w64 { 72 } else { 56 };
                let Some(rows) = cmd.at(base) else { continue };
                let address = cmd.word(24, w64).unwrap();
                let file = cmd.word(24 + 2 * width, w64).unwrap();
                let len = cmd.word(24 + 3 * width, w64).unwrap();
                if file < v.len() as u64 && len > 0 && segments.len() < MAX_SECTIONS {
                    segments.push((
                        file,
                        address,
                        len.min(v.len() as u64 - file),
                        cmd.fixed(8, 16),
                    ));
                }
                let count = cmd.u32(base - 8).unwrap() as usize;
                for row in rows.rows(
                    if w64 { 80 } else { 68 },
                    count.min(MAX_SECTIONS - info.sections.len()),
                ) {
                    let name = row.fixed(0, 16);
                    let addr = row.word(32, w64).unwrap();
                    let off = u64::from(row.u32(32 + 2 * width).unwrap());
                    let kind = row.u32(48 + 2 * width).unwrap() & 0xff;
                    let size = match kind {
                        1 | 0x0c | 0x12 => 0, // zerofill, large zerofill, thread-local zerofill
                        _ => row.word(32 + width, w64).unwrap(),
                    };
                    info.section(v.bytes, name, off, size, addr);
                }
            }
            0xc | 0x18 | 0x1f | 0x20 | 0x23 => {
                if let Some(offset) = cmd.u32(8).filter(|&n| n >= 24) {
                    libs.push(cmd.string(offset as usize), false);
                }
            }
            0x28 => main = cmd.u64(8),
            4 | 5 => {
                // Older binaries describe the initial program counter using
                // a machine-specific thread state rather than LC_MAIN.
                pc = match (cpu, cmd.u32(8)) {
                    (7, Some(1)) => cmd.word(16 + 10 * 4, false),
                    (0x01000007, Some(4)) => cmd.u64(16 + 16 * 8),
                    (12, Some(1)) => cmd.word(16 + 15 * 4, false),
                    (0x0100000c, Some(6)) => cmd.u64(16 + 32 * 8),
                    _ => None,
                }
                .or(pc);
            }
            _ => {}
        }
    }
    if info.sections.is_empty() {
        for (off, addr, size, name) in &segments {
            info.section(v.bytes, name.clone(), *off, *size, *addr);
        }
    }
    if let Some(offset) = main.filter(|&o| o < v.len() as u64) {
        info.entry_offset = Some(offset as usize);
        info.entry_address = segments
            .iter()
            .find_map(|&(file, addr, len, _)| {
                let delta = offset.checked_sub(file)?;
                if delta < len {
                    addr.checked_add(delta)
                } else {
                    None
                }
            })
            .or_else(|| info.offset_to_address(offset as usize));
    } else if let Some(addr) = pc {
        info.entry_address = Some(addr);
        info.entry_offset = segments
            .iter()
            .find_map(|&(file, start, len, _)| {
                let delta = addr.checked_sub(start)?;
                if delta < len {
                    Some((file + delta) as usize)
                } else {
                    None
                }
            })
            .or_else(|| info.address_to_offset(addr));
    }
    info.imports = libs.names;
    info
}
