//! FormatWidgets counts and addresses extracted once from the same immutable
//! bytes used for scanning. No per-frame I/O and no allocation by input count.
#[derive(Default, Debug)]
pub struct Ribbon {
    pub programs: u16,
    pub commands: u16,
    pub segments: u16,
    pub sections: u16,
    pub libraries: u16,
    pub pe_import_present: bool,
    pub base: Option<u64>,
    pub entry: Option<u64>,
    pub overlay: Option<u64>,
}

struct Header<'a> {
    bytes: &'a [u8],
    be: bool,
}
impl Header<'_> {
    fn u16(&self, n: usize) -> Option<u16> {
        let v = self.bytes.get(n..)?.get(..2)?.try_into().ok()?;
        Some(if self.be {
            u16::from_be_bytes(v)
        } else {
            u16::from_le_bytes(v)
        })
    }
    fn u32(&self, n: usize) -> Option<u32> {
        let v = self.bytes.get(n..)?.get(..4)?.try_into().ok()?;
        Some(if self.be {
            u32::from_be_bytes(v)
        } else {
            u32::from_le_bytes(v)
        })
    }
    fn word(&self, n: usize, wide: bool) -> Option<u64> {
        if !wide {
            return self.u32(n).map(u64::from);
        }
        let v = self.bytes.get(n..)?.get(..8)?.try_into().ok()?;
        Some(if self.be {
            u64::from_be_bytes(v)
        } else {
            u64::from_le_bytes(v)
        })
    }
}
impl Ribbon {
    pub fn from_bytes(format: &str, data: &[u8]) -> Self {
        match format {
            "PE" => Self {
                pe_import_present: crate::app::pe_import_present(data),
                ..Self::default()
            },
            "ELF" if data.starts_with(b"\x7fELF") => Self::elf(data),
            "MACH" => Self::mach(data),
            "MSDOS" if data.starts_with(b"MZ") => {
                let h = Header {
                    bytes: data,
                    be: false,
                };
                let pages = u64::from(h.u16(4).unwrap_or_default());
                let last = u64::from(h.u16(2).unwrap_or_default());
                let end = pages.saturating_sub(1) * 512 + if last == 0 { 512 } else { last };
                Self {
                    overlay: (pages > 0 && last <= 511 && end >= 28 && end < data.len() as u64)
                        .then_some(end),
                    ..Default::default()
                }
            }
            _ => Self::default(),
        }
    }

    fn elf(data: &[u8]) -> Self {
        let wide = data.get(4) == Some(&2);
        let h = Header {
            bytes: data,
            be: data.get(5) == Some(&2),
        };
        let programs = h.u16(if wide { 56 } else { 44 }).unwrap_or(0);
        let sections = h.u16(if wide { 60 } else { 48 }).unwrap_or(0);
        let entry = h.word(24, wide);
        let mut base = None;
        let size = usize::from(h.u16(if wide { 54 } else { 42 }).unwrap_or(0));
        if size >= if wide { 56 } else { 32 }
            && let Some(start) = h
                .word(if wide { 32 } else { 28 }, wide)
                .and_then(|n| usize::try_from(n).ok())
            && let Some(table) = data.get(start..)
        {
            for rec in table
                .chunks_exact(size)
                .take(usize::from(programs).min(8192))
            {
                let p = Header {
                    bytes: rec,
                    be: h.be,
                };
                if p.u32(0) == Some(1)
                    && let Some(addr) = p.word(if wide { 16 } else { 8 }, wide)
                {
                    base = Some(base.map_or(addr, |v: u64| v.min(addr)));
                }
            }
        }
        Self {
            programs,
            sections,
            entry,
            base: Some(base.unwrap_or(0)),
            ..Default::default()
        }
    }

    fn mach(data: &[u8]) -> Self {
        let mut out = Self::default();
        let Some(magic) = data.get(..4) else {
            return out;
        };
        let (wide, be) = match magic {
            [0xcf, 0xfa, 0xed, 0xfe] => (true, false),
            [0xfe, 0xed, 0xfa, 0xcf] => (true, true),
            [0xce, 0xfa, 0xed, 0xfe] => (false, false),
            [0xfe, 0xed, 0xfa, 0xce] => (false, true),
            _ => return out,
        };
        let h = Header { bytes: data, be };
        let count = h.u32(16).unwrap_or(0).min(8192);
        let length = h.u32(20).unwrap_or(0) as usize;
        let mut rest = data.get(if wide { 32.. } else { 28.. }).unwrap_or_default();
        rest = &rest[..length.min(rest.len())];
        for _ in 0..count {
            let cmd = Header { bytes: rest, be };
            let Some(size) = cmd.u32(4).map(|size| size as usize) else {
                break;
            };
            if size < 8 || size > rest.len() {
                break;
            }
            let record = Header {
                bytes: &rest[..size],
                be,
            };
            out.commands += 1;
            match record.u32(0).unwrap_or_default() & 0x7fff_ffff {
                id @ (1 | 0x19) => {
                    let is64 = id == 0x19;
                    let head = if is64 { 72 } else { 56 };
                    if size >= head {
                        if out.segments == 0 {
                            // XMACH::getBaseAddress uses the first segment's
                            // virtual size when its flags are clear.
                            out.base = Some(if record.u32(head - 4) == Some(0) {
                                record.word(if is64 { 32 } else { 28 }, is64).unwrap_or(0)
                            } else {
                                0
                            });
                        }
                        out.segments += 1;
                        let declared = record.u32(head - 8).unwrap_or(0) as usize;
                        let available = (size - head) / if is64 { 80 } else { 68 };
                        out.sections = out
                            .sections
                            .saturating_add(declared.min(available).min(u16::MAX as usize) as u16);
                    }
                }
                12 | 13 | 24 | 31 | 35 if size >= 24 => out.libraries += 1,
                _ => {}
            }
            rest = &rest[size..];
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn elf_endianness_width_and_truncation() {
        let mut file = [0u8; 64];
        file[..6].copy_from_slice(b"\x7fELF\x02\x02");
        file[24..32].copy_from_slice(&0x0102_0304_0506_0708_u64.to_be_bytes());
        file[56..58].copy_from_slice(&7_u16.to_be_bytes());
        file[60..62].copy_from_slice(&11_u16.to_be_bytes());
        let parsed = Ribbon::from_bytes("ELF", &file);
        assert_eq!(
            (parsed.programs, parsed.sections, parsed.entry),
            (7, 11, Some(0x0102_0304_0506_0708))
        );
        for i in 0..file.len() {
            let _ = Ribbon::from_bytes("ELF", &file[..i]);
        }
    }
    #[test]
    fn mach_sizes_do_not_cross_the_command_area() {
        let mut data = [0u8; 104];
        data[..4].copy_from_slice(&0xfeedfacf_u32.to_le_bytes());
        data[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        data[20..24].copy_from_slice(&72_u32.to_le_bytes());
        data[32..36].copy_from_slice(&0x19_u32.to_le_bytes());
        data[36..40].copy_from_slice(&72_u32.to_le_bytes());
        data[64..72].copy_from_slice(&0x1000_u64.to_le_bytes());
        data[96..100].copy_from_slice(&u32::MAX.to_le_bytes());
        let parsed = Ribbon::from_bytes("MACH", &data);
        assert_eq!(
            (
                parsed.base,
                parsed.commands,
                parsed.segments,
                parsed.sections
            ),
            (Some(4096), 1, 1, 0)
        );
        for n in 0..data.len() {
            assert_eq!(Ribbon::from_bytes("MACH", &data[..n]).segments, 0);
        }
    }
}
