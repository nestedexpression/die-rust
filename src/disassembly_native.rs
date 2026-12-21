//! Bounded static disassembly for desktop views. Neither the decoder nor its
//! callers execute the bytes. The compatibility CLI retains its old decoder.
use super::Instruction;
use capstone::prelude::*;
use capstone::{
    Endian,
    arch::{
        arm, arm64, evm, m68k, m680x, mips, mos65xx, ppc, riscv, sparc, sysz, tms320c64x, x86,
        xcore,
    },
};
use std::fmt::Write as _;

const MAX_ROWS: usize = 2048;

fn decoder(mode: &str, syntax: &str) -> Result<Option<Capstone>, String> {
    let n: String = mode
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let big = n.ends_with("be")
        || n.contains("bigendian")
        || matches!(
            n.as_str(),
            "m68k" | "68000" | "sparc" | "sparc64" | "systemz" | "s390x"
        );
    let endian = if big { Endian::Big } else { Endian::Little };
    let normalized = n
        .strip_suffix("bigendian")
        .or_else(|| n.strip_suffix("littleendian"))
        .or_else(|| n.strip_suffix("be"))
        .or_else(|| n.strip_suffix("le"))
        .unwrap_or(&n);
    let b = Capstone::new();
    let bits = match normalized {
        "8086" | "i8086" | "x8616" | "16bit" | "x1616bit" => Some(x86::ArchMode::Mode16),
        "386" | "i386" | "i486" | "i586" | "i686" | "x86" | "x8632" | "x8632bit" | "32bit" => {
            Some(x86::ArchMode::Mode32)
        }
        "x8664" | "x8664bit" | "amd64" | "intel64" | "x64" | "64bit" => Some(x86::ArchMode::Mode64),
        _ => None,
    };
    if let Some(bits) = bits {
        let cs = b
            .x86()
            .mode(bits)
            .syntax(match syntax {
                "AT&T" | "Att" | "att" => x86::ArchSyntax::Att,
                "MASM" => x86::ArchSyntax::Masm,
                _ => x86::ArchSyntax::Intel,
            })
            .build();
        return cs.map(Some).map_err(|e| e.to_string());
    }
    let built = match normalized {
        "binary" | "data" | "raw" => return Ok(None),
        "arm" | "arm32" | "armv7" | "armv7a" | "a32" => {
            b.arm().mode(arm::ArchMode::Arm).endian(endian).build()
        }
        "thumb" | "armthumb" | "thumb2" | "t32" => {
            b.arm().mode(arm::ArchMode::Thumb).endian(endian).build()
        }
        "cortexm" => b
            .arm()
            .mode(arm::ArchMode::Thumb)
            .extra_mode([arm::ArchExtraMode::MClass].into_iter())
            .endian(endian)
            .build(),
        "arm64" | "aarch64" | "armv8" | "a64" => {
            b.arm64().mode(arm64::ArchMode::Arm).endian(endian).build()
        }
        "mips" | "mips32" => b.mips().mode(mips::ArchMode::Mips32).endian(endian).build(),
        "mips64" => b.mips().mode(mips::ArchMode::Mips64).endian(endian).build(),
        "ppc" | "ppc32" | "powerpc" | "powerpc32" => {
            b.ppc().mode(ppc::ArchMode::Mode32).endian(endian).build()
        }
        "ppc64" | "powerpc64" => b.ppc().mode(ppc::ArchMode::Mode64).endian(endian).build(),
        "riskv32" | "riscv32" | "rv32" => b
            .riscv()
            .mode(riscv::ArchMode::RiscV32)
            .endian(endian)
            .build(),
        "riskv64" | "riscv" | "riscv64" | "rv64" => b
            .riscv()
            .mode(riscv::ArchMode::RiscV64)
            .endian(endian)
            .build(),
        "riskvc" | "riscvc" => b
            .riscv()
            .mode(riscv::ArchMode::RiscV64)
            .extra_mode([riscv::ArchExtraMode::RiscVC].into_iter())
            .endian(endian)
            .build(),
        "sparc" | "sparc32" => b.sparc().mode(sparc::ArchMode::Default).build(),
        "sparcv9" | "sparc64" => b.sparc().mode(sparc::ArchMode::V9).build(),
        "m68k" | "m68k00" | "68000" => b.m68k().mode(m68k::ArchMode::M68k000).build(),
        "m68k10" => b.m68k().mode(m68k::ArchMode::M68k010).build(),
        "m68k20" => b.m68k().mode(m68k::ArchMode::M68k020).build(),
        "m68k30" => b.m68k().mode(m68k::ArchMode::M68k030).build(),
        "m68k40" => b.m68k().mode(m68k::ArchMode::M68k040).build(),
        "m6800" => b.m680x().mode(m680x::ArchMode::M680x6800).build(),
        "m6801" => b.m680x().mode(m680x::ArchMode::M680x6801).build(),
        "m6805" => b.m680x().mode(m680x::ArchMode::M680x6805).build(),
        "m6808" => b.m680x().mode(m680x::ArchMode::M680x6808).build(),
        "m6809" => b.m680x().mode(m680x::ArchMode::M680x6809).build(),
        "m6811" => b.m680x().mode(m680x::ArchMode::M680x6811).build(),
        "cpu12" => b.m680x().mode(m680x::ArchMode::M680xCpu12).build(),
        "hd6301" => b.m680x().mode(m680x::ArchMode::M680x6301).build(),
        "hd6309" => b.m680x().mode(m680x::ArchMode::M680x6309).build(),
        "hcs08" => b.m680x().mode(m680x::ArchMode::M680xHcs08).build(),
        "evm" => b.evm().mode(evm::ArchMode::Default).build(),
        "mos65xx" | "6502" => b.mos65xx().mode(mos65xx::ArchMode::Mos65xx6502).build(),
        "tms320c64x" => b
            .tms320c64x()
            .mode(tms320c64x::ArchMode::Default)
            .endian(Endian::Big)
            .build(),
        "xcore" => b.xcore().mode(xcore::ArchMode::Default).build(),
        "systemz" | "sysz" | "s390" | "s390x" => b.sysz().mode(sysz::ArchMode::Default).build(),
        _ => return Err(format!("Unsupported static disassembly mode: {mode}")),
    };
    built.map(Some).map_err(|e| e.to_string())
}

fn display_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(3));
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn data_byte(data: &[u8], offset: usize, address: u64) -> Instruction {
    let b = data[offset];
    Instruction {
        offset,
        address: address + offset as u64,
        bytes: format!("{b:02x}"),
        text: format!("db 0x{b:02x}"),
        invalid: true,
    }
}

/// Decode a bounded page starting at offset zero in an immutable input
/// slice. Endian tags may be suffixed to CPU labels (e.g. ARM BE / MIPS32 LE).
/// Every returned row covers original bytes and uses the caller's address
/// base. Undecodable bytes are represented as data instead of disappearing.
pub fn capstone_rows(
    data: &[u8],
    address: u64,
    mode: &str,
    syntax: &str,
    max_rows: usize,
) -> Result<Vec<Instruction>, String> {
    let count = max_rows.min(MAX_ROWS);
    let data = &data[..data.len().min(count.saturating_mul(32))];
    if !data.is_empty() && address.checked_add(data.len() as u64 - 1).is_none() {
        return Err("Virtual address range overflows.".into());
    }
    if data.is_empty() || count == 0 {
        return Ok(Vec::new());
    }
    let extra = match mode.to_ascii_lowercase().as_str() {
        "m68k60" => Some(strata_disasm_extra::Mode::M68060),
        "wasm" | "webassembly" => Some(strata_disasm_extra::Mode::Wasm),
        _ => None,
    };
    if let Some(extra) = extra {
        let mut rows = Vec::new();
        let mut next = 0;
        for row in strata_disasm_extra::decode(data, address, extra, count)? {
            for off in next..row.offset {
                if rows.len() == count {
                    return Ok(rows);
                }
                rows.push(data_byte(data, off, address));
            }
            if rows.len() == count {
                return Ok(rows);
            }
            let end = row.offset + row.size;
            if row.invalid || row.name.is_empty() {
                for off in row.offset..end {
                    if rows.len() == count {
                        return Ok(rows);
                    }
                    rows.push(data_byte(data, off, address));
                }
            } else {
                let text = if row.operands.is_empty() {
                    row.name
                } else {
                    format!("{} {}", row.name, row.operands)
                };
                rows.push(Instruction {
                    address: address + row.offset as u64,
                    offset: row.offset,
                    bytes: display_bytes(&data[row.offset..end]),
                    text,
                    invalid: false,
                });
            }
            next = end;
        }
        for off in next..data.len() {
            if rows.len() == count {
                break;
            }
            rows.push(data_byte(data, off, address));
        }
        return Ok(rows);
    }
    let Some(mut cs) = decoder(mode, syntax)? else {
        return Ok((0..data.len().min(count))
            .map(|i| data_byte(data, i, address))
            .collect());
    };
    cs.set_skipdata(true).map_err(|e| e.to_string())?;
    let insns = cs
        .disasm_count(data, address, count)
        .map_err(|e| e.to_string());
    let mut rows = Vec::with_capacity(count.min(data.len()));
    let mut next = 0;
    if let Ok(insns) = insns {
        for insn in insns.as_ref() {
            if rows.len() == count {
                break;
            }
            let at = insn
                .address()
                .checked_sub(address)
                .and_then(|n| usize::try_from(n).ok());
            let Some(at) = at.filter(|&o| o >= next && o < data.len()) else {
                break;
            };
            // The decoder owns the instruction length and text, not the source bytes.
            let Some(end) = at
                .checked_add(insn.len())
                .filter(|&e| e <= data.len() && e > at)
            else {
                break;
            };
            // Do not lose data if the decoder's mode has a larger skip width.
            for off in next..at {
                if rows.len() == count {
                    return Ok(rows);
                }
                rows.push(data_byte(data, off, address));
            }
            if insn.id().0 == 0 || insn.mnemonic().is_none() {
                for off in at..end {
                    if rows.len() == count {
                        return Ok(rows);
                    }
                    rows.push(data_byte(data, off, address));
                }
            } else {
                let name = insn.mnemonic().unwrap_or_default();
                let operands = insn.op_str().unwrap_or_default();
                let text = if operands.is_empty() {
                    name.to_owned()
                } else {
                    format!("{name} {operands}")
                };
                rows.push(Instruction {
                    address: insn.address(),
                    offset: at,
                    bytes: display_bytes(&data[at..end]),
                    text,
                    invalid: false,
                });
            }
            next = end;
        }
    }
    for off in next..data.len() {
        if rows.len() == count {
            break;
        }
        rows.push(data_byte(data, off, address));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_static_instruction_encodings_and_endianness() {
        for (mode, bytes, mnemonic) in [
            ("8086", &[0x90, 0xc3][..], "nop"),
            ("x86-64", &[0x48, 0x89, 0xd8][..], "mov"),
            ("ARM LE", &[0x00, 0x00, 0xa0, 0xe1][..], "mov"),
            ("ARM BE", &[0xe1, 0xa0, 0x00, 0x00][..], "mov"),
            ("Thumb", &[0x00, 0xbf][..], "nop"),
            ("AArch64", &[0x1f, 0x20, 0x03, 0xd5][..], "nop"),
            ("RISC-V64", &[0x13, 0, 0, 0][..], "nop"),
            ("MIPS32 BE", &[0, 0, 0, 0][..], "nop"),
        ] {
            let got = capstone_rows(bytes, 0x1000, mode, "Default", 1).unwrap();
            assert_eq!(got.len(), 1, "{mode}");
            assert_eq!(got[0].address, 0x1000);
            assert_eq!(
                got[0].text.split_whitespace().next(),
                Some(mnemonic),
                "{mode} {:?}",
                got[0]
            );
            assert!(!got[0].invalid);
        }
    }
    #[test]
    fn pinned_desktop_mode_names_are_supported() {
        for mode in [
            "8086",
            "X86_32",
            "X86_64",
            "ARM_LE",
            "ARM_BE",
            "AARCH64_LE",
            "AARCH64_BE",
            "CORTEXM",
            "THUMB_LE",
            "THUMB_BE",
            "MIPS_LE",
            "MIPS_BE",
            "MIPS64_LE",
            "MIPS64_BE",
            "PPC_LE",
            "PPC_BE",
            "PPC64_LE",
            "PPC64_BE",
            "SPARC",
            "SPARCV9",
            "S390X",
            "XCORE",
            "M68K",
            "M68K00",
            "M68K10",
            "M68K20",
            "M68K30",
            "M68K40",
            "M68K60",
            "TMS320C64X",
            "M6800",
            "M6801",
            "M6805",
            "M6808",
            "M6809",
            "M6811",
            "CPU12",
            "HD6301",
            "HD6309",
            "HCS08",
            "EVM",
            "MOS65XX",
            "RISKV32",
            "RISKV64",
            "RISKVC",
            "WASM",
        ] {
            let result = capstone_rows(&[0x01, 0, 0, 0], 0x40, mode, "Default", 1);
            assert!(result.is_ok(), "{mode}: {result:?}");
            let rows = result.unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!((rows[0].address, rows[0].offset), (0x40, 0));
        }
        let wasm = capstone_rows(&[0x01], 0, "WASM", "Default", 1).unwrap();
        assert_eq!(wasm[0].text, "nop");
        let m68k = capstone_rows(&[0x4e, 0x71], 0, "M68K60", "Default", 1).unwrap();
        assert_eq!(m68k[0].text, "nop");
    }
    #[test]
    fn inert_data_never_produces_out_of_range_or_overlapping_rows() {
        let bytes: Vec<_> = (0u16..=255).map(|i| (i * 73 + 19) as u8).collect();
        for mode in [
            "8086",
            "X86_32",
            "X86_64",
            "ARM_BE",
            "AARCH64_LE",
            "CORTEXM",
            "MIPS64_BE",
            "RISKV64",
            "WASM",
            "M68K00",
            "M68K60",
            "EVM",
            "Binary",
        ] {
            let got = capstone_rows(&bytes, 0x1_0000, mode, "Default", 128).unwrap();
            let mut end = 0;
            for row in got {
                assert_eq!(row.offset, end, "{mode}");
                let size = row.bytes.split(' ').count();
                assert!(size > 0 && end + size <= bytes.len(), "{mode}: {row:?}");
                assert_eq!(row.bytes, display_bytes(&bytes[end..end + size]));
                assert_eq!(row.address, 0x1_0000 + end as u64);
                end += size;
            }
        }
        for mode in ["M68K00", "M68K10", "M68K20", "M68K30", "M68K40", "M68K60"] {
            assert_eq!(
                capstone_rows(&[0x4e, 0x71], 0, mode, "Default", 1).unwrap()[0].text,
                "nop",
                "{mode}"
            );
        }
    }
    #[test]
    fn syntax_limits_address_overflow_and_partial_input() {
        let att = capstone_rows(&[0x89, 0xc8], 0, "x86", "AT&T", 10).unwrap();
        assert!(att[0].text.contains("%ecx"));
        let invalid = capstone_rows(&[0x0f], 0x40, "x86", "Default", 1).unwrap();
        assert!(invalid[0].invalid);
        assert_eq!(invalid[0].text, "db 0x0f");
        assert!(capstone_rows(&[0, 0], u64::MAX, "Binary", "Default", 2).is_err());
        assert_eq!(
            capstone_rows(&[1, 2], 0, "Binary", "Default", 1)
                .unwrap()
                .len(),
            1
        );
        assert!(capstone_rows(&[0], 0, "unknown", "Default", 1).is_err());
    }
}
