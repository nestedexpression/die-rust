//! Bounded, read-only decoding of x86-family bytes. No control-flow execution.
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use serde::Serialize;

#[cfg(feature = "gui")]
#[path = "disassembly_native.rs"]
mod native;
#[cfg(feature = "gui")]
pub use native::capstone_rows;

#[derive(Clone, Debug, Serialize)]
pub struct Instruction {
    pub offset: usize,
    pub address: u64,
    pub bytes: String,
    pub text: String,
    pub invalid: bool,
}

pub fn decode(
    data: &[u8],
    offset: usize,
    address: u64,
    bits: u8,
    count: usize,
) -> Result<Vec<Instruction>, String> {
    if ![16, 32, 64].contains(&bits) {
        return Err("unsupported x86 bitness".into());
    }
    let bytes = data.get(offset..).ok_or("offset is beyond file")?;
    let count = count.min(2048);
    let bytes = &bytes[..bytes.len().min(count.saturating_mul(15))];
    let mut decoder = Decoder::with_ip(bits.into(), bytes, address, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut output = Vec::new();
    while decoder.can_decode() && output.len() < count {
        let start = decoder.position();
        let instr = decoder.decode();
        let mut text = String::new();
        formatter.format(&instr, &mut text);
        let chunk = &bytes[start..decoder.position()];
        output.push(Instruction {
            offset: offset + start,
            address: instr.ip(),
            bytes: chunk
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
            text,
            invalid: instr.is_invalid(),
        });
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_intel_decode() {
        let code = [0x00, 0x90, 0xc3, 0x90];
        let out = decode(&code, 1, 0x401000, 32, 2).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].text, "nop");
        assert_eq!(out[1].text, "ret");
        assert_eq!((out[1].offset, out[1].address), (2, 0x401001));
    }
}
