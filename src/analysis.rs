//! Bounded, read-only analysis over byte slices and streamed input.
//!
//! Offsets and sizes always refer to the original bytes, not decoded code points.
//! Hashing and entropy cover the complete input. Only the displayed strings,
//! histogram resolution and hex preview are limited; no file is ever executed.

use ::md5::{Digest as _, Md5};
use ::sha1::Sha1;
use ::sha2::{Digest as _, Sha224, Sha256, Sha384, Sha512};
use serde::Serialize;
use std::fmt::Write as _;

const PREVIEW_BYTES: usize = 512;
const MAX_STRING_CHARS: usize = 512;
const MAX_STRINGS: usize = 512;
const MIN_STRING_CHARS: usize = 4;
const MAX_BLOCKS: usize = 256;
const PAGE: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct Analysis {
    pub size: usize,
    /// Shannon entropy in bits per byte, 0.0 for an empty file.
    pub entropy: f64,
    pub entropy_block_size: usize,
    pub entropy_blocks: Vec<EntropyBlock>,
    pub hashes: Hashes,
    pub bytes: ByteSummary,
    /// None for binary, invalid or empty input. A guess, not a file type.
    pub text: Option<TextInfo>,
    pub hex_preview: String,
    pub hex_preview_truncated: bool,
    pub strings: Vec<FoundString>,
    /// Number of qualifying runs, including those omitted from the preview.
    pub strings_total: usize,
    /// True if records or individual string contents were omitted.
    pub strings_truncated: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Hashes {
    pub md4: String,
    pub md5: String,
    pub sha1: String,
    pub sha224: String,
    pub sha256: String,
    pub sha384: String,
    pub sha512: String,
    pub crc16: String,
    pub crc32: String,
    pub adler32: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct EntropyBlock {
    pub offset: usize,
    pub size: usize,
    pub entropy: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ByteSummary {
    pub distinct: usize,
    pub zero: usize,
    pub printable_ascii: usize,
    pub high_bit: usize,
    pub histogram: Vec<usize>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct TextInfo {
    pub encoding: &'static str,
    pub bom: bool,
    /// "LF", "CRLF", "CR", "mixed", or "none".
    pub line_endings: &'static str,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct FoundString {
    pub offset: usize,
    /// Length of the complete run in bytes, excluding any terminator.
    pub size: usize,
    pub encoding: &'static str,
    pub text: String,
    pub truncated: bool,
}

/// Legacy static file fingerprint for the DiE Hash structure.
/// An independent RFC 1320 implementation. MD4 is not collision resistant;
/// it is never used here to authenticate data or to validate downloads.
pub fn md4(data: &[u8]) -> String {
    fn compress(state: &mut [u32; 4], bytes: &[u8; 64]) {
        let words = bytes.as_chunks::<4>().0;
        let words: [u32; 16] = std::array::from_fn(|i| u32::from_le_bytes(words[i]));
        let [mut a, mut b, mut c, mut d] = *state;
        macro_rules! step {
            ($a:ident, $f:expr, $word:literal, $rotate:literal, $bias:literal) => {
                $a = $a
                    .wrapping_add($f)
                    .wrapping_add(words[$word])
                    .wrapping_add($bias)
                    .rotate_left($rotate);
            };
        }

        step!(a, (b & c) | (!b & d), 0, 3, 0);
        step!(d, (a & b) | (!a & c), 1, 7, 0);
        step!(c, (d & a) | (!d & b), 2, 11, 0);
        step!(b, (c & d) | (!c & a), 3, 19, 0);
        step!(a, (b & c) | (!b & d), 4, 3, 0);
        step!(d, (a & b) | (!a & c), 5, 7, 0);
        step!(c, (d & a) | (!d & b), 6, 11, 0);
        step!(b, (c & d) | (!c & a), 7, 19, 0);
        step!(a, (b & c) | (!b & d), 8, 3, 0);
        step!(d, (a & b) | (!a & c), 9, 7, 0);
        step!(c, (d & a) | (!d & b), 10, 11, 0);
        step!(b, (c & d) | (!c & a), 11, 19, 0);
        step!(a, (b & c) | (!b & d), 12, 3, 0);
        step!(d, (a & b) | (!a & c), 13, 7, 0);
        step!(c, (d & a) | (!d & b), 14, 11, 0);
        step!(b, (c & d) | (!c & a), 15, 19, 0);

        step!(a, (b & c) | (b & d) | (c & d), 0, 3, 0x5a82_7999);
        step!(d, (a & b) | (a & c) | (b & c), 4, 5, 0x5a82_7999);
        step!(c, (d & a) | (d & b) | (a & b), 8, 9, 0x5a82_7999);
        step!(b, (c & d) | (c & a) | (d & a), 12, 13, 0x5a82_7999);
        step!(a, (b & c) | (b & d) | (c & d), 1, 3, 0x5a82_7999);
        step!(d, (a & b) | (a & c) | (b & c), 5, 5, 0x5a82_7999);
        step!(c, (d & a) | (d & b) | (a & b), 9, 9, 0x5a82_7999);
        step!(b, (c & d) | (c & a) | (d & a), 13, 13, 0x5a82_7999);
        step!(a, (b & c) | (b & d) | (c & d), 2, 3, 0x5a82_7999);
        step!(d, (a & b) | (a & c) | (b & c), 6, 5, 0x5a82_7999);
        step!(c, (d & a) | (d & b) | (a & b), 10, 9, 0x5a82_7999);
        step!(b, (c & d) | (c & a) | (d & a), 14, 13, 0x5a82_7999);
        step!(a, (b & c) | (b & d) | (c & d), 3, 3, 0x5a82_7999);
        step!(d, (a & b) | (a & c) | (b & c), 7, 5, 0x5a82_7999);
        step!(c, (d & a) | (d & b) | (a & b), 11, 9, 0x5a82_7999);
        step!(b, (c & d) | (c & a) | (d & a), 15, 13, 0x5a82_7999);

        step!(a, b ^ c ^ d, 0, 3, 0x6ed9_eba1);
        step!(d, a ^ b ^ c, 8, 9, 0x6ed9_eba1);
        step!(c, d ^ a ^ b, 4, 11, 0x6ed9_eba1);
        step!(b, c ^ d ^ a, 12, 15, 0x6ed9_eba1);
        step!(a, b ^ c ^ d, 2, 3, 0x6ed9_eba1);
        step!(d, a ^ b ^ c, 10, 9, 0x6ed9_eba1);
        step!(c, d ^ a ^ b, 6, 11, 0x6ed9_eba1);
        step!(b, c ^ d ^ a, 14, 15, 0x6ed9_eba1);
        step!(a, b ^ c ^ d, 1, 3, 0x6ed9_eba1);
        step!(d, a ^ b ^ c, 9, 9, 0x6ed9_eba1);
        step!(c, d ^ a ^ b, 5, 11, 0x6ed9_eba1);
        step!(b, c ^ d ^ a, 13, 15, 0x6ed9_eba1);
        step!(a, b ^ c ^ d, 3, 3, 0x6ed9_eba1);
        step!(d, a ^ b ^ c, 11, 9, 0x6ed9_eba1);
        step!(c, d ^ a ^ b, 7, 11, 0x6ed9_eba1);
        step!(b, c ^ d ^ a, 15, 15, 0x6ed9_eba1);
        for (sum, v) in state.iter_mut().zip([a, b, c, d]) {
            *sum = sum.wrapping_add(v);
        }
    }

    let mut state = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let (blocks, tail) = data.as_chunks::<64>();
    for bytes in blocks {
        compress(&mut state, bytes);
    }
    let mut last = [0u8; 64];
    last[..tail.len()].copy_from_slice(tail);
    last[tail.len()] = 0x80;
    if tail.len() >= 56 {
        compress(&mut state, &last);
        last.fill(0);
    }
    last[56..].copy_from_slice(&(data.len() as u64).wrapping_mul(8).to_le_bytes());
    compress(&mut state, &last);
    let mut result = String::with_capacity(32);
    for v in state {
        let _ = write!(result, "{:08x}", v.swap_bytes());
    }
    result
}

// These are independent streaming fingerprints of the same immutable bytes.
// For large inputs, use two bounded workers. Tiny files avoid thread overhead.
fn fingerprints(data: &[u8]) -> [String; 7] {
    let legacy = || [md4(data), md5(data), sha1(data)];
    let short = || [sha224(data), sha256(data)];
    let long = || [sha384(data), sha512(data)];
    let ([md4, md5, sha1], [sha224, sha256], [sha384, sha512]) = if data.len() >= 4 * 1024 * 1024
        && std::thread::available_parallelism().is_ok_and(|n| n.get() >= 4)
    {
        std::thread::scope(|scope| {
            let x = std::thread::Builder::new()
                .name("file-fingerprints-legacy".into())
                .spawn_scoped(scope, legacy);
            let y = std::thread::Builder::new()
                .name("file-fingerprints-sha2".into())
                .spawn_scoped(scope, short);
            let z = long();
            let x = x.ok().and_then(|t| t.join().ok()).unwrap_or_else(legacy);
            let y = y.ok().and_then(|t| t.join().ok()).unwrap_or_else(short);
            (x, y, z)
        })
    } else {
        (legacy(), short(), long())
    };
    [md4, md5, sha1, sha224, sha256, sha384, sha512]
}

/// Hash structure values in their native case and order. A field selector
/// should not compute six discarded digests, especially on a large file.
/// Unknown keys retain the native empty scalar, not an empty object.
pub fn native_hash_values(data: &[u8], field: Option<&str>) -> serde_json::Value {
    if let Some(field) = field {
        let (key, value) = match field.to_ascii_uppercase().as_str() {
            "MD4" => ("MD4", md4(data)),
            "MD5" => ("MD5", md5(data)),
            "SHA1" => ("SHA1", sha1(data)),
            "SHA224" => ("SHA224", sha224(data)),
            "SHA256" => ("SHA256", sha256(data)),
            "SHA384" => ("SHA384", sha384(data)),
            "SHA512" => ("SHA512", sha512(data)),
            _ => return serde_json::Value::String(String::new()),
        };
        return serde_json::json!({(key): value});
    }
    let [md4, md5, sha1, sha224, sha256, sha384, sha512] = fingerprints(data);
    serde_json::json!({
        "MD4": md4, "MD5": md5, "SHA1": sha1,
        "SHA224": sha224, "SHA256": sha256, "SHA384": sha384, "SHA512": sha512
    })
}

/// Preserve the reference console's exact case-sensitive structure labels.
/// CRC and Adler values are part of our wider report, not this structure.
pub fn native_hash(data: &[u8]) -> serde_json::Value {
    serde_json::json!({"data":{"Hash":native_hash_values(data,None)}})
}

fn general(value: f64, precision: usize) -> String {
    // QString::number(value,'g',precision) switches to a signed exponent
    // below 1e-4 or when all significant digits precede the decimal point.
    if value == 0.0 {
        return "0".into();
    }
    if !value.is_finite() {
        return value.to_string().to_ascii_lowercase();
    }
    let sci = format!("{value:.*e}", precision - 1);
    let (mantissa, exponent) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp = exponent.parse::<i32>().unwrap_or(0);
    if exp < -4 || exp >= precision as i32 {
        return format!(
            "{}e{exp:+03}",
            mantissa.trim_end_matches('0').trim_end_matches('.')
        );
    }
    let decimals = (precision as i32 - 1 - exp) as usize;
    let fixed = format!("{value:.decimals$}");
    if decimals == 0 {
        fixed
    } else {
        fixed.trim_end_matches('0').trim_end_matches('.').into()
    }
}

pub fn qt_number(value: f64) -> String {
    general(value, 6)
}

/// MD5 and SHA-1 are file identifiers only, not integrity/authentication proofs.
pub fn md5(data: &[u8]) -> String {
    let mut hex = String::with_capacity(32);
    for byte in Md5::digest(data) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

pub fn sha1(data: &[u8]) -> String {
    format!("{:x}", Sha1::digest(data))
}

pub fn sha256(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

pub fn sha512(data: &[u8]) -> String {
    format!("{:x}", Sha512::digest(data))
}

pub fn sha224(data: &[u8]) -> String {
    format!("{:x}", Sha224::digest(data))
}

pub fn sha384(data: &[u8]) -> String {
    format!("{:x}", Sha384::digest(data))
}

const CRC16_TABLE: [u16; 256] = {
    let mut table = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut v = i as u16;
        let mut j = 0;
        while j < 8 {
            v = (v >> 1) ^ if v & 1 != 0 { 0xa001 } else { 0 };
            j += 1;
        }
        table[i] = v;
        i += 1;
    }
    table
};

// Powers of the zero-byte transition, for independent contributions of
// the four bytes to the same reflected CRC register.
const CRC16_SLICES: [[u16; 256]; 4] = {
    let mut tables = [[0; 256]; 4];
    tables[0] = CRC16_TABLE;
    let mut i = 1;
    while i < tables.len() {
        let mut b = 0;
        while b < 256 {
            let prev = tables[i - 1][b];
            tables[i][b] = (prev >> 8) ^ CRC16_TABLE[prev as u8 as usize];
            b += 1;
        }
        i += 1;
    }
    tables
};

/// DiE's XBinary range checksum is **not** plain CRC-16/ARC.
/// Use the reflected polynomial 0xa001, caller-provided seed, and a final
/// complement. Like the upstream range API, return zero for an empty range.
/// Reference: horsicq/Formats, xbinary.cpp, XBinary::_getCRC16.
pub fn crc16_with_seed(data: &[u8], seed: u16) -> u16 {
    if data.is_empty() {
        return 0;
    }
    let (quads, tail) = data.as_chunks::<4>();
    let mut crc = seed;
    for &[a, b, c, d] in quads {
        let [lo, hi] = crc.to_le_bytes();
        crc = CRC16_SLICES[3][usize::from(a ^ lo)]
            ^ CRC16_SLICES[2][usize::from(b ^ hi)]
            ^ CRC16_SLICES[1][usize::from(c)]
            ^ CRC16_SLICES[0][usize::from(d)];
    }
    !tail.iter().fold(crc, |acc, &b| {
        (acc >> 8) ^ CRC16_TABLE[usize::from((acc as u8) ^ b)]
    })
}

pub fn crc16(data: &[u8]) -> u16 {
    crc16_with_seed(data, 0)
}

/// An XBinary seed is the raw register, whereas crc32fast accepts the
/// complemented result of a previous call. Use crc32() for the usual file CRC.
pub fn crc32_with_seed(data: &[u8], seed: u32) -> u32 {
    if data.is_empty() {
        return 0;
    }
    let mut state = crc32fast::Hasher::new_with_initial(!seed);
    state.update(data);
    state.finalize()
}

pub fn crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// Adler-32 with the RFC 1950 initial value 1. Reduce often enough that neither
/// accumulator can overflow a u32 even for a run consisting entirely of 0xff.
pub fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

pub fn hashes(data: &[u8]) -> Hashes {
    let [md4, md5, sha1, sha224, sha256, sha384, sha512] = fingerprints(data);
    Hashes {
        md4,
        md5,
        sha1,
        sha224,
        sha256,
        sha384,
        sha512,
        crc16: format!("{:04x}", crc16(data)),
        crc32: format!("{:08x}", crc32(data)),
        adler32: format!("{:08x}", adler32(data)),
    }
}

fn histogram(data: &[u8]) -> [usize; 256] {
    let mut counts = [0; 256];
    for &byte in data {
        counts[usize::from(byte)] += 1;
    }
    counts
}

fn entropy_of(counts: &[usize; 256], n: usize) -> f64 {
    if n == 0 {
        return 0.0;
    }
    let mut bits = 0.0;
    for &count in counts {
        if count != 0 {
            let p = count as f64 / n as f64;
            bits -= p * (p.ln() * std::f64::consts::LOG2_E);
        }
    }
    bits.clamp(0.0, 8.0)
}

pub fn entropy(data: &[u8]) -> f64 {
    entropy_of(&histogram(data), data.len())
}

fn distribution(data: &[u8]) -> (f64, usize, Vec<EntropyBlock>, ByteSummary) {
    // Keep counters for every byte, including the final, possibly short page.
    // Use fixed 4 KiB pages for small files; group pages on large inputs.
    let block_size = data.len().div_ceil(PAGE * MAX_BLOCKS).max(1) * PAGE;
    let mut global = [0usize; 256];
    let mut blocks = Vec::with_capacity(data.len().div_ceil(block_size));
    for (i, chunk) in data.chunks(block_size).enumerate() {
        let local = histogram(chunk);
        for (sum, n) in global.iter_mut().zip(local) {
            *sum += n;
        }
        blocks.push(EntropyBlock {
            offset: i * block_size,
            size: chunk.len(),
            entropy: entropy_of(&local, chunk.len()),
        });
    }
    let bytes = ByteSummary {
        distinct: global.iter().filter(|&&n| n > 0).count(),
        zero: global[0],
        printable_ascii: global[32..=126].iter().sum(),
        high_bit: global[128..].iter().sum(),
        histogram: global.to_vec(),
    };
    (entropy_of(&global, data.len()), block_size, blocks, bytes)
}

/// A window into the original file. An offset beyond EOF returns an empty view.
/// Output uses fixed-width rows and replaces control/non-ASCII bytes with dots.
pub fn hex_dump(data: &[u8], offset: usize, n: usize) -> String {
    let Some(tail) = data.get(offset..) else {
        return String::new();
    };
    let mut result = String::new();
    for (row, chunk) in tail[..tail.len().min(n)].chunks(16).enumerate() {
        if row > 0 {
            result.push('\n');
        }
        let _ = write!(result, "{:08X}  ", offset + row * 16);
        for i in 0..16 {
            if i == 8 {
                result.push(' ');
            }
            if let Some(byte) = chunk.get(i) {
                let _ = write!(result, "{byte:02X} ");
            } else {
                result.push_str("   ");
            }
        }
        result.push_str(" |");
        for &byte in chunk {
            result.push(if is_ascii_text(byte) {
                char::from(byte)
            } else {
                '.'
            });
        }
        result.push('|');
    }
    result
}

fn is_ascii_text(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

/// Do not pass terminal control codes or bidirectional formatting overrides
/// from unknown file contents through to a console or an inspection widget.
fn visible(c: char) -> bool {
    !c.is_control()
        && !matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Ascii,
    Utf8,
    Le16,
    Be16,
    Le32,
    Be32,
}

impl Encoding {
    fn label(self) -> &'static str {
        match self {
            Self::Ascii => "ASCII",
            Self::Utf8 => "UTF-8",
            Self::Le16 => "UTF-16LE",
            Self::Be16 => "UTF-16BE",
            Self::Le32 => "UTF-32LE",
            Self::Be32 => "UTF-32BE",
        }
    }

    fn width(self) -> usize {
        match self {
            Self::Ascii | Self::Utf8 => 1,
            Self::Le16 | Self::Be16 => 2,
            Self::Le32 | Self::Be32 => 4,
        }
    }
}

/// Whole-file Unicode detection is deliberately conservative without a BOM.
/// Requiring regular zero lanes avoids misreading arbitrary binary as UTF-16.
fn encoding_hint(data: &[u8]) -> (Encoding, usize) {
    match data {
        [0xff, 0xfe, 0, 0, ..] => (Encoding::Le32, 4),
        [0, 0, 0xfe, 0xff, ..] => (Encoding::Be32, 4),
        [0xef, 0xbb, 0xbf, ..] => (Encoding::Utf8, 3),
        [0xff, 0xfe, ..] => (Encoding::Le16, 2),
        [0xfe, 0xff, ..] => (Encoding::Be16, 2),
        _ => {
            if data.len() >= 8 && data.len().is_multiple_of(2) {
                let sample = &data[..data.len().min(4096)];
                let (mut le, mut be) = (0, 0);
                for pair in sample.as_chunks::<2>().0 {
                    le += usize::from(pair[1] == 0 && pair[0] != 0);
                    be += usize::from(pair[0] == 0 && pair[1] != 0);
                }
                if le * 4 >= sample.len() {
                    return (Encoding::Le16, 0);
                }
                if be * 4 >= sample.len() {
                    return (Encoding::Be16, 0);
                }
            }
            (Encoding::Utf8, 0)
        }
    }
}

fn wide_chars(data: &[u8], encoding: Encoding) -> impl Iterator<Item = Option<char>> + '_ {
    let mut words = data.chunks_exact(encoding.width());
    let mut units = char::decode_utf16(data.as_chunks::<2>().0.iter().map(move |pair| {
        if encoding == Encoding::Le16 {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        }
    }));
    std::iter::from_fn(move || match encoding {
        Encoding::Le16 | Encoding::Be16 => units.next().map(Result::ok),
        Encoding::Le32 | Encoding::Be32 => words.next().map(|bytes| {
            let buf = [bytes[0], bytes[1], bytes[2], bytes[3]];
            char::from_u32(if encoding == Encoding::Le32 {
                u32::from_le_bytes(buf)
            } else {
                u32::from_be_bytes(buf)
            })
        }),
        _ => None,
    })
}

fn classify_text(data: &[u8]) -> Option<(TextInfo, Encoding, usize)> {
    let (mut encoding, skip) = encoding_hint(data);
    let bytes = &data[skip..];
    if bytes.is_empty() || !bytes.len().is_multiple_of(encoding.width()) {
        return None;
    }
    let mut endings = 0u8;
    let mut pending_cr = false;
    let mut ascii = true;
    let mut observe = |c: char| -> Option<()> {
        if !matches!(c, '\t' | '\n' | '\r' | '\u{c}') && !visible(c) {
            return None;
        }
        ascii &= c.is_ascii();
        if c == '\n' {
            endings |= if pending_cr { 2 } else { 1 };
        } else if pending_cr {
            endings |= 4;
        }
        pending_cr = c == '\r';
        Some(())
    };
    if encoding == Encoding::Utf8 {
        for c in std::str::from_utf8(bytes).ok()?.chars() {
            observe(c)?;
        }
        if ascii && skip == 0 {
            encoding = Encoding::Ascii;
        }
    } else {
        for c in wide_chars(bytes, encoding) {
            observe(c?)?;
        }
    }
    if pending_cr {
        endings |= 4;
    }
    let info = TextInfo {
        encoding: encoding.label(),
        bom: skip != 0,
        line_endings: match endings {
            0 => "none",
            1 => "LF",
            2 => "CRLF",
            4 => "CR",
            _ => "mixed",
        },
    };
    Some((info, encoding, skip))
}

/// One page of the read-only Strings view. The scanner can resume beyond
/// Analysis::strings without storing a second copy of every string in a file.
#[derive(Clone, Debug, Serialize)]
pub struct StringPage {
    pub rows: Vec<FoundString>,
    pub has_more: bool,
}

#[derive(Clone, Copy)]
struct Run {
    offset: usize,
    size: usize,
    chars: usize,
    encoding: Encoding,
}

impl Run {
    fn display(self, data: &[u8], limit: usize) -> FoundString {
        let bytes = &data[self.offset..self.offset + self.size];
        let text = if self.encoding.width() == 1 {
            let bytes = &bytes[..bytes.len().min(limit.saturating_mul(4))];
            // The final code point can straddle the bounded preview window.
            let prefix = std::str::from_utf8(bytes).unwrap_or_else(|e| {
                std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or_default()
            });
            prefix.chars().take(limit).collect()
        } else {
            wide_chars(bytes, self.encoding)
                .flatten()
                .take(limit)
                .collect()
        };
        FoundString {
            offset: self.offset,
            size: self.size,
            encoding: self.encoding.label(),
            text,
            truncated: self.chars > limit,
        }
    }
}

fn narrow_runs(data: &[u8], skip: usize, allow_utf8: bool) -> impl Iterator<Item = Run> + '_ {
    let mut pos = skip;
    std::iter::from_fn(move || {
        while pos < data.len() {
            let start = pos;
            let mut chars = 0;
            while pos < data.len() {
                let b = data[pos];
                if is_ascii_text(b) {
                    chars += 1;
                    pos += 1;
                    continue;
                }
                let width = match b {
                    0xc2..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf4 => 4,
                    _ => break,
                };
                if !allow_utf8
                    || !data
                        .get(pos..pos + width)
                        .and_then(|s| std::str::from_utf8(s).ok())
                        .and_then(|s| s.chars().next())
                        .is_some_and(visible)
                {
                    break;
                }
                chars += 1;
                pos += width;
            }
            let size = pos - start;
            pos += usize::from(pos < data.len());
            if chars > 0 {
                return Some(Run {
                    offset: start,
                    size,
                    chars,
                    encoding: if chars == size {
                        Encoding::Ascii
                    } else {
                        Encoding::Utf8
                    },
                });
            }
        }
        None
    })
}

fn text_wide_runs(data: &[u8], encoding: Encoding, skip: usize) -> impl Iterator<Item = Run> + '_ {
    let mut input = wide_chars(&data[skip..], encoding);
    let mut p = skip;
    std::iter::from_fn(move || {
        while data.len() - p >= encoding.width() {
            let start = p;
            let (mut chars, mut size) = (0, 0);
            for character in input.by_ref() {
                let width = if encoding.width() == 2 {
                    character.map_or(2, |c| c.len_utf16() * 2)
                } else {
                    4
                };
                p += width;
                if !character.is_some_and(visible) {
                    break;
                }
                chars += 1;
                size += width;
            }
            if chars > 0 {
                return Some(Run {
                    offset: start,
                    size,
                    chars,
                    encoding,
                });
            }
            if start == p {
                break;
            }
        }
        None
    })
}

fn binary_wide_runs(data: &[u8], encoding: Encoding) -> impl Iterator<Item = Run> + '_ {
    // Opaque binary data usually decodes to Unicode by accident. For embedded
    // strings require printable ASCII in one byte lane; unaligned starts count.
    let width = encoding.width();
    let lane = if matches!(encoding, Encoding::Le16 | Encoding::Le32) {
        0
    } else {
        width - 1
    };
    let unit = move |p: usize| {
        let Some(word) = data.get(p..p + width) else {
            return false;
        };
        is_ascii_text(word[lane]) && word.iter().enumerate().all(|(i, &b)| i == lane || b == 0)
    };
    let mut pos = 0;
    std::iter::from_fn(move || {
        while pos + width <= data.len() {
            if !unit(pos) {
                pos += 1;
                continue;
            }
            let offset = pos;
            while unit(pos) {
                pos += width;
            }
            let size = pos - offset;
            return Some(Run {
                offset,
                size,
                chars: size / width,
                encoding,
            });
        }
        None
    })
}

type Runs<'a> = Box<dyn Iterator<Item = Run> + 'a>;

fn merge_runs<'a>(a: Runs<'a>, b: Runs<'a>) -> Runs<'a> {
    let mut a = a.peekable();
    let mut b = b.peekable();
    Box::new(std::iter::from_fn(move || match (a.peek(), b.peek()) {
        (Some(l), Some(r)) if r.offset < l.offset => b.next(),
        (Some(_), _) => a.next(),
        _ => b.next(),
    }))
}

fn runs<'a>(
    data: &'a [u8],
    hint: Option<(Encoding, usize)>,
    minimum: usize,
    encodings: &[&str],
) -> Runs<'a> {
    let all = encodings.is_empty();
    let enabled = |enc: Encoding| {
        all || encodings
            .iter()
            .any(|label| label.eq_ignore_ascii_case(enc.label()))
    };
    if let Some((encoding, skip)) = hint
        && encoding.width() > 1
    {
        return if enabled(encoding) {
            Box::new(text_wide_runs(data, encoding, skip).filter(move |s| s.chars >= minimum))
        } else {
            Box::new(std::iter::empty())
        };
    }
    let ascii = enabled(Encoding::Ascii);
    let utf8 = enabled(Encoding::Utf8);
    let mut stream: Runs<'a> = if ascii || utf8 {
        let skip = hint.map_or(0, |(_, n)| n);
        Box::new(
            narrow_runs(data, skip, utf8)
                .filter(move |s| s.chars >= minimum && (ascii || s.encoding == Encoding::Utf8)),
        )
    } else {
        Box::new(std::iter::empty())
    };
    if hint.is_none() {
        for enc in [
            Encoding::Le16,
            Encoding::Be16,
            Encoding::Le32,
            Encoding::Be32,
        ] {
            // In auto mode use the ordinary Windows wide-string scan. The
            // other endian views can be requested explicitly: in arbitrary
            // data, shifted BE/LE windows otherwise duplicate the same text.
            if enabled(enc) && (!all || enc == Encoding::Le16) {
                let other = binary_wide_runs(data, enc).filter(move |s| s.chars >= minimum);
                stream = merge_runs(stream, Box::new(other));
            }
        }
    }
    stream
}

fn string_summary(data: &[u8], hint: Option<(Encoding, usize)>) -> (Vec<FoundString>, usize, bool) {
    let mut runs = runs(data, hint, MIN_STRING_CHARS, &[]);
    let entries: Vec<_> = runs
        .by_ref()
        .take(MAX_STRINGS)
        .map(|s| s.display(data, MAX_STRING_CHARS))
        .collect();
    let total = entries.len() + runs.count();
    let clipped = total > entries.len() || entries.iter().any(|s| s.truncated);
    (entries, total, clipped)
}

/// Return matching strings in file order. An empty encoding list uses auto
/// detection, as in the main report. Explicit names are case-insensitive:
/// ASCII, UTF-8, UTF-16LE, UTF-16BE, UTF-32LE, UTF-32BE. A page is limited
/// to 2048 records and 4096 characters per record. Full byte offsets and
/// sizes are retained even for longer strings, and skip counts matching runs.
pub fn string_page(
    data: &[u8],
    skip: usize,
    limit: usize,
    min_chars: usize,
    encodings: &[&str],
) -> StringPage {
    let hint = classify_text(data).map(|(_, enc, n)| (enc, n));
    let mut source = runs(data, hint, min_chars.max(1), encodings).skip(skip);
    let rows = source
        .by_ref()
        .take(limit.min(2048))
        .map(|r| r.display(data, 4096))
        .collect();
    StringPage {
        rows,
        has_more: source.next().is_some(),
    }
}

/// Stream the same matches as [string_page], without allocating a text preview
/// or rescanning earlier pages. The callback receives byte offset, byte length,
/// character count and encoding. Return false to stop (e.g. on cancellation).
/// A true result means all matches were visited. The underlying data is never
/// copied or retained and the reporting APIs keep their established limits.
pub fn visit_strings(
    data: &[u8],
    min_chars: usize,
    encodings: &[&str],
    mut visit: impl FnMut(usize, usize, usize, &'static str) -> bool,
) -> bool {
    let hint = classify_text(data).map(|(_, enc, n)| (enc, n));
    for r in runs(data, hint, min_chars.max(1), encodings) {
        if !visit(r.offset, r.size, r.chars, r.encoding.label()) {
            return false;
        }
    }
    true
}

#[cfg(test)]
#[test]
fn streamed_strings_match_preview_and_honor_cancellation() {
    for data in [
        &b"first\0longer\0t\0h\0i\0r\0d\0\0\0"[..],
        &b"\xff\xfeA\0B\0C\0D\0\0\0E\0F\0G\0H\0"[..],
        "na\u{ef}ve words and accents\nsecond".as_bytes(),
        &[][..],
    ] {
        let expected = string_page(data, 0, 2048, 3, &[]);
        let mut spans = Vec::new();
        assert!(visit_strings(data, 3, &[], |offset, size, n, enc| {
            spans.push((offset, size, n, enc));
            true
        }));
        assert_eq!(
            spans,
            expected
                .rows
                .iter()
                .map(|r| (r.offset, r.size, r.text.chars().count(), r.encoding))
                .collect::<Vec<_>>()
        );
    }
    let mut count = 0;
    assert!(!visit_strings(b"one\0two\0three", 3, &[], |_, _, _, _| {
        count += 1;
        count < 2
    }));
    assert_eq!(count, 2);
}

/// Decode a selected record by Unicode scalar offsets, including text past
/// the page's preview. A row is revalidated against the supplied file bytes.
pub fn string_fragment(
    data: &[u8],
    row: &FoundString,
    skip: usize,
    limit: usize,
) -> Option<String> {
    let bytes = data.get(row.offset..)?.get(..row.size)?;
    let limit = limit.min(65536);
    let text: String = match row.encoding {
        "ASCII" | "UTF-8" => std::str::from_utf8(bytes)
            .ok()?
            .chars()
            .skip(skip)
            .take(limit)
            .collect(),
        label => {
            let enc = [
                Encoding::Le16,
                Encoding::Be16,
                Encoding::Le32,
                Encoding::Be32,
            ]
            .into_iter()
            .find(|e| e.label() == label)?;
            if !bytes.len().is_multiple_of(enc.width()) {
                return None;
            }
            wide_chars(bytes, enc)
                .skip(skip)
                .take(limit)
                .collect::<Option<_>>()?
        }
    };
    text.chars().all(visible).then_some(text)
}

/// A complete, immutable report. The optional text marker is deliberately
/// independent of file-format detection and never changes the scanned bytes.
pub fn analyze(data: &[u8]) -> Analysis {
    let (entropy, entropy_block_size, entropy_blocks, bytes) = distribution(data);
    let text = classify_text(data);
    let hint = text.as_ref().map(|(_, enc, skip)| (*enc, *skip));
    let (strings, strings_total, strings_truncated) = string_summary(data, hint);
    Analysis {
        size: data.len(),
        entropy,
        entropy_block_size,
        entropy_blocks,
        hashes: hashes(data),
        bytes,
        text: text.map(|(info, ..)| info),
        hex_preview: hex_dump(data, 0, PREVIEW_BYTES),
        hex_preview_truncated: data.len() > PREVIEW_BYTES,
        strings,
        strings_total,
        strings_truncated,
    }
}

/// Dedicated DiE console entropy report. These records follow format regions;
/// the fixed-size graph in Analysis remains independently available.
#[derive(Clone, Debug, Serialize)]
pub struct NativeEntropy {
    pub records: Vec<EntropyRegion>,
    pub status: &'static str,
    #[serde(serialize_with = "json_entropy")]
    pub total: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct EntropyRegion {
    #[serde(serialize_with = "json_entropy")]
    pub entropy: f64,
    pub name: String,
    pub offset: usize,
    pub size: usize,
    pub status: &'static str,
}

fn json_entropy<S: serde::Serializer>(value: &f64, s: S) -> Result<S::Ok, S::Error> {
    if value.fract() == 0.0 {
        s.serialize_u64(*value as u64)
    } else {
        s.serialize_f64(*value)
    }
}

fn packing(value: f64) -> &'static str {
    if value >= 6.5 { "packed" } else { "not packed" }
}

impl NativeEntropy {
    pub fn text(&self) -> String {
        let mut output = format!("Total {}: {}\n", qt_number(self.total), self.status);
        for (i, row) in self.records.iter().enumerate() {
            let _ = writeln!(
                output,
                "  {i}|{}|{}|{}|{}: {}",
                row.name,
                row.offset,
                row.size,
                qt_number(row.entropy),
                row.status
            );
        }
        output
    }

    fn delimited(&self, delim: char) -> String {
        let mut output = String::new();
        for (i, row) in self.records.iter().enumerate() {
            let _ = writeln!(
                output,
                "{i}{delim}{}{delim}{}{delim}{}{delim}{}{delim}{}",
                row.name,
                row.offset,
                row.size,
                qt_number(row.entropy),
                row.status
            );
        }
        output
    }

    pub fn csv(&self) -> String {
        self.delimited(';')
    }
    pub fn tsv(&self) -> String {
        self.delimited('\t')
    }

    pub fn xml(&self) -> String {
        let mut output = format!(
            "\n<fileentropy total=\"{}\" status=\"{}\">",
            general(self.total, 16),
            self.status
        );
        for row in &self.records {
            let clean = row
                .name
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;");
            let _ = write!(
                output,
                "\n    <record name=\"{}\" offset=\"{}\" size=\"{}\" entropy=\"{}\" status=\"{}\"/>",
                clean,
                row.offset,
                row.size,
                general(row.entropy, 16),
                row.status
            );
        }
        output.push_str("\n</fileentropy>");
        output
    }
}

// Input-controlled structures can overlap. Bound the total bytes rescanned,
// not just the record count, so a malformed table cannot amplify CPU work.
struct Regions<'a> {
    data: &'a [u8],
    budget: usize,
    report: NativeEntropy,
}

impl Regions<'_> {
    fn push(&mut self, label: &str, offset: usize, n: usize) {
        if self.report.records.len() >= 8192 {
            return;
        }
        let Some(row) = self.data.get(offset..).and_then(|b| b.get(..n)) else {
            return;
        };
        let bits = if n == self.data.len() {
            self.report.total
        } else {
            let Some(left) = self.budget.checked_sub(n) else {
                return;
            };
            self.budget = left;
            entropy(row)
        };
        self.report.records.push(EntropyRegion {
            entropy: bits,
            name: label
                .chars()
                .take(1056)
                .map(|c| if visible(c) { c } else { '\u{fffd}' })
                .collect(),
            offset,
            size: n,
            status: packing(bits),
        });
    }

    fn overlay(&mut self, start: usize) {
        if start < self.data.len() {
            self.push("Overlay", start, self.data.len() - start);
        }
    }

    fn jpeg_scans(&mut self) {
        let b = self.data;
        let mut p = 2usize;
        let mut scan = None;
        while p + 1 < b.len() && self.report.records.len() < 8192 {
            if b[p] != 0xff {
                p += 1;
                continue;
            }
            let marker = b[p + 1];
            if marker == 0xff {
                p += 1;
                continue;
            }
            if marker == 0 || (0xd0..=0xd7).contains(&marker) {
                p += 2;
                continue;
            }
            if let Some(start) = scan.take()
                && p > start
            {
                self.push("Data", start, p - start);
            }
            if marker == 0xd9 {
                self.overlay(p + 2);
                break;
            }
            if matches!(marker, 0x01 | 0xd8) {
                p += 2;
                continue;
            }
            let Some(pair) = b.get(p + 2..p + 4) else {
                break;
            };
            let n = usize::from(u16::from_be_bytes([pair[0], pair[1]]));
            if n < 2 || n > b.len() - p - 2 {
                break;
            }
            p += n + 2;
            if marker == 0xda {
                scan = Some(p);
            }
        }
    }

    fn gzip_parts(&mut self) {
        let b = self.data;
        if b.len() < 18 {
            return;
        }
        let mut p = 10usize;
        if b[3] & 4 != 0 {
            p += 2 + usize::from(u16::from_le_bytes([b[10], b[11]]));
        }
        for flag in [8, 16] {
            if b[3] & flag != 0 {
                let Some(pos) = b.get(p..).and_then(|s| s.iter().position(|&x| x == 0)) else {
                    return;
                };
                p += pos + 1;
            }
        }
        if b[3] & 2 != 0 {
            p += 2;
        }
        if p > b.len() - 8 {
            return;
        }
        self.push("Header", 0, p);
        let stream = deflate_boundary(&b[p..])
            .filter(|&n| n <= b.len() - 8 - p)
            .unwrap_or(b.len() - 8 - p);
        self.push("Stream", p, stream);
        self.push("Footer", p + stream, 8);
        self.overlay(p + stream + 8);
    }

    fn pdf_parts(&mut self) {
        let b = self.data;
        let pos = |needle: &[u8]| memchr::memmem::rfind(b, needle).map(|i| i + needle.len());
        let Some(mut end) = pos(b"startxref")
            .and_then(|_| pos(b"%%EOF"))
            .or_else(|| pos(b"endobj"))
            .or_else(|| b.iter().position(|&x| matches!(x, b'\r' | b'\n')))
        else {
            return;
        };
        while b
            .get(end)
            .is_some_and(|x| matches!(x, b' ' | b'\t' | b'\r' | b'\n'))
        {
            end += 1;
        }
        self.push("Data", 0, end);
        self.overlay(end);
    }

    fn dos_parts(&mut self) {
        let b = self.data;
        let word = |i: usize| {
            b.get(i..i + 2)
                .map(|w| usize::from(u16::from_le_bytes([w[0], w[1]])))
                .unwrap_or(0)
        };
        let header = (word(8) * 16).min(b.len());
        self.push("MSDOS Header", 0, header);
        let last = word(2);
        let pages = word(4);
        let end = if pages > 0 && last <= 512 {
            ((pages - 1) * 512 + if last == 0 { 512 } else { last }).clamp(header, b.len())
        } else {
            b.len()
        };
        if end > header {
            self.push("", header, end - header);
        }
        self.overlay(end);
    }

    /// The default DiE ELF memory map uses physical PT_LOAD records,
    /// including separate alignment padding, never ELF section headers.
    fn elf_segments(&mut self) -> Option<usize> {
        let b = self.data;
        let wide = match b.get(4)? {
            1 => false,
            2 => true,
            _ => return None,
        };
        let be = match b.get(5)? {
            1 => false,
            2 => true,
            _ => return None,
        };
        let read = |at: usize, width: usize| -> Option<usize> {
            let v = b.get(at..)?.get(..width)?;
            let mut word = [0u8; 8];
            if be {
                word[8 - width..].copy_from_slice(v);
                usize::try_from(u64::from_be_bytes(word)).ok()
            } else {
                word[..width].copy_from_slice(v);
                usize::try_from(u64::from_le_bytes(word)).ok()
            }
        };
        let w = if wide { 8 } else { 4 };
        let table = read(24 + w, w)?;
        let step = read(if wide { 54 } else { 42 }, 2)?;
        let count = read(if wide { 56 } else { 44 }, 2)?;
        if table == 0 || step < if wide { 56 } else { 32 } {
            return None;
        }
        let mut last = 0;
        let mut index = 0;
        for i in 0..count.min(1000) {
            let Some(p) = table
                .checked_add(step * i)
                .filter(|p| b.len().saturating_sub(*p) >= step)
            else {
                break;
            };
            if read(p, 4) != Some(1) {
                continue;
            }
            let label = format!("PT_LOAD({index})");
            index += 1;
            let position = read(p + w, w)?;
            if position > b.len() {
                continue;
            }
            let addr = read(p + 2 * w, w)?;
            let bytes = read(p + 4 * w, w)?.min(b.len() - position);
            let align = read(p + if wide { 48 } else { 28 }, w)?.max(1);
            let align = if align.is_power_of_two() { align } else { 1 };
            let delta = position % align;
            if addr % align > 0 && addr % align >= delta {
                self.push(&label, position - delta, delta);
            }
            self.push(&label, position, bytes);
            let end = position + bytes;
            let stop = end
                .checked_next_multiple_of(align)
                .unwrap_or(b.len())
                .min(b.len());
            if stop > end {
                self.push(&label, end, stop - end);
            }
            last = last.max(stop);
        }
        Some(last)
    }

    fn executable(&mut self, info: &crate::formats::FileInfo) {
        let b = self.data;
        let mut end = 0usize;
        if info.format == "PE" {
            let start = read_u32(b, 60)
                .and_then(|v| v.checked_add(24 + 60))
                .and_then(|off| read_u32(b, off))
                .filter(|&n| n > 0 && n <= b.len())
                .or_else(|| {
                    info.sections
                        .iter()
                        .filter(|s| s.size > 0 && s.offset > 0)
                        .map(|s| s.offset)
                        .min()
                })
                .unwrap_or(0);
            if start > 0 {
                self.push("Header", 0, start);
            }
            end = start;
        } else if info.format == "MACHOFAT" {
            self.push("Header", 0, 8);
            end = 8;
        }
        for (i, s) in info.sections.iter().enumerate() {
            if s.size == 0 {
                continue;
            }
            let label = match info.format.as_str() {
                "PE" if s.name.is_empty() => format!("Section ({})", i + 1),
                "PE" => format!("Section ({}) [\"{}\"]", i + 1, s.name),
                "MACHOFAT" => match s.name.as_str() {
                    "x86" => "I386".into(),
                    "x86-64" => "X86_64".into(),
                    other => other.to_ascii_uppercase(),
                },
                _ => s.name.clone(),
            };
            self.push(&label, s.offset, s.size);
            end = end.max(s.offset.saturating_add(s.size));
        }
        if end > 0 {
            self.overlay(end);
        }
    }
}

fn read_u32(data: &[u8], offset: usize) -> Option<usize> {
    let v = data.get(offset..)?.first_chunk::<4>()?;
    Some(u32::from_le_bytes(*v) as usize)
}

// Locate an EOCD with a consistent central-directory range and bounded
// comment. Bytes following a complete ZIP belong to the overlay region.
fn zip_payload_end(b: &[u8]) -> Option<usize> {
    for at in memchr::memmem::rfind_iter(b, b"PK\x05\x06").take(8192) {
        let tail = &b[at..];
        if tail.len() < 22 {
            continue;
        }
        let comment = usize::from(u16::from_le_bytes([tail[20], tail[21]]));
        if 22 + comment > tail.len() {
            continue;
        }
        let size = read_u32(tail, 12)?;
        let start = read_u32(tail, 16)?;
        let zip64 = at >= 20 && b[at - 20..].starts_with(b"PK\x06\x07");
        if zip64
            || (start.checked_add(size) == Some(at)
                && ((size == 0 && at == 0)
                    || (size >= 46 && b[start..].starts_with(b"PK\x01\x02"))))
        {
            return Some(at + 22 + comment);
        }
    }
    None
}

// Find only the input boundary of the first raw DEFLATE stream. Expanded
// bytes are discarded immediately. Cap both CPU work and scratch memory;
// no member is written, retained, recursively parsed, or opened as a path.
fn deflate_boundary(data: &[u8]) -> Option<usize> {
    use flate2::{Decompress, FlushDecompress, Status};
    let mut dec = Decompress::new(false);
    let mut sink = [0u8; 8192];
    let input = &data[..data.len().min(16 * 1024 * 1024)];
    let mut offset = 0;
    for _ in 0..8192 {
        let before = dec.total_out();
        let status = dec
            .decompress(input.get(offset..)?, &mut sink, FlushDecompress::None)
            .ok()?;
        let n = usize::try_from(dec.total_in()).ok()?;
        if status == Status::StreamEnd {
            return Some(n);
        }
        if offset == n && dec.total_out() == before {
            return None;
        }
        offset = n;
    }
    None
}

fn tar_payload_end(b: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    for _ in 0..8192 {
        let row = b.get(offset..)?.first_chunk::<512>()?;
        if row.iter().all(|&x| x == 0) {
            return Some(offset);
        }
        if row.get(257..262) != Some(b"ustar") {
            return None;
        }
        let text = std::str::from_utf8(&row[124..136])
            .ok()?
            .trim_matches(['\0', ' ']);
        let len = usize::from_str_radix(text, 8).ok()?;
        offset = offset
            .checked_add(512)?
            .checked_add(len.checked_next_multiple_of(512)?)?;
        if offset == b.len() {
            return Some(offset);
        }
    }
    None
}

/// DiE's format selection accepts control bytes in a structurally valid
/// UTF-8 stream, unlike the stricter human-readable string preview above.
/// The plain-text path allows single-byte codepages, but not embedded NULs.
fn native_text_start(data: &[u8]) -> Option<usize> {
    let b = &data[..data.len().min(0x4000)];
    if b.is_empty() {
        return None;
    }
    let (_, skip) = encoding_hint(b);
    if skip > 0 {
        return Some(skip);
    }
    if std::str::from_utf8(b).is_ok() {
        return Some(0);
    }
    let mut extended = 0;
    let mut controls = 0;
    for &byte in b {
        match byte {
            0 => {
                controls = b.len();
                break;
            }
            9 | 10 | 13 | 32..=126 => {}
            128..=255 => extended += 1,
            _ => controls += 1,
        }
    }
    if extended * 10 <= b.len() && controls * 20 <= b.len() {
        return Some(0);
    }
    if b.len().is_multiple_of(2)
        && [Encoding::Le16, Encoding::Be16]
            .into_iter()
            .any(|e| wide_chars(b, e).all(|c| c.is_some_and(|c| c != '\0')))
    {
        return Some(0);
    }
    None
}

/// Continue a complete byte histogram from a verified flat-file prefix.
/// The caller has already checked that this region covers the whole file.
/// Use the same ordered reduction as entropy() so formatting is unchanged.
pub fn entropy_with_tail(
    prefix: &[u8],
    mut tail: impl std::io::Read,
    remaining: usize,
) -> std::io::Result<f64> {
    let total_len = prefix
        .len()
        .checked_add(remaining)
        .ok_or_else(|| std::io::Error::other("entropy size overflow"))?;
    if remaining == 0 {
        return Ok(entropy(prefix));
    }
    let mut counts = histogram(prefix);
    let mut buffer = vec![0u8; remaining.min(128 * 1024)];
    let mut left = remaining;
    while left > 0 {
        let n = left.min(buffer.len());
        tail.read_exact(&mut buffer[..n])?;
        for (total, part) in counts.iter_mut().zip(histogram(&buffer[..n])) {
            *total += part;
        }
        left -= n;
    }
    Ok(entropy_of(&counts, total_len))
}

impl NativeEntropy {
    /// Complete a flat prefix report only when its sole region is the
    /// entire sample. More complex layouts always fall back to full input.
    pub fn complete_single_region(
        &mut self,
        prefix: &[u8],
        tail: impl std::io::Read,
        remaining: usize,
    ) -> std::io::Result<bool> {
        let [region] = self.records.as_mut_slice() else {
            return Ok(false);
        };
        if region.offset != 0 || region.size != prefix.len() {
            return Ok(false);
        }
        let bits = entropy_with_tail(prefix, tail, remaining)?;
        self.total = bits;
        self.status = packing(bits);
        region.entropy = bits;
        region.status = self.status;
        region.size = prefix.len() + remaining;
        Ok(true)
    }
}

pub fn native_entropy(data: &[u8], info: &crate::formats::FileInfo) -> NativeEntropy {
    let total = entropy(data);
    let mut out = Regions {
        data,
        budget: data.len().saturating_mul(4).saturating_add(65536),
        report: NativeEntropy {
            records: Vec::new(),
            status: packing(total),
            total,
        },
    };
    let n = data.len();
    let hint = crate::formats::content_hint(data);
    match info.format.as_str() {
        "ELF" => {
            let end = out.elf_segments().unwrap_or(0);
            out.overlay(end);
        }
        "MSDOS" => out.dos_parts(),
        "COM" => out.push("", 0, n),
        "ZIP" | "JAR" | "APK" | "IPA" => {
            let end = zip_payload_end(data).unwrap_or(n);
            out.push("Data", 0, end);
            out.overlay(end);
        }
        "PE" | "MACH" | "MACHOFAT" => out.executable(info),
        "JPEG" => out.jpeg_scans(),
        "PNG" => {
            let mut end = 8;
            for s in &info.sections {
                if let Some(off) = s.offset.checked_sub(8) {
                    out.push(&s.name, off, s.size.saturating_add(12));
                    end = end.max(off.saturating_add(s.size).saturating_add(12));
                }
            }
            if end > 8 {
                out.overlay(end);
            }
        }
        "PDF" => out.pdf_parts(),
        _ if hint == Some("BMP") => {
            if let Some(off) = read_u32(data, 10).filter(|&i| i <= n) {
                let end = read_u32(data, 2)
                    .filter(|&v| v >= off && v <= n)
                    .unwrap_or(n);
                out.push("Header", 0, off);
                out.push("Bitmap Data", off, end - off);
                out.overlay(end);
            }
        }
        _ if data.starts_with(b"RIFF") && n >= 12 => {
            if let Some(end) = read_u32(data, 4)
                .and_then(|i| i.checked_add(8))
                .filter(|&i| i >= 12 && i <= n)
            {
                out.push("Header", 0, 12);
                out.push("RIFF", 0, end);
                out.overlay(end);
            }
        }
        _ if hint == Some("GZIP") => out.gzip_parts(),
        _ if hint == Some("TAR") => {
            if let Some(end) = tar_payload_end(data) {
                out.push("Data", 0, end);
                out.overlay(end);
            }
        }
        "Binary" if n > 0 && matches!(hint, None | Some("XML" | "Rich Text Format" | "Script")) => {
            if let Some(skip) = native_text_start(data) {
                if skip > 0 {
                    out.push("BOM", 0, skip);
                }
                out.push("Text content", skip, n - skip);
            }
        }
        _ => {}
    }
    if out.report.records.is_empty() {
        out.push("Data", 0, n);
    }
    out.report
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_hash_is_exactly_the_corresponding_native_entry() {
        for bytes in [&[][..], b"abc".as_slice(), &[0u8; 511], &[0x51u8; 8193]] {
            let all = native_hash(bytes);
            let fields = all["data"]["Hash"].as_object().unwrap();
            assert_eq!(fields.len(), 7);
            for (name, value) in fields {
                let single = native_hash_values(bytes, Some(&name.to_lowercase()));
                assert_eq!(single, serde_json::json!({(name):value}));
            }
            assert_eq!(native_hash_values(bytes, Some("")), "");
            assert_eq!(native_hash_values(bytes, Some("CRC32")), "");
        }
    }

    #[test]
    fn streamed_entropy_equals_full_result_at_non_aligned_boundaries() {
        let n = crate::formats::INFO_PREFIX;
        for data in [
            vec![0u8; 3 * n + 1],
            b"sample text\n".repeat(4 * n / 12 + 1),
            (0..=255u8).cycle().take(4 * n + 3).collect(),
        ] {
            let (prefix, rest) = data.split_at(n);
            let mut sample = native_entropy(prefix, &crate::formats::inspect(prefix));
            assert!(
                sample
                    .complete_single_region(prefix, rest, rest.len())
                    .unwrap()
            );
            let full = native_entropy(&data, &crate::formats::inspect(&data));
            assert_eq!(sample.total.to_bits(), full.total.to_bits());
            assert_eq!(
                serde_json::to_string(&sample).unwrap(),
                serde_json::to_string(&full).unwrap()
            );
            assert_eq!(sample.text(), full.text());
            assert_eq!(sample.xml(), full.xml());
            assert!(entropy_with_tail(prefix, &rest[..rest.len() - 1], rest.len()).is_err());
        }
        let bom = b"\xef\xbb\xbfHello";
        let mut sample = native_entropy(bom, &crate::formats::inspect(bom));
        assert!(
            !sample
                .complete_single_region(bom, b" next".as_slice(), 5)
                .unwrap()
        );
    }

    #[test]
    fn native_entropy_program_headers_and_archive_overlays() {
        let mut elf = [0u8; 256];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16] = 3;
        elf[18] = 62;
        elf[32] = 64;
        elf[52] = 64;
        elf[54] = 56;
        elf[56] = 1;
        elf[64] = 1;
        elf[96] = 192;
        elf[104] = 192;
        elf[113] = 16;
        let parts = |data: &[u8]| {
            native_entropy(data, &crate::formats::inspect(data))
                .records
                .into_iter()
                .map(|r| (r.name, r.offset, r.size))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            parts(&elf),
            [
                ("PT_LOAD(0)".into(), 0, 192),
                ("PT_LOAD(0)".into(), 192, 64)
            ]
        );
        elf[64] = 4;
        assert_eq!(parts(&elf), [("Overlay".into(), 0, 256)]);
        let mut mz = [0u8; 192];
        mz[..2].copy_from_slice(b"MZ");
        mz[2] = 176;
        mz[4] = 1;
        mz[8] = 4;
        assert_eq!(
            parts(&mz),
            [
                ("MSDOS Header".into(), 0, 64),
                ("".into(), 64, 112),
                ("Overlay".into(), 176, 16)
            ]
        );
        let mut zip = vec![0u8; 28];
        zip[..4].copy_from_slice(b"PK\x05\x06");
        zip[20] = 2;
        assert_eq!(zip_payload_end(&zip), Some(24));
        zip[20] = 17;
        assert_eq!(zip_payload_end(&zip), None);
        // Empty deflate payload followed by the eight-byte footer and extra data.
        let mut gz = [0u8; 25];
        gz[..3].copy_from_slice(b"\x1f\x8b\x08");
        gz[10] = 3;
        assert_eq!(
            parts(&gz),
            [
                ("Header".into(), 0, 10),
                ("Stream".into(), 10, 2),
                ("Footer".into(), 12, 8),
                ("Overlay".into(), 20, 5)
            ]
        );
    }

    #[test]
    fn string_page_accesses_every_run_in_order_and_filters_before_skip() {
        let mut bytes = b"\xffA\0B\0C\0D\0\0\0abc\0one!\0".to_vec();
        for n in 0..700 {
            bytes.extend(format!("line {n:03}\0").as_bytes());
        }
        let first = string_page(&bytes, 0, 2, 4, &[]);
        assert!(first.has_more);
        assert_eq!(first.rows[0].text, "ABCD");
        assert_eq!(first.rows[1].text, "one!");
        let page = string_page(&bytes, 700, 17, 4, &[]);
        assert!(!page.has_more);
        assert_eq!(page.rows.len(), 2);
        assert_eq!(page.rows[0].text, "line 698");
        assert_eq!(page.rows[1].text, "line 699");
        let filtered = string_page(&bytes, 1, 1, 3, &["ascii"]);
        assert_eq!(filtered.rows[0].text, "one!");
        assert!(string_page(&bytes, usize::MAX, 1, 0, &[]).rows.is_empty());
        assert!(string_page(&bytes, 0, 0, 4, &[]).has_more);
        assert!(!string_page(&bytes, 0, 100, 4, &["invalid"]).has_more);
        let full = analyze(&bytes);
        assert_eq!(full.strings_total, 702);
        assert_eq!(
            full.strings,
            string_page(&bytes, 0, MAX_STRINGS, 4, &[]).rows
        );
    }

    #[test]
    fn string_page_recovers_long_text_and_honors_utf_boundaries() {
        let text = "a\u{1f631}".repeat(2200);
        let row = string_page(text.as_bytes(), 0, 1, 3, &["UTF-8"])
            .rows
            .remove(0);
        assert_eq!(row.text.chars().count(), 4096);
        assert!(row.truncated);
        assert_eq!(
            string_fragment(text.as_bytes(), &row, 4397, 3).as_deref(),
            Some("\u{1f631}a\u{1f631}")
        );
        assert!(string_fragment(b"short", &row, 0, 9).is_none());
        let mut encoded = vec![0xfe, 0xff];
        for word in text.encode_utf16() {
            encoded.extend(word.to_be_bytes());
        }
        let wide = string_page(&encoded, 0, 1, 3, &["utf-16be"]).rows.remove(0);
        assert_eq!(wide.offset, 2);
        assert_eq!(wide.size, encoded.len() - 2);
        assert_eq!(
            string_fragment(&encoded, &wide, 4398, 8).as_deref(),
            Some("a\u{1f631}")
        );
        assert!(string_page(&encoded, 0, 2, 1, &["ASCII"]).rows.is_empty());
        assert!(string_page(&encoded, 0, 2, 4401, &[]).rows.is_empty());
    }

    #[test]
    fn string_page_explicit_wide_modes_handle_unaligned_embedded_values() {
        for enc in [
            Encoding::Be16,
            Encoding::Le16,
            Encoding::Be32,
            Encoding::Le32,
        ] {
            let mut data = vec![0xff, 0xff, 0x21];
            for v in b"Test" {
                match enc {
                    Encoding::Le16 => data.extend(u16::from(*v).to_le_bytes()),
                    Encoding::Be16 => data.extend(u16::from(*v).to_be_bytes()),
                    Encoding::Le32 => data.extend(u32::from(*v).to_le_bytes()),
                    Encoding::Be32 => data.extend(u32::from(*v).to_be_bytes()),
                    _ => unreachable!(),
                }
            }
            data.extend([0xff, 0xff]);
            let p = string_page(&data, 0, 16, 4, &[enc.label()]);
            assert_eq!(p.rows.len(), 1);
            let r = &p.rows[0];
            assert_eq!(
                (r.offset, r.size, r.text.as_str()),
                (3, 4 * enc.width(), "Test")
            );
        }
    }

    #[test]
    fn native_entropy_text_classification_distinguishes_ansi_and_binary() {
        for d in [
            &[0; 256][..],
            b"\x01\x07",
            b"caf\xe9 is a word",
            b"\x80\x80",
        ] {
            assert_eq!(native_text_start(d), Some(0));
        }
        let mut compressed = b"\x78\x01\x01\x40\0\xbf\xff".to_vec();
        compressed.extend([b'X'; 64]);
        compressed.extend(adler32(&[b'X'; 64]).to_be_bytes());
        assert_eq!(native_text_start(&compressed), None);
        assert_eq!(
            native_entropy(&compressed, &crate::formats::inspect(&compressed)).records[0].name,
            "Data"
        );
        assert_eq!(native_text_start(&[0xff]), None);
        assert_eq!(native_text_start(b"\xff\xfe\0\0a\0\0\0"), Some(4));
    }

    #[test]
    fn native_entropy_output_and_reference_threshold() {
        let d = b"abc";
        let e = native_entropy(d, &crate::formats::inspect(d));
        assert_eq!(
            e.text(),
            "Total 1.58496: not packed\n  0|Text content|0|3|1.58496: not packed\n"
        );
        assert_eq!(e.csv(), "0;Text content;0;3;1.58496;not packed\n");
        assert_eq!(e.tsv(), "0\tText content\t0\t3\t1.58496\tnot packed\n");
        assert!(
            e.xml()
                .starts_with("\n<fileentropy total=\"1.584962500721156\" status=\"not packed\">")
        );
        assert_eq!(packing(6.5), "packed");
        assert_eq!(packing(6.4999), "not packed");
        let bytes = (0..=255).collect::<Vec<u8>>();
        let e = native_entropy(&bytes, &crate::formats::inspect(&bytes));
        assert_eq!(e.status, "packed");
        assert_eq!(serde_json::to_value(e).unwrap()["total"], 8);
        let empty = native_entropy(&[], &crate::formats::inspect(&[]));
        assert_eq!(
            empty.text(),
            "Total 0: not packed\n  0|Data|0|0|0: not packed\n"
        );
    }

    #[test]
    fn native_entropy_format_regions_and_boundaries() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        // 1x1 grayscale PNG, two bytes in a stored zlib block (filter, sample).
        for (name, payload) in [
            (b"IHDR", &b"\0\0\0\x01\0\0\0\x01\x08\0\0\0\0"[..]),
            (
                b"IDAT",
                &b"\x78\x01\x01\x02\x00\xfd\xff\0\0\0\x02\0\x01"[..],
            ),
            (b"IEND", &b""[..]),
        ] {
            png.extend((payload.len() as u32).to_be_bytes());
            let start = png.len();
            png.extend(name);
            png.extend(payload);
            png.extend(crc32(&png[start..]).to_be_bytes());
        }
        let end = png.len();
        png.extend(b"extra");
        let d = native_entropy(&png, &crate::formats::inspect(&png));
        assert_eq!(d.records.len(), 4);
        for (r, expected) in d.records.iter().zip([
            ("IHDR", 8, 25),
            ("IDAT", 33, 25),
            ("IEND", 58, 12),
            ("Overlay", end, 5),
        ]) {
            assert_eq!((r.name.as_str(), r.offset, r.size), expected);
        }

        let txt = b"\xff\xfeA\0B\0C\0D\0";
        let e = native_entropy(txt, &crate::formats::inspect(txt));
        assert_eq!((e.records[0].name.as_str(), e.records[0].size), ("BOM", 2));
        assert_eq!(
            (e.records[1].name.as_str(), e.records[1].offset),
            ("Text content", 2)
        );
        for n in 0..=png.len() {
            let b = &png[..n];
            let e = native_entropy(b, &crate::formats::inspect(b));
            assert!(e.records.iter().all(|r| r.offset + r.size <= b.len()));
        }
    }

    #[test]
    fn legacy_file_fingerprint_vectors_and_hash_structure() {
        for (raw, expected) in [
            ("", "31d6cfe0d16ae931b73c59d7e0c089c0"),
            ("a", "bde52cb31de33e46245e05fbdbd6fb24"),
            ("abc", "a448017aaf21d8525fc10ae87aa6729d"),
            ("message digest", "d9130a8164549fe818874806e1c7014b"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "d79e1c308aa5bbcdeea8ed63df412da9",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "043f8582f241db351ce627e153e7f0e4",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "e33b4ddc9c38f2199c3e7b164fcc0536",
            ),
        ] {
            assert_eq!(md4(raw.as_bytes()), expected);
        }
        let act = native_hash(b"abc");
        let hash = &act["data"]["Hash"];
        assert_eq!(hash.as_object().unwrap().len(), 7);
        assert_eq!(hash["MD4"], "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(hash["SHA256"], sha256(b"abc"));
        assert!(hash.get("CRC32").is_none());
    }

    #[test]
    fn entropy_console_number_format() {
        assert_eq!(qt_number(1.584962500721156), "1.58496");
        assert_eq!(qt_number(0.4624671161538781), "0.462467");
        assert_eq!(qt_number(0.0000023123448), "2.31234e-06");
        assert_eq!(qt_number(0.0001), "0.0001");
        assert_eq!(qt_number(8.0), "8");
        assert_eq!(qt_number(0.0), "0");
    }

    #[test]
    fn published_hash_vectors() {
        let h = hashes(b"abc");
        assert_eq!(h.md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(h.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            h.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            h.sha512,
            concat!(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
        assert_eq!(h.crc32, "352441c2");
        assert_eq!(h.adler32, "024d0127");
        assert_eq!(
            h.sha224,
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            h.sha384,
            concat!(
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163",
                "1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
            )
        );
        assert_eq!(crc16(b"123456789"), 0x44c2);
        assert_eq!(crc16_with_seed(b"123456789", 0xffff), 0xb4c8);
        assert_eq!(crc16_with_seed(b"", 0), 0);
        assert_eq!(crc32_with_seed(b"123456789", 0), 0xd202d277);
        assert_eq!(crc32_with_seed(b"123456789", 0xffffffff), 0xcbf43926);
        assert_eq!(crc32_with_seed(b"", 0x1234), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        assert_eq!(adler32(b"Wikipedia"), 0x11e60398);
        let all_high = vec![255; 5552 * 3 + 1];
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in &all_high {
            a = (a + u32::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        assert_eq!(adler32(&all_high), (b << 16) | a);
    }

    #[test]
    fn empty_input_is_well_defined() {
        let a = analyze(&[]);
        assert_eq!(a.entropy, 0.0);
        assert_eq!(a.size, 0);
        assert_eq!(a.hashes.crc32, "00000000");
        assert_eq!(a.hashes.adler32, "00000001");
        assert_eq!(a.hashes.md5, "d41d8cd98f00b204e9800998ecf8427e");
        assert!(a.hex_preview.is_empty() && !a.hex_preview_truncated);
        assert!(a.text.is_none() && a.strings.is_empty() && !a.strings_truncated);
        assert!(a.entropy_blocks.is_empty());
    }

    #[test]
    fn entropy_units_and_histogram_are_exact() {
        assert_eq!(entropy(b"aaaa"), 0.0);
        assert_eq!(entropy(b"abba"), 1.0);
        let bytes = (0u8..=255).collect::<Vec<_>>();
        let a = analyze(&bytes);
        assert_eq!(a.entropy, 8.0);
        assert_eq!(a.bytes.histogram, vec![1; 256]);
        assert_eq!(a.bytes.distinct, 256);
        assert_eq!(a.bytes.zero, 1);
        assert_eq!(a.bytes.printable_ascii, 95);
        assert_eq!(a.bytes.high_bit, 128);
        assert!(a.text.is_none());
    }

    #[test]
    fn entropy_bins_cover_exactly_the_full_file() {
        let mut bytes = vec![0; MAX_BLOCKS * PAGE + 3];
        bytes[MAX_BLOCKS * PAGE..].copy_from_slice(b"ABC");
        let (bits, block_size, blocks, summary) = distribution(&bytes);
        assert!(bits > 0.0 && bits < 1.0);
        assert_eq!(bits, entropy(&bytes));
        assert!(blocks.len() <= MAX_BLOCKS);
        assert_eq!(block_size, 2 * PAGE);
        assert_eq!(blocks.last().unwrap().size, 3);
        assert!((blocks.last().unwrap().entropy - 3.0f64.log2()).abs() < 1e-12);
        assert_eq!(blocks.iter().map(|b| b.size).sum::<usize>(), bytes.len());
        assert_eq!(summary.histogram.iter().sum::<usize>(), bytes.len());
        for block in blocks {
            assert_eq!(
                block.entropy,
                entropy(&bytes[block.offset..block.offset + block.size])
            );
        }
    }

    #[test]
    fn string_offsets_and_limits_follow_file_order() {
        let mut bytes = b"\xffA\0B\0C\0D\0\0\0abcd\0abc\0end!".to_vec();
        let a = analyze(&bytes);
        assert_eq!(a.strings_total, 3);
        assert_eq!(a.strings[0].encoding, "UTF-16LE");
        assert_eq!((a.strings[0].offset, a.strings[0].size), (1, 8));
        assert_eq!(a.strings[0].text, "ABCD");
        assert_eq!((a.strings[1].offset, a.strings[1].size), (11, 4));
        assert_eq!(a.strings[2].text, "end!");
        bytes.extend_from_slice(&b"\0abcd".repeat(MAX_STRINGS + 25));
        let a = analyze(&bytes);
        assert_eq!(a.strings.len(), MAX_STRINGS);
        assert_eq!(a.strings_total, MAX_STRINGS + 28);
        assert!(a.strings_truncated && a.hex_preview_truncated);
        assert_eq!(a.strings[0].offset, 1);
        assert!(a.strings.windows(2).all(|p| p[0].offset < p[1].offset));
    }

    #[test]
    fn trimmed_text_keeps_original_byte_count_and_scalar_boundaries() {
        let s = "💡".repeat(MAX_STRING_CHARS + 7);
        let a = analyze(s.as_bytes());
        assert!(a.strings_truncated && a.strings[0].truncated);
        assert_eq!(a.strings[0].text.chars().count(), MAX_STRING_CHARS);
        assert_eq!(a.strings[0].size, s.len());
        assert_eq!(a.strings[0].encoding, "UTF-8");
        assert_eq!(a.text.unwrap().encoding, "UTF-8");
    }

    #[test]
    fn recognizes_bom_text_and_handles_crlf_without_double_counting() {
        for (enc, bom) in [(Encoding::Le16, [255, 254]), (Encoding::Be16, [254, 255])] {
            let mut raw = bom.to_vec();
            for w in "Test💡\r\nCafe".encode_utf16() {
                raw.extend(if enc == Encoding::Le16 {
                    w.to_le_bytes()
                } else {
                    w.to_be_bytes()
                });
            }
            let a = analyze(&raw);
            assert_eq!(
                a.text.unwrap(),
                TextInfo {
                    encoding: enc.label(),
                    bom: true,
                    line_endings: "CRLF"
                }
            );
            assert_eq!(a.strings[0].text, "Test💡");
            assert_eq!((a.strings[0].offset, a.strings[0].size), (2, 12));
            assert_eq!(a.strings[1].offset, 18);
        }
        assert_eq!(
            analyze(b"One\nTwo\rThree").text.unwrap().line_endings,
            "mixed"
        );
        assert_eq!(analyze(b"One\rTwo\r").text.unwrap().line_endings, "CR");
        assert_eq!(analyze(b"one\ntwo\n").text.unwrap().line_endings, "LF");
        let a = analyze(b"\xef\xbb\xbfhello");
        assert_eq!(a.strings[0].offset, 3);
        assert!(a.text.unwrap().bom);
        let a = analyze(b"A\0B\0C\0D\0");
        assert_eq!(a.text.unwrap().encoding, "UTF-16LE");
        assert_eq!(a.strings[0].text, "ABCD");
    }

    #[test]
    fn recognizes_utf32_and_rejects_malformed_text() {
        let mut raw = vec![255, 254, 0, 0];
        for c in "text🚀".chars() {
            raw.extend((c as u32).to_le_bytes());
        }
        let a = analyze(&raw);
        assert_eq!(a.text.unwrap().encoding, "UTF-32LE");
        assert_eq!(a.strings[0].text, "text🚀");
        assert_eq!((a.strings[0].offset, a.strings[0].size), (4, 20));
        for raw in [
            &[255u8, 254, 0, 216][..],
            &[255, 254, 65],
            &[0xef, 0xbb, 0xbf, 0xff],
            &[0x00, 0x00, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert!(analyze(raw).text.is_none());
        }
    }

    #[test]
    fn hex_rows_are_safe_and_preserve_range_offsets() {
        let h = hex_dump(b"\x00A\x1b\xffz", 1, usize::MAX);
        assert!(h.starts_with("00000001  41 1B FF 7A "));
        assert!(h.ends_with("|A..z|"));
        assert!(!h.contains('\u{1b}'));
        assert!(hex_dump(b"abc", usize::MAX, 1).is_empty());
        assert!(hex_dump(b"abc", 1, 0).is_empty());
        assert_eq!(hex_dump(&[0; 17], 0, 17).lines().count(), 2);
    }

    #[test]
    fn large_file_fingerprints_preserve_all_algorithm_results() {
        let data: Vec<_> = (0..256).map(|x| x as u8).collect::<Vec<_>>().repeat(16384);
        assert_eq!(
            fingerprints(&data),
            [
                md4(&data),
                md5(&data),
                sha1(&data),
                sha224(&data),
                sha256(&data),
                sha384(&data),
                sha512(&data)
            ]
        );
    }

    #[test]
    fn fast_checksum_matches_independent_bitwise_algorithm() {
        let mut random = 0x1234_5678u32;
        let random_bytes: Vec<_> = (0..4099)
            .map(|_| {
                random ^= random << 13;
                random ^= random >> 17;
                random ^= random << 5;
                random as u8
            })
            .collect();
        for bytes in [&random_bytes[..], &[0; 4099], &[255; 4099]] {
            for len in (0..20).chain(1021..1029).chain(4093..=4099) {
                let input = &bytes[..len];
                for seed in [0, 0xffff, 0x8001, 0xa53c] {
                    let mut raw = seed;
                    for &byte in input {
                        raw ^= u16::from(byte);
                        for _ in 0..8 {
                            raw = (raw >> 1) ^ if raw & 1 == 0 { 0 } else { 0xa001 };
                        }
                    }
                    assert_eq!(
                        crc16_with_seed(input, seed),
                        if len == 0 { 0 } else { !raw }
                    );
                }
            }
        }
    }

    #[test]
    fn arbitrary_truncated_inputs_never_leak_controls_or_invalid_ranges() {
        let mut state = 0xcafeu32;
        let mut buf = vec![];
        for n in 0..=200 {
            let a = analyze(&buf);
            assert_eq!(a.size, n);
            assert!(a.entropy.is_finite() && (0.0..=8.0).contains(&a.entropy));
            for found in a.strings {
                assert!(found.offset + found.size <= n);
                assert!(found.text.chars().all(visible));
            }
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            buf.push((state >> 24) as u8);
        }
    }
}
