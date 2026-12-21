//! Classification only: compare a few fixed, bounded PE header fields against
//! DiE's encoded-header signatures. No keys, reconstructed bytes, executable
//! images, or extraction functions are exposed. A match is a category label.
//!
//! The reference XBinary::scanBufferForEncryptedPe recognizes three arithmetic
//! relationships between a known header byte and the corresponding reserved
//! (zero) byte in a small range of repetition periods.
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy)]
enum Relation {
    Xor,
    Add,
    Reverse,
}
impl Relation {
    fn label(self) -> &'static str {
        match self {
            Self::Xor => "XOR-XNOR",
            Self::Add => "ADD-SUB",
            Self::Reverse => "SUB-REV",
        }
    }
    fn diff(self, byte: u8, reserved: u8) -> u8 {
        match self {
            Self::Xor => byte ^ reserved,
            Self::Add => byte.wrapping_sub(reserved),
            Self::Reverse => reserved.wrapping_sub(byte),
        }
    }
}

// Offset within the reserved part of the DOS header with the same phase as
// the field under examination. Periods outside 1..=20 are not candidates.
const fn reserved(at: usize, n: usize) -> usize {
    40 + (at + n * 40 - 40) % n
}

fn plausible_header(bytes: &[u8], n: usize, relation: Relation) -> bool {
    let field = |at| relation.diff(bytes[at], bytes[reserved(at, n)]);
    let word = |at| u16::from_le_bytes([field(at), field(at + 1)]);
    let pe = u32::from_le_bytes([field(60), field(61), field(62), 0]) as usize;
    pe > 0x40
        && pe < bytes.len() - 0x20
        && word(pe) == 0x4550
        && word(pe + 2) == 0
        && matches!(word(pe + 24), 0x10b | 0x20b)
        && (1..=48).contains(&word(pe + 6))
        && word(pe + 22) & 2 != 0
}

/// The same pairs of reserved zero bytes often cover multiple periods.
/// Group the first comparisons so arbitrary non-header data is cheap.
const fn zero_masks() -> [u32; 20] {
    let mut out = [0u32; 20];
    let mut n = 1;
    while n <= 20 {
        out[reserved(3, n) - 40] |= 1 << (n - 1);
        n += 1;
    }
    out
}
const ZERO_MASKS: [u32; 20] = zero_masks();
const ZERO_POSITIONS: [usize; 10] = [40, 41, 42, 43, 45, 47, 48, 51, 54, 57];

pub(super) fn classify(
    data: &[u8],
    cancel: Option<&AtomicBool>,
) -> Result<&'static str, &'static str> {
    for start in 0..data.len().saturating_sub(0x100) {
        if start & 0x3fff == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("scan cancelled");
        }
        let h = &data[start..];
        if (h[0] == b'M' && h[1] == b'Z') || h[..64].iter().all(|&b| b == h[0]) {
            continue;
        }
        let mut periods = 0u32;
        for at in ZERO_POSITIONS {
            if h[3] == h[at] {
                periods |= ZERO_MASKS[at - 40];
            }
        }
        while periods != 0 {
            let n = 1 + periods.trailing_zeros() as usize;
            periods &= periods - 1;
            if h[63] != h[reserved(63, n)] {
                continue;
            }
            let a = h[reserved(0, n)];
            let b = h[reserved(1, n)];
            let is_m = |mode: Relation| mode.diff(h[0], a) == b'M';
            let is_z = |mode: Relation| mode.diff(h[1], b) == b'Z';
            let mode = if is_m(Relation::Xor) && is_z(Relation::Xor) {
                Relation::Xor
            } else if is_m(Relation::Add) {
                Relation::Add
            } else if is_m(Relation::Reverse) {
                Relation::Reverse
            } else {
                continue;
            };
            if is_z(mode) && plausible_header(h, n, mode) {
                return Ok(mode.label());
            }
        }
    }
    Ok("")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_plain_and_short_images() {
        for size in [0, 1, 63, 64, 150, 255, 256, 257, 1024] {
            assert_eq!(classify(&vec![0xff; size], None), Ok(""));
        }
        let mut common = [0u8; 1024];
        common[..2].copy_from_slice(b"MZ");
        common[60] = 128;
        common[128..132].copy_from_slice(b"PE\0\0");
        assert_eq!(classify(&common, None), Ok(""));
        assert_eq!(
            classify(&common, Some(&AtomicBool::new(true))),
            Err("scan cancelled")
        );
    }
    #[test]
    fn reserved_windows_are_consistent() {
        for n in 1..=20 {
            let i = reserved(3, n);
            assert!(ZERO_POSITIONS.contains(&i));
            assert_ne!(ZERO_MASKS[i - 40] & (1 << (n - 1)), 0);
            for at in [0, 1, 3, 60, 61, 62, 63, 128, 255, 1_000] {
                let p = reserved(at, n);
                assert!((40..60).contains(&p));
                assert_eq!(p % n, at % n);
            }
        }
    }
}
