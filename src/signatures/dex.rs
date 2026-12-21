//! DEX string_ids and type_ids membership, matching XDEX's map-list view.
//! Only index ranges are stored; neither arbitrary bytes nor header lookalikes
//! count as string records. No class loading or inspection of method bodies.
use std::ops::Range;

pub(super) struct Index {
    strings: Vec<Range<usize>>,
    types: Vec<usize>,
}
impl Index {
    pub(super) fn parse(data: &[u8]) -> Option<Self> {
        if data.get(..4)? != b"dex\n" {
            return None;
        }
        let big = match data.get(40..44)? {
            [0x78, 0x56, 0x34, 0x12] => false,
            [0x12, 0x34, 0x56, 0x78] => true,
            _ => return None,
        };
        let word = |at: usize| -> Option<usize> {
            let b = data.get(at..)?.first_chunk::<4>()?;
            Some(
                (if big {
                    u32::from_be_bytes(*b)
                } else {
                    u32::from_le_bytes(*b)
                }) as usize,
            )
        };
        let map = word(52)?;
        if map < 0x70 {
            return None;
        }
        let n = word(map)?;
        if n > 4096 {
            return None;
        }
        let mut tables = [None, None];
        for i in 0..n {
            let p = map.checked_add(4 + i * 12)?;
            let rec = data.get(p..)?.first_chunk::<12>()?;
            let k = if big {
                u16::from_be_bytes([rec[0], rec[1]])
            } else {
                u16::from_le_bytes([rec[0], rec[1]])
            };
            if k == 1 || k == 2 {
                let (count, offset) = (word(p + 4)?, word(p + 8)?);
                if count > 1_048_576 || count > data.len().checked_sub(offset)? / 4 {
                    return None;
                }
                tables[k as usize - 1].get_or_insert((count, offset));
            }
        }
        let (ns, sp) = tables[0].unwrap_or_default();
        let (nt, tp) = tables[1].unwrap_or_default();
        let base = word(108)?;
        let end = base.checked_add(word(104)?)?;
        data.get(base..end)?;
        let mut strings = Vec::with_capacity(ns);
        // Cap total string bytes inspected even for repeated overlapping offsets.
        let mut budget = 64 * 1024 * 1024usize;
        for i in 0..ns {
            let mut p = word(sp + 4 * i)?;
            if p < base || p >= end {
                return None;
            }
            for j in 0..5 {
                let b = *data.get(p)?;
                p += 1;
                if b & 0x80 == 0 {
                    break;
                }
                if j == 4 {
                    return None;
                }
            }
            let bytes = data.get(p..end)?;
            let size = memchr::memchr(0, &bytes[..bytes.len().min(budget)])?;
            budget = budget.checked_sub(size + 1)?;
            strings.push(p..p + size);
        }
        let mut types = Vec::with_capacity(nt);
        for i in 0..nt {
            let idx = word(tp + 4 * i)?;
            if idx < ns {
                types.push(idx);
            }
        }
        Some(Self { strings, types })
    }
    pub(super) fn contains(&self, data: &[u8], query: &str, type_only: bool) -> bool {
        // DEX strings use modified UTF-8 (encoded NUL and surrogate pairs).
        let mut needle = Vec::with_capacity(query.len());
        for v in query.encode_utf16() {
            match v {
                1..=0x7f => needle.push(v as u8),
                0 | 0x80..=0x7ff => needle.extend([0xc0 | (v >> 6) as u8, 0x80 | (v & 63) as u8]),
                _ => needle.extend([
                    0xe0 | (v >> 12) as u8,
                    0x80 | ((v >> 6) & 63) as u8,
                    0x80 | (v & 63) as u8,
                ]),
            }
        }
        let matches = |r: &Range<usize>| data.get(r.clone()) == Some(needle.as_slice());
        if type_only {
            self.types.iter().any(|&i| matches(&self.strings[i]))
        } else {
            self.strings.iter().any(matches)
        }
    }
}

// XDEX hashes the map item's type sequence, serialized little endian,
// not the raw offsets, counts, reserved words or the entire map blob.
pub(super) fn map_hash(data: &[u8]) -> Option<u32> {
    let big = match data.get(40..44)? {
        [0x78, 0x56, 0x34, 0x12] => false,
        [0x12, 0x34, 0x56, 0x78] => true,
        _ => return None,
    };
    let number = |b: &[u8]| -> Option<usize> {
        let v = *b.first_chunk::<4>()?;
        Some(
            (if big {
                u32::from_be_bytes(v)
            } else {
                u32::from_le_bytes(v)
            }) as usize,
        )
    };
    let at = number(data.get(52..)?)?;
    if at < 112 {
        return None;
    }
    let count = number(data.get(at..)?)?;
    if count > 4096 {
        return None;
    }
    let entries = data.get(at.checked_add(4)?..)?.get(..count * 12)?;
    let mut hash = crc32fast::Hasher::new();
    for row in entries.chunks_exact(12) {
        if big {
            hash.update(&[row[1], row[0]])
        } else {
            hash.update(&row[..2])
        }
    }
    Some(hash.finalize())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn set(d: &mut [u8], pos: usize, value: u32) {
        d[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
    }
    #[test]
    fn header_only_map_matches_pinned_dex() {
        let mut d = vec![0; 140];
        d[..8].copy_from_slice(b"dex\n035\0");
        for (off, value) in [
            (40, 0x12345678),
            (52, 112),
            (104, 28),
            (108, 112),
            (112, 2),
            (120, 1),
            (128, 0x1000),
            (132, 1),
            (136, 112),
        ] {
            set(&mut d, off, value);
        }
        assert_eq!(map_hash(&d), Some(0x3cf3cf78));
        assert!(!Index::parse(&d).unwrap().contains(&d, "dex", false));
        assert!(map_hash(&d[..139]).is_none());
        set(&mut d, 112, u32::MAX);
        assert!(map_hash(&d).is_none());
        assert!(Index::parse(&d).is_none());
    }
    #[test]
    fn string_pool_and_type_ids_are_distinct() {
        let mut d = vec![0; 168];
        d[..8].copy_from_slice(b"dex\n035\0");
        for (off, value) in [
            (40, 0x12345678),
            (52, 112),
            (104, 16),
            (108, 152),
            (112, 2),
            (116, 1),
            (120, 2),
            (124, 140),
            (128, 2),
            (132, 1),
            (136, 148),
            (140, 152),
            (144, 157),
            (148, 1),
        ] {
            set(&mut d, off, value);
        }
        d[152..162].copy_from_slice(b"\x03abc\0\x03La;\0");
        let index = Index::parse(&d).unwrap();
        assert!(index.contains(&d, "abc", false));
        assert!(!index.contains(&d, "abc", true));
        assert!(index.contains(&d, "La;", true));
        assert!(!index.contains(&d, "ab", false));
        set(&mut d, 140, 0x7fff_ffff);
        assert!(Index::parse(&d).is_none());
    }
}
