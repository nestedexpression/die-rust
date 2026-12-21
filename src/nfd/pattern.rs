//! NFD data-table signature grammar. No disassembly and no execution:
//! relative and absolute markers translate an on-disk read cursor only.
use crate::formats::FileInfo;

#[derive(Debug)]
enum Step {
    Byte(u8, u8),
    Relative(usize),
    Address(usize),
}

#[derive(Debug)]
pub(super) struct Pattern {
    steps: Vec<Step>,
    // Longest fixed run in the initial linear span, used for section scans.
    anchor: Vec<u8>,
    anchor_position: usize,
}

fn nibble(x: u8) -> Option<(u8, u8)> {
    match x {
        b'0'..=b'9' => Some((x - b'0', 15)),
        b'a'..=b'f' => Some((x - b'a' + 10, 15)),
        b'A'..=b'F' => Some((x - b'A' + 10, 15)),
        b'.' | b'?' => Some((0, 0)),
        _ => None,
    }
}

impl Pattern {
    pub(super) fn compile(source: &str) -> Result<Self, String> {
        let bytes = source.as_bytes();
        let mut steps = Vec::new();
        let mut i = 0;
        let mut literal = false;
        while let Some(&c) = bytes.get(i) {
            if c == b'\'' {
                // Older signatures allow a quote to extend to end of input.
                literal = !literal;
                i += 1;
            } else if literal {
                steps.push(Step::Byte(c, 255));
                i += 1;
            } else if c.is_ascii_whitespace() {
                i += 1;
            } else if matches!(c, b'$' | b'#') {
                let start = i;
                while bytes.get(i) == Some(&c) {
                    i += 1;
                }
                let n = i - start;
                if !matches!(n, 2 | 4 | 8 | 16) {
                    return Err("invalid offset marker width".into());
                }
                steps.push(if c == b'$' {
                    Step::Relative(n / 2)
                } else {
                    Step::Address(n / 2)
                });
            } else {
                let (a, ma) = nibble(c).ok_or("invalid hex digit")?;
                let (b, mb) = bytes
                    .get(i + 1)
                    .copied()
                    .and_then(nibble)
                    .ok_or("incomplete hex byte")?;
                steps.push(Step::Byte((a << 4) | b, (ma << 4) | mb));
                i += 2;
            }
        }
        if steps.is_empty() {
            return Err("empty byte signature".into());
        }
        let mut current = Vec::new();
        let mut anchor = Vec::new();
        let mut anchor_position = 0;
        for (i, step) in steps.iter().enumerate() {
            match step {
                Step::Byte(b, 255) => {
                    current.push(*b);
                    if current.len() > anchor.len() {
                        anchor.clone_from(&current);
                        anchor_position = i + 1 - current.len();
                    }
                }
                Step::Byte(..) => current.clear(),
                _ => break,
            }
        }
        Ok(Self {
            steps,
            anchor,
            anchor_position,
        })
    }

    #[cfg(test)]
    pub(super) fn first_byte(&self) -> (u8, u8) {
        if let Some(Step::Byte(value, mask)) = self.steps.first() {
            (*value, *mask)
        } else {
            (0, 0)
        }
    }

    pub(super) fn matches(&self, data: &[u8], info: &FileInfo, offset: usize) -> bool {
        self.try_match(data, info, offset).is_some()
    }

    fn try_match(&self, data: &[u8], info: &FileInfo, mut p: usize) -> Option<()> {
        for op in &self.steps {
            match *op {
                Step::Byte(value, mask) => {
                    if *data.get(p)? & mask != value {
                        return None;
                    }
                    p += 1;
                }
                Step::Address(w) | Step::Relative(w) => {
                    let end = p.checked_add(w)?;
                    let bytes = data.get(p..end)?;
                    let mut raw = [0u8; 8];
                    raw[..w].copy_from_slice(bytes);
                    let value = u64::from_le_bytes(raw);
                    if matches!(op, Step::Relative(_)) {
                        let shift = 64 - w * 8;
                        let delta = ((value << shift) as i64) >> shift;
                        let displacement = delta.checked_add(w as i64)?;
                        if matches!(info.format.as_str(), "COM" | "MSDOS") {
                            p = (p & !0xffff)
                                | usize::from((p as u16).wrapping_add(displacement as u16));
                        } else {
                            let address = info
                                .offset_to_address(p)?
                                .checked_add_signed(displacement)?;
                            p = info.address_to_offset(address)?;
                        }
                    } else {
                        p = info.address_to_offset(value)?;
                    }
                    if p > data.len() {
                        return None;
                    }
                }
            }
        }
        Some(())
    }

    pub(super) fn find(
        &self,
        data: &[u8],
        info: &FileInfo,
        offset: usize,
        size: usize,
    ) -> Option<usize> {
        let end = offset.checked_add(size)?;
        let slice = data.get(offset..end)?;
        if self.anchor.is_empty() {
            return None;
        }
        for hit in memchr::memmem::find_iter(slice, &self.anchor) {
            let Some(start) = hit.checked_sub(self.anchor_position) else {
                continue;
            };
            let pos = offset.checked_add(start)?;
            if self.matches(&data[..end], info, pos) {
                return Some(pos);
            }
        }
        None
    }
}
