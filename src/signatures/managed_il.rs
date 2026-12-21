//! Structural CIL queries for the native PE rule interface. IL is only
//! inspected as data. No resolver, runtime, control flow, or emulation.
use super::{FileInfo, Host, Metadata, ParseResult, alive, read16, read32};

#[derive(Debug, Default)]
pub(super) struct Body {
    pub(super) start: usize,
    pub(super) len: usize,
    pub(super) locals: u32,
    pub(super) has_eh: bool,
}

impl Metadata {
    fn mapped_region<'a>(
        &self,
        data: &'a [u8],
        info: &FileInfo,
        rva: u32,
    ) -> Option<(usize, &'a [u8])> {
        if rva == 0 {
            return None;
        }
        if (rva as usize) < self.headers {
            return Some((
                rva as usize,
                data.get(rva as usize..self.headers.min(data.len()))?,
            ));
        }
        let address = self.base.checked_add(u64::from(rva))?;
        for s in info.sections.iter().take(4096) {
            let Some(delta) = address
                .checked_sub(s.address)
                .and_then(|d| usize::try_from(d).ok())
            else {
                continue;
            };
            if delta >= s.size {
                continue;
            }
            let start = s.offset.checked_add(delta)?;
            let available = (s.size - delta).min(data.len().checked_sub(start)?);
            return Some((start, data.get(start..start.checked_add(available)?)?));
        }
        None
    }
    fn token_valid(&self, data: &[u8], token: u32, local: bool) -> bool {
        let table = (token >> 24) as usize;
        let allowed = if local {
            table == 17
        } else {
            matches!(table, 1 | 2 | 27)
        };
        allowed && self.row(data, table, (token & 0xffffff) as usize).is_some()
    }
    pub(super) fn body(&self, data: &[u8], info: &FileInfo, row: &[u8]) -> Option<Body> {
        let rva = read32(row, 0)?;
        if read16(row, 4)? & 7 != 0 || read16(row, 6)? & 0x2000 != 0 {
            return None;
        }
        let (raw, span) = self.mapped_region(data, info, rva)?;
        let first = *span.first()?;
        let (header, len, locals, mut more) = match first & 3 {
            2 => (1, usize::from(first >> 2), 0, false),
            3 if rva & 3 == 0 => {
                let flags = read16(span, 0)?;
                if flags >> 12 != 3 || flags & 0x0fe4 != 0 {
                    return None;
                }
                let locals = read32(span, 8)?;
                if locals != 0 && !self.token_valid(data, locals, true) {
                    return None;
                }
                (12, read32(span, 4)? as usize, locals, flags & 8 != 0)
            }
            _ => return None,
        };
        if len > 16 * 1024 * 1024 || header + len > span.len() {
            return None;
        }
        let (mut end, mut sections, mut clauses) = (header + len, 0usize, 0usize);
        while more {
            end = end.checked_add(3)? & !3;
            sections += 1;
            if sections > 64 {
                return None;
            }
            let table = span.get(end..)?;
            let tag = read32(table, 0)?;
            if tag & 0x3f != 1 {
                return None;
            }
            let fat = tag & 0x40 != 0;
            more = tag & 0x80 != 0;
            let n = (tag >> 8) as usize;
            if !fat && n > 255 {
                return None;
            }
            let step = if fat { 24 } else { 12 };
            if n < 4 || n > table.len() || (n - 4) % step != 0 {
                return None;
            }
            clauses += (n - 4) / step;
            if clauses > 4096 {
                return None;
            }
            for clause in table[4..n].chunks_exact(step) {
                let (flags, try_start, try_len, handler_start, handler_len, extra) = if fat {
                    (
                        read32(clause, 0)?,
                        read32(clause, 4)?,
                        read32(clause, 8)?,
                        read32(clause, 12)?,
                        read32(clause, 16)?,
                        read32(clause, 20)?,
                    )
                } else {
                    (
                        read16(clause, 0)? as u32,
                        read16(clause, 2)? as u32,
                        clause[4] as u32,
                        read16(clause, 5)? as u32,
                        clause[7] as u32,
                        read32(clause, 8)?,
                    )
                };
                if !matches!(flags, 0 | 1 | 2 | 4)
                    || try_start.checked_add(try_len)? > len as u32
                    || handler_start.checked_add(handler_len)? > len as u32
                    || (flags == 1 && extra >= len as u32)
                    || (flags == 0 && !self.token_valid(data, extra, false))
                {
                    return None;
                }
            }
            end = end.checked_add(n)?;
        }
        Some(Body {
            start: raw.checked_add(header)?,
            len,
            locals,
            has_eh: sections > 0,
        })
    }

    pub(super) fn called_by(&self, host: &Host, callee: usize, caller: usize) -> ParseResult<bool> {
        if callee == 0 || callee > self.tables[6].rows {
            return Ok(false);
        }
        let Some(row) = self.row(&host.bytes, 6, caller) else {
            return Ok(false);
        };
        let Some(body) = self.body(&host.bytes, &host.info, row) else {
            return Ok(false);
        };
        let Some(code) = host.bytes.get(body.start..body.start + body.len) else {
            return Ok(false);
        };
        contains_reference(code, 0x06000000 | callee as u32, || alive(host))
    }
}

/// Operand widths from ECMA-335 III. A byte equal to the call opcode inside
/// another instruction's operand is not a call. Reject malformed tails too.
fn contains_reference(
    mut code: &[u8],
    token: u32,
    mut check: impl FnMut() -> ParseResult<()>,
) -> ParseResult<bool> {
    let mut matched = false;
    let mut count = 0usize;
    while let Some((&opcode, rest)) = code.split_first() {
        if count & 1023 == 0 {
            check()?;
        }
        count += 1;
        code = rest;
        let width = match opcode {
            0xfe => {
                let Some((&second, rest)) = code.split_first() else {
                    return Ok(false);
                };
                code = rest;
                match second {
                    0..=5 | 0x0f | 0x11 | 0x13 | 0x14 | 0x17 | 0x18 | 0x1a | 0x1d | 0x1e => 0,
                    6 | 7 | 0x15 | 0x16 | 0x1c => 4,
                    9..=14 => 2,
                    0x12 | 0x19 => 1,
                    _ => return Ok(false),
                }
            }
            0x00..=0x0d
            | 0x14..=0x1e
            | 0x25
            | 0x26
            | 0x2a
            | 0x46..=0x6e
            | 0x76
            | 0x7a
            | 0x82..=0x8b
            | 0x8e
            | 0x90..=0xa2
            | 0xb3..=0xba
            | 0xc3
            | 0xd1..=0xdc
            | 0xdf
            | 0xe0 => 0,
            0x0e..=0x13 | 0x1f | 0x2b..=0x37 | 0xde => 1,
            0x20
            | 0x22
            | 0x27..=0x29
            | 0x38..=0x44
            | 0x6f..=0x75
            | 0x79
            | 0x7b..=0x81
            | 0x8c
            | 0x8d
            | 0x8f
            | 0xa3..=0xa5
            | 0xc2
            | 0xc6
            | 0xd0
            | 0xdd => 4,
            0x21 | 0x23 => 8,
            0x45 => {
                let Some(entries) = read32(code, 0).filter(|v| *v <= 65536) else {
                    return Ok(false);
                };
                4 + 4 * entries as usize
            }
            _ => return Ok(false),
        };
        if matches!(opcode, 0x28 | 0x6f) && read32(code, 0) == Some(token) {
            matched = true;
        }
        let Some(next) = code.get(width..) else {
            return Ok(false);
        };
        code = next;
    }
    Ok(matched)
}

#[cfg(test)]
mod tests {
    #[test]
    fn method_tokens_are_instruction_aligned() {
        let hit = |s: &[u8]| super::contains_reference(s, 0x06000002, || Ok(())).unwrap();
        assert!(hit(&[0x28, 2, 0, 0, 6, 0x2a]));
        assert!(hit(&[0x6f, 2, 0, 0, 6, 0x2a]));
        assert!(!hit(&[0x21, 0x28, 2, 0, 0, 6, 0, 0, 0, 0x2a]));
        assert!(!hit(&[0x28, 2, 0, 0, 6, 0xfe]));
        assert!(!hit(&[0x45, 0xff, 0xff, 0xff, 0xff]));
    }
}
