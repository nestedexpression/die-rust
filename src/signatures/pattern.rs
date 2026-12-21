//! DiE signature grammar. Never executes machine code; control-flow tokens
//! only adjust an index into the read-only byte array.
use memchr::memmem;
#[derive(Clone, Debug)]
enum Token {
    Byte(u8, u8),
    Nonzero,
    Printable(bool),
    NonTextNonzero,
    Jump(usize),
    Address(usize),
    AtLeast(u8),
}

#[derive(Clone, Debug)]
pub(super) struct Pattern {
    tokens: Vec<Token>,
    // Longest fixed run before the first control-flow token.
    anchor: Vec<u8>,
    anchor_offset: usize,
}

fn nibble(c: u8) -> Option<(u8, u8)> {
    match c {
        b'.' | b'?' => Some((0, 0)),
        _ => Some(((c as char).to_digit(16)? as u8, 15)),
    }
}

impl Pattern {
    pub(super) fn parse(text: &str) -> Option<Pattern> {
        if text.len() > 64 * 1024 {
            return None;
        }
        let bytes = text.as_bytes();
        let mut i = 0;
        let mut tokens = Vec::new();
        while i < bytes.len() {
            let a = bytes[i];
            if a.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if a == b'\'' {
                i += 1;
                let end = bytes[i..].iter().position(|&b| b == b'\'')? + i;
                if end == i {
                    return None;
                }
                tokens.extend(bytes[i..end].iter().map(|&b| Token::Byte(b, 255)));
                i = end + 1;
                continue;
            }
            if a == b'$' || a == b'#' {
                let start = i;
                while bytes.get(i) == Some(&a) {
                    i += 1;
                }
                let n = i - start;
                if !matches!(n, 2 | 4 | 8 | 16) {
                    return None;
                }
                tokens.push(if a == b'$' {
                    Token::Jump(n / 2)
                } else {
                    Token::Address(n / 2)
                });
                continue;
            }
            let delta = a == b'+';
            i += usize::from(delta);
            let pair = bytes.get(i..i + 2)?;
            let tok = match pair {
                b"**" => Token::Nonzero,
                b"!!" => Token::Printable(false),
                b"%%" => Token::Printable(true),
                b"__" => Token::NonTextNonzero,
                _ => {
                    let (hi, hm) = nibble(pair[0])?;
                    let (lo, lm) = nibble(pair[1])?;
                    if delta && (hm != 15 || lm != 15) {
                        return None;
                    }
                    if delta {
                        Token::AtLeast(hi * 16 + lo)
                    } else {
                        Token::Byte(hi * 16 + lo, hm * 16 + lm)
                    }
                }
            };
            tokens.push(tok);
            i += 2;
        }
        if tokens.is_empty() {
            return None;
        }
        let (mut anchor, mut anchor_offset, mut run) = (Vec::new(), 0usize, Vec::new());
        let mut best = (0, 0);
        for (i, t) in tokens.iter().enumerate() {
            match t {
                Token::Byte(b, 255) => {
                    run.push(*b);
                    if run.len() > best.1 {
                        best = (i + 1 - run.len(), run.len());
                    }
                }
                Token::Jump(_) | Token::Address(_) => break,
                _ => run.clear(),
            }
        }
        if best.1 != 0 {
            anchor_offset = best.0;
            anchor.extend(
                tokens[best.0..best.0 + best.1]
                    .iter()
                    .filter_map(|t| match t {
                        Token::Byte(b, 255) => Some(*b),
                        _ => None,
                    }),
            );
        }
        Some(Pattern {
            tokens,
            anchor,
            anchor_offset,
        })
    }

    pub(super) fn matches(
        &self,
        bytes: &[u8],
        mut at: usize,
        end: usize,
        big: bool,
        map: &impl Fn(u64) -> Option<usize>,
    ) -> bool {
        if end > bytes.len() || at >= end {
            return false;
        }
        let mut limit = end;
        for t in &self.tokens {
            if at >= limit {
                return false;
            }
            let value = bytes[at];
            let matched = match *t {
                Token::Byte(v, mask) => value & mask == v,
                Token::Nonzero => value != 0,
                Token::Printable(b) => (0x20..=0x7e).contains(&value) == b,
                Token::NonTextNonzero => value != 0 && !(0x20..=0x7e).contains(&value),
                Token::AtLeast(v) => value >= v,
                Token::Jump(n) | Token::Address(n) => {
                    if n > limit - at {
                        return false;
                    }
                    let mut raw = 0u64;
                    for k in 0..n {
                        let shift = if big { n - 1 - k } else { k };
                        raw |= (bytes[at + k] as u64) << (shift * 8);
                    }
                    let dest = if matches!(t, Token::Jump(_)) {
                        let shift = 64 - n * 8;
                        let rel = ((raw << shift) as i64) >> shift;
                        isize::try_from(rel)
                            .ok()
                            .and_then(|d| (at + n).checked_add_signed(d))
                    } else {
                        map(raw)
                    };
                    match dest {
                        Some(pos) if pos < bytes.len() => {
                            at = pos;
                            limit = bytes.len();
                            continue;
                        }
                        _ => return false,
                    }
                }
            };
            if !matched {
                return false;
            }
            at += 1;
        }
        true
    }

    pub(super) fn find(
        &self,
        bytes: &[u8],
        start: usize,
        end: usize,
        big: bool,
        map: &impl Fn(u64) -> Option<usize>,
    ) -> Option<usize> {
        let span = bytes.get(start..end)?;
        if self.anchor.is_empty() {
            return (start..end).find(|&at| self.matches(bytes, at, end, big, map));
        }
        let search = memmem::Finder::new(&self.anchor);
        let mut cursor = self.anchor_offset;
        while cursor < span.len() {
            let found = cursor + search.find(&span[cursor..])?;
            let at = start + found - self.anchor_offset;
            if self.matches(bytes, at, end, big, map) {
                return Some(at);
            }
            cursor = found + 1; // overlapping anchors are valid
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signatures_and_bounds() {
        let map = |p| usize::try_from(p).ok();
        let bytes = b"abc\0DEF!";
        for expr in ["'abc'00 44 45 4?", "61 6. ?? !! 44 45 46", "61 ** %% __"] {
            let ok = Pattern::parse(expr)
                .unwrap()
                .matches(bytes, 0, bytes.len(), false, &map);
            assert_eq!(ok, !expr.ends_with("__"), "{expr}");
        }
        let p = Pattern::parse("..'DEF'").unwrap();
        assert_eq!(p.find(bytes, 0, 7, false, &map), Some(3));
        assert_eq!(p.find(bytes, 0, 6, false, &map), None);
        assert!(Pattern::parse("'unterminated").is_none());
        assert!(Pattern::parse("B").is_none());
        assert!(Pattern::parse("00 $$$ 00").is_none());
    }
    #[test]
    fn bounded_control_flow() {
        let p = Pattern::parse("EB$$41").unwrap();
        assert!(p.matches(b"\xeb\x02__A", 0, 5, false, &|_| None));
        assert!(!p.matches(b"\xeb\x7f__A", 0, 5, false, &|_| None));
        let p = Pattern::parse("68####41").unwrap();
        assert!(p.matches(b"h\x04\x00_A", 0, 5, false, &|x| Some(x as usize)));
        assert!(!p.matches(b"h\x04\x00_A", 0, 5, false, &|_| None));
    }
}
