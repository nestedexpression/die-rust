//! Small, bounded read-only Android Binary XML renderer for manifest previews.
//! It does not load resources or resolve external references.
const MAX_TEXT: usize = 1024 * 1024;
const MAX_STRINGS: usize = 8192;
const NONE: u32 = u32::MAX;

type Parsed<T> = Result<T, &'static str>;
const INVALID: &str = "Malformed or unsupported Android binary XML.";

fn d16(data: &[u8], at: usize) -> Parsed<u16> {
    Ok(u16::from_le_bytes(
        data.get(at..)
            .and_then(|d| d.first_chunk())
            .copied()
            .ok_or(INVALID)?,
    ))
}

fn d32(data: &[u8], at: usize) -> Parsed<u32> {
    Ok(u32::from_le_bytes(
        data.get(at..)
            .and_then(|d| d.first_chunk())
            .copied()
            .ok_or(INVALID)?,
    ))
}

fn len8(data: &[u8], at: &mut usize) -> Parsed<usize> {
    let a = usize::from(*data.get(*at).ok_or(INVALID)?);
    *at += 1;
    if a & 0x80 == 0 {
        return Ok(a);
    }
    let b = usize::from(*data.get(*at).ok_or(INVALID)?);
    *at += 1;
    Ok(((a & 0x7f) << 8) | b)
}

fn pool(data: &[u8], header: usize) -> Parsed<Vec<String>> {
    if header < 28 {
        return Err(INVALID);
    }
    let n = d32(data, 8)? as usize;
    let styles = d32(data, 12)? as usize;
    let utf8 = d32(data, 16)? & 0x100 != 0;
    let start = d32(data, 20)? as usize;
    let end = match d32(data, 24)? {
        0 => data.len(),
        x => x as usize,
    };
    let table_end = n
        .checked_add(styles)
        .and_then(|v| v.checked_mul(4))
        .and_then(|v| v.checked_add(header))
        .ok_or(INVALID)?;
    if n > MAX_STRINGS || table_end > start || start > end {
        return Err(INVALID);
    }
    let bytes = data.get(start..end).ok_or(INVALID)?;
    let mut total = 0usize;
    let mut strings = Vec::with_capacity(n);
    for i in 0..n {
        let mut at = d32(data, header + i * 4)? as usize;
        let s = if utf8 {
            let _units = len8(bytes, &mut at)?;
            let len = len8(bytes, &mut at)?;
            let end = at.checked_add(len).ok_or(INVALID)?;
            if bytes.get(end) != Some(&0) {
                return Err(INVALID);
            }
            std::str::from_utf8(bytes.get(at..end).ok_or(INVALID)?)
                .map_err(|_| INVALID)?
                .to_owned()
        } else {
            let mut len = usize::from(d16(bytes, at)?);
            at += 2;
            if len & 0x8000 != 0 {
                len = ((len & 0x7fff) << 16) | usize::from(d16(bytes, at)?);
                at += 2;
            }
            let end = len
                .checked_mul(2)
                .and_then(|v| at.checked_add(v))
                .ok_or(INVALID)?;
            if d16(bytes, end)? != 0 {
                return Err(INVALID);
            }
            let words = bytes
                .get(at..end)
                .ok_or(INVALID)?
                .chunks_exact(2)
                .map(|w| u16::from_le_bytes([w[0], w[1]]))
                .collect::<Vec<_>>();
            String::from_utf16(&words).map_err(|_| INVALID)?
        };
        total += s.len();
        if total > MAX_TEXT {
            return Err(INVALID);
        }
        strings.push(s);
    }
    Ok(strings)
}

fn str_at(strings: &[String], index: u32) -> Parsed<&str> {
    strings
        .get(index as usize)
        .map(|s| s.as_str())
        .ok_or(INVALID)
}

fn name(s: &str) -> Parsed<&str> {
    // Android element / attribute identifiers are normally ASCII, but allow
    // Unicode letters and digits while reserving XML control punctuation.
    let mut chars = s.chars();
    if chars.next().is_none_or(|c| !c.is_alphabetic() && c != '_')
        || !chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(INVALID);
    }
    Ok(s)
}

fn esc(out: &mut String, text: &str) {
    for c in text.chars() {
        out.push_str(match c {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\n' => "&#10;",
            '\r' => "&#13;",
            '\t' => "&#9;",
            '\u{fffe}' | '\u{ffff}' => "�",
            _ if c.is_control() => "�",
            _ => {
                out.push(c);
                continue;
            }
        });
        if out.len() > MAX_TEXT {
            break;
        }
    }
}

fn qualified(
    out: &mut String,
    strings: &[String],
    scopes: &[(u32, u32)],
    uri: u32,
    local: u32,
) -> Parsed<()> {
    if uri != NONE {
        let (prefix, _) = scopes
            .iter()
            .rev()
            .find(|(_, u)| *u == uri)
            .ok_or(INVALID)?;
        let p = if *prefix == NONE {
            ""
        } else {
            str_at(strings, *prefix)?
        };
        if !p.is_empty() {
            out.push_str(name(p)?);
            out.push(':');
        }
    }
    out.push_str(name(str_at(strings, local)?)?);
    Ok(())
}

pub(super) fn render(data: &[u8]) -> Parsed<String> {
    if data.len() > 256 * 1024
        || d16(data, 0)? != 3
        || d16(data, 2)? != 8
        || d32(data, 4)? as usize != data.len()
    {
        return Err(INVALID);
    }
    let mut at = 8;
    let mut pieces = 0;
    let mut strings = None;
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    let mut tree: Vec<(u32, u32)> = Vec::new();
    let mut scopes = Vec::new();
    let mut pending = Vec::new();
    let mut roots = 0usize;
    while at < data.len() {
        pieces += 1;
        if pieces > 8192 || out.len() > MAX_TEXT {
            return Err(INVALID);
        }
        let kind = d16(data, at)?;
        let header = usize::from(d16(data, at + 2)?);
        let size = d32(data, at + 4)? as usize;
        if header < 8 || size < header || size % 4 != 0 {
            return Err(INVALID);
        }
        let end = at.checked_add(size).ok_or(INVALID)?;
        let cur = data.get(at..end).ok_or(INVALID)?;
        at = end;
        if kind == 1 && strings.is_none() {
            strings = Some(pool(cur, header)?);
            continue;
        }
        if kind == 0x0180 && header == 8 {
            continue;
        }
        let strings = strings.as_deref().ok_or(INVALID)?;
        if header < 16 {
            return Err(INVALID);
        }
        let ext = cur.get(header..).ok_or(INVALID)?;
        match kind {
            0x0100 => {
                if scopes.len() >= 128 {
                    return Err(INVALID);
                }
                let pair = (d32(ext, 0)?, d32(ext, 4)?);
                if pair.0 != NONE {
                    let _ = str_at(strings, pair.0)?;
                }
                let _ = str_at(strings, pair.1)?;
                scopes.push(pair);
                pending.push(pair);
            }
            0x0101 => {
                if scopes.pop() != Some((d32(ext, 0)?, d32(ext, 4)?)) || !pending.is_empty() {
                    return Err(INVALID);
                }
            }
            0x0102 => {
                if tree.len() >= 128 {
                    return Err(INVALID);
                }
                if tree.is_empty() {
                    roots += 1;
                    if roots > 1 {
                        return Err(INVALID);
                    }
                }
                let ns = d32(ext, 0)?;
                let local = d32(ext, 4)?;
                let start = usize::from(d16(ext, 8)?);
                let stride = usize::from(d16(ext, 10)?);
                let n = usize::from(d16(ext, 12)?);
                if n > 1024 || start < 20 || stride < 20 || start + n * stride > ext.len() {
                    return Err(INVALID);
                }
                for _ in 0..tree.len() {
                    out.push_str("  ");
                }
                out.push('<');
                qualified(&mut out, strings, &scopes, ns, local)?;
                for (p, u) in pending.drain(..) {
                    out.push_str(" xmlns");
                    let p = if p == NONE { "" } else { str_at(strings, p)? };
                    if !p.is_empty() {
                        out.push(':');
                        out.push_str(name(p)?);
                    }
                    out.push_str("=\"");
                    esc(&mut out, str_at(strings, u)?);
                    out.push('"');
                }
                for i in 0..n {
                    if out.len() > MAX_TEXT {
                        return Err(INVALID);
                    }
                    let a = &ext[start + i * stride..][..20];
                    let raw = d32(a, 8)?;
                    let value = d32(a, 16)?;
                    if d16(a, 12)? != 8 || a[14] != 0 {
                        return Err(INVALID);
                    }
                    out.push(' ');
                    qualified(&mut out, strings, &scopes, d32(a, 0)?, d32(a, 4)?)?;
                    out.push_str("=\"");
                    if raw != NONE || a[15] == 3 {
                        esc(
                            &mut out,
                            str_at(strings, if raw == NONE { value } else { raw })?,
                        );
                    } else {
                        use std::fmt::Write;
                        match a[15] {
                            0 => out.push_str(if value == 1 { "@empty" } else { "@null" }),
                            1 => {
                                let _ = write!(out, "@0x{value:08x}");
                            }
                            2 => {
                                let _ = write!(out, "?0x{value:08x}");
                            }
                            4 => {
                                let _ = write!(out, "{}", f32::from_bits(value));
                            }
                            16 => {
                                let _ = write!(out, "{}", value as i32);
                            }
                            17 => {
                                let _ = write!(out, "0x{value:x}");
                            }
                            18 => out.push_str(if value == 0 { "false" } else { "true" }),
                            28..=31 => {
                                let _ = write!(out, "#{value:08x}");
                            }
                            _ => {
                                let _ = write!(out, "0x{value:08x}");
                            }
                        }
                    }
                    out.push('"');
                }
                out.push_str(">\n");
                tree.push((ns, local));
            }
            0x0103 => {
                let pair = (d32(ext, 0)?, d32(ext, 4)?);
                if tree.pop() != Some(pair) || !pending.is_empty() {
                    return Err(INVALID);
                }
                for _ in 0..tree.len() {
                    out.push_str("  ");
                }
                out.push_str("</");
                qualified(&mut out, strings, &scopes, pair.0, pair.1)?;
                out.push_str(">\n");
            }
            0x0104 if !tree.is_empty() => {
                for _ in 0..tree.len() {
                    out.push_str("  ");
                }
                esc(&mut out, str_at(strings, d32(ext, 0)?)?);
                out.push('\n');
            }
            _ => return Err(INVALID),
        }
    }
    if strings.is_none()
        || !tree.is_empty()
        || !scopes.is_empty()
        || !pending.is_empty()
        || roots != 1
        || out.len() > MAX_TEXT
    {
        return Err(INVALID);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inert_utf8_pool_attribute_and_binary_xml_bounds() {
        fn chunk(kind: u16, header: u16, fields: &[u32], tail: &[u8]) -> Vec<u8> {
            let mut v = Vec::new();
            v.extend(kind.to_le_bytes());
            v.extend(header.to_le_bytes());
            v.extend(
                (8 + fields.len() * 4 + tail.len() + (4 - tail.len() % 4) % 4).to_le_bytes()[..4]
                    .iter(),
            );
            for n in fields {
                v.extend(n.to_le_bytes());
            }
            v.extend(tail);
            v.resize((v.len() + 3) & !3, 0);
            v
        }
        let pool = chunk(
            1,
            28,
            &[3, 0, 0x100, 40, 0, 0, 11, 21],
            b"\x08\x08manifest\0\x07\x07package\0\x03\x03A&B\0",
        );
        let el = chunk(
            0x102,
            16,
            &[
                0,
                NONE,
                NONE,
                0,
                20 | (20 << 16),
                1,
                0,
                NONE,
                1,
                2,
                8 | (3 << 24),
                2,
            ],
            &[],
        );
        let close = chunk(0x103, 16, &[0, NONE, NONE, 0], &[]);
        let fixture = chunk(3, 8, &[], &[pool, el, close].concat());
        assert_eq!(
            render(&fixture).unwrap(),
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest package=\"A&amp;B\">\n</manifest>\n"
        );
        for end in 0..fixture.len() {
            assert!(render(&fixture[..end]).is_err());
        }
        let mut malformed = fixture.clone();
        let end = malformed.len();
        malformed[end - 4] = 4;
        assert!(render(&malformed).is_err());
    }
}
