//! Header classification follows the bounded sample sizes and thresholds
//! in the pinned XBinary text routines. The three flags are independent.
use serde_json::{Value, json};
fn plain(data: &[u8]) -> bool {
    let sample = &data[..data.len().min(0x8000)];
    if sample.is_empty()
        || sample.starts_with(b"\xef\xbb\xbf")
        || sample.starts_with(b"\xfe\xff")
        || sample.starts_with(b"\xff\xfe")
    {
        return false;
    }
    let (mut control, mut extended) = (0, 0);
    for &b in sample {
        match b {
            0 => return false,
            9 | 10 | 13 | 32..=126 => {}
            128..=255 => extended += 1,
            _ => control += 1,
        }
    }
    control * 20 <= sample.len() && extended * 2 <= sample.len()
}
fn utf8(data: &[u8]) -> bool {
    let sample = &data[..data.len().min(0x2000)];
    let bom = sample.starts_with(b"\xef\xbb\xbf");
    let bytes = if bom { &sample[3..] } else { sample };
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    if s.is_empty() || bytes.contains(&0) {
        return false;
    }
    if bom {
        return true;
    }
    let (mut count, mut multibyte, mut printed) = (0, 0, 0);
    for c in s.chars() {
        count += 1;
        if !c.is_ascii() {
            multibyte += 1;
        } else if c >= ' ' || matches!(c, '\t' | '\r' | '\n') {
            printed += 1;
        }
    }
    multibyte * 20 > count && printed * 10 >= 7 * count
}
fn unicode_big(data: &[u8]) -> Option<bool> {
    if data.starts_with(b"\xfe\xff") {
        return Some(true);
    }
    if data.starts_with(b"\xff\xfe") {
        return Some(false);
    }
    let sample = &data[..data.len().min(512)];
    if sample.len() <= 4 {
        return None;
    }
    let mut zeros = [0, 0];
    let mut printable = 0;
    for (pos, &n) in sample.iter().enumerate() {
        if n == 0 {
            zeros[pos % 2] += 1;
        } else if (32..=126).contains(&n) {
            printable += 1;
        }
    }
    if (zeros[0] + zeros[1]) * 10 < 3 * sample.len() || printable * 10 < 3 * sample.len() {
        return None;
    }
    // Preserve the pinned implementation's no-BOM classification, including
    // the historical direction chosen for an asymmetric null distribution.
    if zeros[0] > 2 * zeros[1] {
        return Some(false);
    }
    if zeros[1] > 2 * zeros[0] {
        return Some(true);
    }
    let mut le = 0;
    let mut be = 0;
    for pair in sample.chunks_exact(2) {
        if pair[1] == 0 && (32..=126).contains(&pair[0]) {
            le += 1;
        }
        if pair[0] == 0 && (32..=126).contains(&pair[1]) {
            be += 1;
        }
    }
    (le != be).then_some(be > le)
}
pub(super) fn fill(data: &[u8], m: &mut Value) {
    let plain = plain(data);
    let utf8 = utf8(data);
    let unicode = unicode_big(data);
    m["is_plain"] = json!(plain);
    m["is_utf8"] = json!(utf8);
    m["is_unicode"] = json!(unicode.is_some());
    m["is_text"] = json!(plain || utf8 || unicode.is_some());
    let header = if let Some(big) = unicode {
        let units = data
            .get(2..)
            .unwrap_or_default()
            .chunks_exact(2)
            .take(4096)
            .map(|w| {
                if big {
                    u16::from_be_bytes([w[0], w[1]])
                } else {
                    u16::from_le_bytes([w[0], w[1]])
                }
            })
            .take_while(|&x| x != 0)
            .collect::<Vec<_>>();
        String::from_utf16_lossy(&units)
    } else if utf8 {
        let b = data.get(3..).unwrap_or_default();
        String::from_utf8_lossy(&b[..b.len().min(4096)]).into_owned()
    } else if plain {
        data.iter().take(4096).copied().map(char::from).collect()
    } else {
        String::new()
    };
    m["header_string"] = json!(header);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plain_text_is_distinct_from_encoded_text() {
        assert!(!plain(&[255; 512]));
        assert!(!plain(b"\xef\xbb\xbfThis is a paragraph."));
        assert!(utf8(b"\xef\xbb\xbfThis is a paragraph."));
        assert!(!plain(
            "Za\u{17c}\u{f3}\u{142}\u{107} g\u{119}\u{15b}l\u{105} ja\u{17a}\u{144}. \u{96ea}\n"
                .as_bytes()
        ));
        assert!(plain(b"ASCII\trows\r\n"));
        assert!(!plain(b"ASCII\0rows\n"));
        assert_eq!(unicode_big(b"\xfe\xff\x00A"), Some(true));
        assert_eq!(unicode_big(b"\xff\xfeA\x00"), Some(false));
    }
}
