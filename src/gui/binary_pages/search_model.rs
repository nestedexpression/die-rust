// Read-only Binary inspector Search model. Pinned upstream:
// Formats 1dd7191d (multiSearch_value / getValueString), Controls 0163506e
// (XModel_MSRecord) and FormatDialogs 9dd9d1b8 (DialogSearch::readValue).
// This is an ordinary file-byte search; nothing in the file is loaded or run.
const NUMERIC_NAMES: [&str; 14] = [
    "byte", "word", "dword", "qword", "char", "uchar", "short", "ushort", "int", "uint", "int64",
    "uint64", "float", "double",
];
const VALUE_ERRORS: [&str; 14] = [
    "Enter a hexadecimal value from 00 to FF.",
    "Enter a hexadecimal value from 0000 to FFFF.",
    "Enter a hexadecimal value of up to 8 digits.",
    "Enter a hexadecimal value of up to 16 digits.",
    "Enter a decimal integer from -128 to 127.",
    "Enter a decimal integer from 0 to 255.",
    "Enter a decimal integer from -32768 to 32767.",
    "Enter a decimal integer from 0 to 65535.",
    "Enter a decimal integer from -2147483648 to 2147483647.",
    "Enter a decimal integer from 0 to 4294967295.",
    "Enter a signed 64-bit decimal integer.",
    "Enter an unsigned 64-bit decimal integer.",
    "Enter a finite 32-bit decimal number.",
    "Enter a finite 64-bit decimal number.",
];
const SIG_ERROR: &str = "Use hexadecimal byte pairs and ?? wildcards, for example 4D 5A ?? 00.";
type MaskedBytes = Vec<(u8, u8)>;

#[derive(Clone, Debug)]
pub(super) struct Query {
    pub kind: usize,
    pub text: String,
    pub encoding: usize,
    pub case_sensitive: bool,
    pub width: usize,
    pub big: bool,
}
impl Default for Query {
    fn default() -> Self {
        Self {
            kind: 0,
            text: String::new(),
            encoding: 0,
            case_sensitive: false,
            width: 2,
            big: false,
        }
    }
}

fn signature(s: &str) -> Result<MaskedBytes, String> {
    let mut quoted = false;
    let mut half = None;
    let mut pattern = Vec::new();
    for c in s.chars() {
        if c == '\'' {
            if half.is_some() {
                return Err(SIG_ERROR.into());
            }
            quoted = !quoted;
        } else if quoted {
            let b = u8::try_from(c as u32).map_err(|_| SIG_ERROR)?;
            pattern.push((b, 255));
        } else if !c.is_whitespace() {
            let (v, mask): (u8, u8) = if matches!(c, '?' | '.') {
                (0, 0)
            } else {
                (c.to_digit(16).ok_or(SIG_ERROR)? as u8, 15)
            };
            if let Some((hi, m)) = half.take() {
                pattern.push((hi | v, m | mask));
            } else {
                half = Some((v << 4, mask << 4));
            }
        }
    }
    if quoted || half.is_some() || pattern.is_empty() {
        return Err(SIG_ERROR.into());
    }
    Ok(pattern)
}

// QString::arg(number) uses general notation with six significant figures.
fn general(v: f64) -> String {
    if v == 0. {
        return "0".into();
    }
    let raw = format!("{v:.5e}");
    let Some((mantissa, power)) = raw.split_once('e') else {
        return raw;
    };
    let exponent = power.parse::<i32>().unwrap_or_default();
    if !(-4..6).contains(&exponent) {
        let compact = mantissa.trim_end_matches('0').trim_end_matches('.');
        format!("{compact}e{exponent:+03}")
    } else {
        let s = format!("{v:.prec$}", prec = (5 - exponent) as usize);
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').into()
        } else {
            s
        }
    }
}

impl Query {
    fn number(&self) -> Result<(Vec<u8>, String), String> {
        let s = self.text.trim();
        let err = *VALUE_ERRORS
            .get(self.width)
            .ok_or("Select a supported value type.")?;
        if s.is_empty() {
            return Err(if self.width < 4 {
                "Enter a hexadecimal value."
            } else {
                "Enter a decimal value."
            }
            .into());
        }
        let (mut bytes, display) = match self.width {
            0..=3 => {
                let digits = s
                    .strip_prefix("0x")
                    .or_else(|| s.strip_prefix("0X"))
                    .unwrap_or(s);
                let value = u64::from_str_radix(digits, 16).map_err(|_| err)?;
                let n = 1usize << self.width;
                if n != 8 && value >= 1u64 << (8 * n) {
                    return Err(err.into());
                }
                (
                    value.to_le_bytes()[..n].to_vec(),
                    format!("{value:0w$x}", w = 2 * n),
                )
            }
            4..=11 => {
                let n = 1usize << ((self.width - 4) / 2);
                let signed = self.width.is_multiple_of(2);
                let value = s.parse::<i128>().map_err(|_| err)?;
                let bound = 1i128 << (8 * n - usize::from(signed));
                if value < (if signed { -bound } else { 0 })
                    || value >= bound
                    || (!signed && s.starts_with('-'))
                {
                    return Err(err.into());
                }
                (value.to_le_bytes()[..n].to_vec(), value.to_string())
            }
            12 => {
                let v = s.parse::<f32>().map_err(|_| err)?;
                if !v.is_finite() {
                    return Err(err.into());
                }
                (v.to_le_bytes().to_vec(), general(f64::from(v)))
            }
            _ => {
                let v = s.parse::<f64>().map_err(|_| err)?;
                if !v.is_finite() {
                    return Err(err.into());
                }
                (v.to_le_bytes().to_vec(), general(v))
            }
        };
        if self.big {
            bytes.reverse();
        }
        Ok((bytes, display))
    }

    pub(super) fn type_name(&self) -> &'static str {
        match self.kind {
            0 => match self.encoding {
                1 => "U",
                2 if self.case_sensitive => "UTF8",
                2 => "UTF",
                _ => "A",
            },
            1 => "Signature",
            _ => NUMERIC_NAMES.get(self.width).copied().unwrap_or("Unknown"),
        }
    }

    fn display_value(&self) -> String {
        if self.kind == 2 {
            self.number().map(|(_, value)| value).unwrap_or_default()
        } else {
            self.text.clone()
        }
    }

    pub(super) fn label(&self) -> String {
        format!("{}: {}", self.type_name(), self.display_value())
    }

    pub(super) fn status(&self, parsed: &Result<MaskedBytes, String>) -> String {
        match parsed {
            Err(message) => message.clone(),
            Ok(bytes) if self.kind == 2 => {
                let units = if bytes.len() == 1 { "byte" } else { "bytes" };
                format!("Ready to search for {} {units}.", bytes.len())
            }
            Ok(_) => {
                let prefix = if self.kind == 1 {
                    "Signature is valid."
                } else {
                    "Ready."
                };
                let n = self.text.encode_utf16().count();
                if n == 256 {
                    format!("{prefix} The 256-character limit has been reached.")
                } else {
                    format!("{prefix} {n} of 256 characters used.")
                }
            }
        }
    }

    pub fn pattern(&self) -> Result<MaskedBytes, String> {
        if self.kind < 2 && self.text.encode_utf16().count() > 256 {
            return Err("The 256-character limit has been reached.".into());
        }
        let bytes = match self.kind {
            0 if self.text.is_empty() => return Err("Enter text to search for.".into()),
            1 if self.text.is_empty() => return Err("Enter a byte signature.".into()),
            0 => match self.encoding {
                1 => self
                    .text
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect(),
                2 => self.text.as_bytes().to_vec(),
                _ => self
                    .text
                    .encode_utf16()
                    .map(|v| u8::try_from(v).unwrap_or(b'?'))
                    .collect(),
            },
            1 => return signature(&self.text),
            2 => self.number()?.0,
            _ => return Err("Select a supported value type.".into()),
        };
        Ok(bytes.into_iter().map(|b| (b, 255)).collect())
    }

    pub fn run(&self, data: &[u8]) -> Result<Vec<TableRow>, String> {
        let pattern = self.pattern()?;
        let n = pattern.len();
        if n == 0 || n > data.len() {
            return Ok(vec![]);
        }
        let mut rows = Vec::new();
        let digits = super::bp_map::width_for(data.len() as u64);
        let value = self.display_value();
        let info = if self.kind == 1 { "" } else { self.type_name() };
        let insensitive = self.kind == 0 && !self.case_sensitive;
        let mut push = |at: usize| {
            let offset = format!("{at:0digits$x}");
            let shown = if insensitive {
                match self.encoding {
                    1 => String::from_utf16_lossy(
                        &data[at..at + n]
                            .chunks_exact(2)
                            .map(|w| u16::from_le_bytes([w[0], w[1]]))
                            .collect::<Vec<_>>(),
                    ),
                    2 => String::from_utf8_lossy(&data[at..at + n]).into_owned(),
                    // On the pinned Windows build VT_A_I has an empty Value
                    // field. Its query still appears in the toolbar.
                    _ => String::new(),
                }
            } else {
                value.clone()
            };
            rows.push(TableRow {
                offset: Some(at),
                size: n,
                cells: vec![
                    rows.len().to_string(),
                    offset.clone(),
                    offset,
                    "Data".into(),
                    format!("{n:x}"),
                    info.into(),
                    shown,
                ],
            });
            rows.len() < 50_000
        };
        let literal: Vec<u8> = pattern.iter().map(|p| p.0).collect();
        if !insensitive && pattern.iter().all(|p| p.1 == 255) {
            for at in memchr::memmem::find_iter(data, &literal) {
                if !push(at) {
                    break;
                }
            }
        } else if insensitive && self.encoding != 0 && !self.text.is_ascii() {
            // UTF-16 LE is byte-addressed, including odd offsets. Match
            // Unicode characters, not the case-folded bytes of code units.
            let expected = self.text.to_lowercase();
            let mut at = 0;
            let mut work = 0u64;
            while at <= data.len() - n {
                work += n as u64;
                if work > 512 * 1024 * 1024 {
                    return Err(
                        "Search comparison limit reached. Use a more specific pattern.".into(),
                    );
                }
                let candidate = &data[at..at + n];
                let matches = if self.encoding == 1 {
                    char::decode_utf16(
                        candidate
                            .chunks_exact(2)
                            .map(|w| u16::from_le_bytes([w[0], w[1]])),
                    )
                    .map(|v| v.unwrap_or(char::REPLACEMENT_CHARACTER))
                    .flat_map(char::to_lowercase)
                    .eq(expected.chars())
                } else {
                    std::str::from_utf8(candidate)
                        .is_ok_and(|s| s.chars().flat_map(char::to_lowercase).eq(expected.chars()))
                };
                if matches {
                    if !push(at) {
                        break;
                    }
                    at += n;
                } else {
                    at += 1;
                }
            }
        } else {
            let fold = |b: u8| match b {
                0xC0..=0xD6 | 0xD8..=0xDE => b + 32,
                _ => b.to_ascii_lowercase(),
            };
            let anchor = pattern.iter().enumerate().find(|(_, (v, m))| {
                *m == 255 && (!insensitive || (v.is_ascii() && !v.is_ascii_alphabetic()))
            });
            let mut next = 0;
            let mut comparisons = 0u64;
            let mut test = |at: usize| -> Result<bool, String> {
                if at < next {
                    return Ok(true);
                }
                for (&b, &(v, m)) in data[at..at + n].iter().zip(&pattern) {
                    comparisons += 1;
                    if comparisons > 512 * 1024 * 1024 {
                        return Err(
                            "Search comparison limit reached. Use a more specific pattern.".into(),
                        );
                    }
                    if if insensitive {
                        fold(b) != fold(v)
                    } else {
                        b & m != v
                    } {
                        return Ok(true);
                    }
                }
                // XBinary::multiSearch_value resumes after the matched range,
                // not one byte past the beginning of the previous result.
                next = at + n;
                Ok(push(at))
            };
            if let Some((pos, &(byte, _))) = anchor {
                for at in memchr::memchr_iter(byte, &data[pos..=data.len() - n + pos]) {
                    if !test(at)? {
                        break;
                    }
                }
            } else {
                for at in 0..=data.len() - n {
                    if !test(at)? {
                        break;
                    }
                }
            }
        }
        Ok(rows)
    }
}
