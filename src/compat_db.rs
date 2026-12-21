//! Deterministic USTAR interchange for trusted DiE rule packs.
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::TempDir;

const BLOCK: usize = 512;
const LIMIT: usize = 64 * 1024 * 1024;
const MAX_MEMBER: usize = 2 * 1024 * 1024;
const MAX_COUNT: usize = 10_000;

fn invalid(m: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m)
}
fn plain(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 == 0
    }
    #[cfg(not(windows))]
    {
        !m.file_type().is_symlink()
    }
}

fn safe_name(s: &str) -> bool {
    !s.is_empty()
        && s.split('/').all(|c| {
            if c.is_empty()
                || c == "."
                || c == ".."
                || c.ends_with(['.', ' '])
                || c.chars().any(|x| {
                    x.is_control() || matches!(x, ':' | '\\' | '"' | '<' | '>' | '|' | '?' | '*')
                })
            {
                return false;
            }
            let stem = c.split('.').next().unwrap_or("").to_ascii_uppercase();
            !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                && !(stem.len() == 4
                    && (stem.starts_with("COM") || stem.starts_with("LPT"))
                    && stem.as_bytes()[3].is_ascii_digit())
        })
}

pub struct Database {
    path: PathBuf,
    _temp: Option<TempDir>,
}
impl Database {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

pub fn open(path: &Path) -> io::Result<Database> {
    let m = fs::symlink_metadata(path)?;
    if !plain(&m) {
        return Err(invalid("redirected database path"));
    }
    if m.is_dir() {
        return Ok(Database {
            path: path.to_owned(),
            _temp: None,
        });
    }
    if !m.is_file() || m.len() > LIMIT as u64 {
        return Err(invalid("invalid database TAR"));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > LIMIT {
        return Err(invalid("database TAR exceeds size limit"));
    }
    let records = decode(&bytes)?;
    let parent = std::env::temp_dir().canonicalize()?;
    let temp = tempfile::Builder::new()
        .prefix("binaryfacet-db-")
        .tempdir_in(&parent)?;
    let verified = temp.path().canonicalize()?;
    if verified.parent() != Some(&parent) {
        return Err(invalid("database staging path escapes temp directory"));
    }
    for (name, data) in records {
        let target = verified.join(name);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(target)?
            .write_all(data)?;
    }
    Ok(Database {
        path: verified,
        _temp: Some(temp),
    })
}

fn oct(field: &[u8]) -> io::Result<usize> {
    let radix = std::str::from_utf8(field)
        .map_err(|_| invalid("invalid TAR octal field"))?
        .trim_matches(|x: char| x == '\0' || x == ' ');
    if radix.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(radix, 8).map_err(|_| invalid("invalid TAR octal field"))
}
fn field_name(field: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(field.split(|b| *b == 0).next().unwrap_or_default())
        .map_err(|_| invalid("invalid TAR filename encoding"))
}
fn decode(bytes: &[u8]) -> io::Result<Vec<(String, &[u8])>> {
    let mut records = Vec::new();
    let mut at = 0usize;
    let mut seen = BTreeSet::new();
    while let Some(header) = bytes.get(at..).and_then(|b| b.get(..BLOCK)) {
        if header.iter().all(|b| *b == 0) {
            if records.is_empty() {
                return Err(invalid("empty database TAR"));
            }
            return Ok(records);
        }
        let sum: usize = header
            .iter()
            .enumerate()
            .map(|(i, b)| usize::from(if (148..156).contains(&i) { b' ' } else { *b }))
            .sum();
        if oct(&header[148..156])? != sum || &header[257..263] != b"ustar\0" {
            return Err(invalid("invalid database USTAR header"));
        }
        let length = oct(&header[124..136])?;
        if length > MAX_MEMBER || records.len() >= MAX_COUNT {
            return Err(invalid("database member budget exceeded"));
        }
        if !matches!(header[156], 0 | b'0') {
            return Err(invalid("only regular database TAR members are accepted"));
        }
        let name = field_name(&header[..100])?;
        let prefix = field_name(&header[345..500])?;
        let name = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        if !safe_name(&name) || !seen.insert(name.to_lowercase()) {
            return Err(invalid("invalid or duplicate database TAR filename"));
        }
        at = at
            .checked_add(BLOCK)
            .ok_or_else(|| invalid("invalid TAR offset"))?;
        let body = bytes
            .get(at..)
            .and_then(|b| b.get(..length))
            .ok_or_else(|| invalid("truncated database member"))?;
        records.push((name, body));
        at = at
            .checked_add(length.div_ceil(BLOCK) * BLOCK)
            .ok_or_else(|| invalid("invalid TAR offset"))?;
    }
    Err(invalid("database TAR missing final block"))
}

fn numeric(header: &mut [u8], value: usize) {
    let width = header.len() - 1;
    let value = format!("{value:0width$o}");
    header[..width].copy_from_slice(value.as_bytes());
    header[width] = 0;
}
fn encode(name: &str, data: &[u8], out: &mut impl Write) -> io::Result<()> {
    let mut header = [0u8; BLOCK];
    if !safe_name(name) {
        return Err(invalid("invalid database filename"));
    }
    let (prefix, leaf) = if name.len() <= 100 {
        ("", name)
    } else {
        name.match_indices('/')
            .rev()
            .find_map(|(i, _)| {
                (i <= 155 && name.len() - i - 1 <= 100).then(|| (&name[..i], &name[i + 1..]))
            })
            .ok_or_else(|| invalid("database filename cannot be represented in USTAR"))?
    };
    header[..leaf.len()].copy_from_slice(leaf.as_bytes());
    header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    numeric(&mut header[100..108], 0o644);
    numeric(&mut header[108..116], 0);
    numeric(&mut header[116..124], 0);
    numeric(&mut header[124..136], data.len());
    numeric(&mut header[136..148], 0);
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..265].copy_from_slice(b"ustar\000");
    let sum: usize = header.iter().map(|b| usize::from(*b)).sum();
    numeric(&mut header[148..155], sum);
    header[155] = b' ';
    out.write_all(&header)?;
    out.write_all(data)?;
    let pad = (BLOCK - data.len() % BLOCK) % BLOCK;
    out.write_all(&[0; BLOCK][..pad])
}

fn source_entries(root: &Path) -> io::Result<Vec<String>> {
    const GROUPS: &[&str] = &[
        "",
        "Binary",
        "COM",
        "Archive",
        "ZIP",
        "JAR",
        "APK",
        "IPA",
        "NPM",
        "MACHOFAT",
        "DEX",
        "MSDOS",
        "LE",
        "LX",
        "NE",
        "PE",
        "ELF",
        "MACH",
        "DOS16M",
        "DOS4G",
        "Amiga",
        "GEMDOS",
        "JavaClass",
        "PYC",
        "PDF",
        "CFBF",
        "Image",
        "JPEG",
        "PNG",
        "RAR",
        "ISO9660",
        "FAT",
        "MSA",
        "_metadata",
    ];
    let mut files = Vec::new();
    for &group in GROUPS {
        let path = root.join(group);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !plain(&meta) || !meta.is_dir() {
            continue;
        }
        let mut group_files = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let ty = fs::symlink_metadata(entry.path())?;
            if !plain(&ty) || !ty.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let lowered = name.to_ascii_lowercase();
            let include = if group == "_metadata" {
                lowered.ends_with(".txt")
            } else {
                !name.contains('.') || lowered.ends_with(".sg")
            };
            if include {
                group_files.push(if group.is_empty() {
                    name
                } else {
                    format!("{group}/{name}")
                });
            }
        }
        group_files.sort();
        files.extend(group_files);
        if files.len() > MAX_COUNT {
            return Err(invalid("too many database members"));
        }
    }
    Ok(files)
}

pub fn create(input: &Path, output: &Path) -> io::Result<()> {
    let files = source_entries(input)?;
    let mut sum = 0;
    let mut payload = Vec::new();
    for name in files {
        let file = input.join(&name);
        let m = fs::symlink_metadata(&file)?;
        if !plain(&m) || !m.is_file() || m.len() > MAX_MEMBER as u64 {
            return Err(invalid("invalid database member"));
        }
        let mut data = Vec::new();
        fs::File::open(file)?
            .take(MAX_MEMBER as u64 + 1)
            .read_to_end(&mut data)?;
        sum += data.len();
        if sum > LIMIT || data.len() > MAX_MEMBER {
            return Err(invalid("database exceeds archive limit"));
        }
        encode(&name, &data, &mut payload)?;
    }
    payload.extend_from_slice(&[0u8; BLOCK * 2]);
    // Never truncate an unrelated existing file.
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(output)?
        .write_all(&payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_header_fields_and_path_validation() {
        let mut buffer = Vec::new();
        encode("_init", b"// init\n", &mut buffer).unwrap();
        buffer.extend_from_slice(&[0; BLOCK * 2]);
        assert_eq!(&buffer[100..108], b"0000644\0");
        assert_eq!(&buffer[257..265], b"ustar\000");
        assert_eq!(
            decode(&buffer).unwrap(),
            vec![("_init".into(), b"// init\n".as_slice())]
        );
        assert!(encode("../bad", b"x", &mut Vec::new()).is_err());
        assert!(encode("Binary/foo.sg:stream", b"x", &mut Vec::new()).is_err());
    }
}
