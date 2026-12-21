//! Embedded items have synthetic display names only; input names never become
//! an extraction path. Copy the exact verified member bytes, not its parent.
use super::{Flags, storage};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use binaryfacet::{ScanReport, archive::ArchiveEntry};

pub(super) struct Budget {
    bytes: usize,
    count: usize,
}
impl Default for Budget {
    fn default() -> Self {
        Self {
            bytes: 64 * 1024 * 1024,
            count: 128,
        }
    }
}
impl Budget {
    fn reserve(&mut self, size: usize) -> io::Result<()> {
        if self.count == 0 || size > 16 * 1024 * 1024 || size > self.bytes {
            return Err(io::Error::other("embedded-file safety limit reached"));
        }
        self.bytes -= size;
        self.count -= 1;
        Ok(())
    }
}

fn label(file: &Path, kind: &str, name: &str) -> PathBuf {
    let base = file.file_stem().unwrap_or_default().to_string_lossy();
    let flat: String = name
        .chars()
        .map(|c| {
            if c.is_control() || r#"\/:<>|*?""#.contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    file.with_file_name(format!("{base}_{kind}_RECORD_{flat}"))
}

fn unpack(data: &[u8], entry: &ArchiveEntry, budget: &mut Budget) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::other("invalid, encrypted, or unsupported ZIP record");
    if entry.encrypted || entry.name_truncated {
        return Err(invalid());
    }
    let start = entry
        .offset
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(invalid)?;
    let hdr = data.get(start..).ok_or_else(invalid)?;
    if hdr.len() < 30 || !hdr.starts_with(b"PK\x03\x04") || hdr[6] & 1 != 0 {
        return Err(invalid());
    }
    let word = |i: usize| usize::from(u16::from_le_bytes([hdr[i], hdr[i + 1]]));
    let payload = hdr.get(30 + word(26) + word(28)..).ok_or_else(invalid)?;
    let packed = entry
        .compressed_size
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(invalid)?;
    let size = entry
        .uncompressed_size
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(invalid)?;
    let input = payload.get(..packed).ok_or_else(invalid)?;
    budget.reserve(size)?;
    let mut bytes = Vec::with_capacity(size);
    match word(8) {
        0 if packed == size => bytes.extend_from_slice(input),
        8 => {
            flate2::read::DeflateDecoder::new(input)
                .take(size as u64 + 1)
                .read_to_end(&mut bytes)?;
        }
        _ => return Err(invalid()),
    }
    let crc = entry
        .crc32
        .as_ref()
        .and_then(|v| u32::from_str_radix(v, 16).ok());
    if bytes.len() != size || crc != Some(crc32fast::hash(&bytes)) {
        return Err(io::Error::other(
            "ZIP member failed length or CRC verification",
        ));
    }
    Ok(bytes)
}

pub(super) fn visit(
    file: &Path,
    data: &[u8],
    report: &ScanReport,
    flags: &Flags,
    budget: &mut Budget,
    mut child: impl FnMut(PathBuf, &[u8], &mut Budget) -> io::Result<()>,
) -> io::Result<()> {
    let f = &flags.signature_options;
    let check = || {
        if let Some(signal) = flags.cancel.as_deref() {
            storage::check(signal)
        } else {
            Ok(())
        }
    };
    if f.archives
        && let Some(a) = &report.archive
    {
        match a.format {
            "ZIP" => {
                if a.truncated || a.entries.iter().filter(|e| !e.directory).count() > budget.count {
                    return Err(io::Error::other("truncated or oversized ZIP inventory"));
                }
                for entry in a.entries.iter().filter(|e| !e.directory) {
                    check()?;
                    let bytes = unpack(data, entry, budget)?;
                    child(label(file, "ARCHIVE", &entry.name), &bytes, budget)?;
                    if f.first_wrapper {
                        return Ok(());
                    }
                }
            }
            other => {
                return Err(io::Error::other(format!(
                    "{other} nested collection is not supported; original kept"
                )));
            }
        }
    }
    if (f.overlay || f.resources || f.recursive) && report.pe_metadata.is_some() {
        let mut nested = flags.clone();
        let nf = &mut nested.signature_options;
        nf.archives = false;
        nf.deep = false;
        // Generic recursive scan includes overlays; resources remain opt-in.
        nf.overlay |= f.recursive;
        for part in binaryfacet::member_reports(report, data, &nested) {
            check()?;
            if !matches!(part.part, "Resource" | "Overlay") {
                continue;
            }
            let size = part.report.size;
            budget.reserve(size)?;
            let bytes = data
                .get(part.offset..)
                .and_then(|p| p.get(..size))
                .ok_or_else(|| io::Error::other("invalid embedded file range"))?;
            let name = if part.name.is_empty() {
                format!("{:x}.bin", part.offset)
            } else {
                part.name
            };
            child(
                label(file, &part.part.to_ascii_uppercase(), &name),
                bytes,
                budget,
            )?;
            if f.first_wrapper {
                break;
            }
        }
    }
    Ok(())
}
