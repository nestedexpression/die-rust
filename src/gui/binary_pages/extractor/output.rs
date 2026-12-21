//! Explicit, reviewed dump operations. No input-controlled member names,
//! extraction paths or executables. Save one raw .bin range, or one ZIP of
//! numerically named raw ranges. Existing files are never replaced.
use super::*;

const LIMIT: usize = 64 << 20;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range {
    offset: usize,
    len: usize,
}
pub(super) fn verified(row: &TableRow) -> bool {
    row.cells.len() >= 8
        && (row.cells.len() != 8 || row.cells[6] != "Binary")
        && !row.cells[7].contains("unverified")
}
fn plan(rows: &[TableRow], order: &[usize], file_len: u64) -> Result<(Vec<Range>, usize), String> {
    if order.is_empty() {
        return Err("No matching ranges to dump.".into());
    }
    if order.len() > 4096 {
        return Err("Select no more than 4096 ranges.".into());
    }
    let mut total = 0usize;
    let mut ranges = Vec::with_capacity(order.len());
    for &index in order {
        let row = rows.get(index).ok_or("Selection is no longer available.")?;
        let offset = row.offset.ok_or("Missing source offset.")?;
        let len = row.size;
        if len == 0 || offset.checked_add(len).is_none_or(|n| n as u64 > file_len) {
            return Err("Selection is outside the file.".into());
        }
        // A Binary row in Raw mode is the remainder of a subdevice, not
        // a verified format boundary. Do not silently include it in outputs.
        if !verified(row) {
            return Err(
                "Range has no verified end. Filter out unbounded Binary rows before dumping."
                    .into(),
            );
        }
        total = total.checked_add(len).ok_or("Selection too large.")?;
        if total > LIMIT {
            return Err("Export is limited to 64 MiB.".into());
        }
        ranges.push(Range { offset, len });
    }
    Ok((ranges, total))
}
fn encode(report: &Report, ranges: &[Range], all: bool) -> Result<Vec<u8>, String> {
    use std::io::{Cursor, Seek, SeekFrom};
    if !all {
        let [one] = ranges else {
            return Err("Select exactly one range.".into());
        };
        return bp_data::read_span(report, one.offset, one.len);
    }
    let mut file = report.stamp.checked_file(&report.path)?;
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (i, &Range { offset, len }) in ranges.iter().enumerate() {
        file.seek(SeekFrom::Start(offset as u64))
            .map_err(|e| e.to_string())?;
        let mut read = (&mut file).take(len as u64);
        let got = {
            zip.start_file(
                format!("range_{i:04}_{offset:08x}_{len:08x}.bin"),
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            )
            .map_err(|e| e.to_string())?;
            std::io::copy(&mut read, &mut zip)
        }
        .map_err(|e| e.to_string())?;
        if got != len as u64 {
            return Err("The inspected file has changed.".into());
        }
    }
    if model::Stamp::from_path(&report.path)? != report.stamp {
        return Err("File changed. Rescan before exporting.".into());
    }
    Ok(zip.finish().map_err(|e| e.to_string())?.into_inner())
}
fn validate(path: &Path, ext: &str) -> Result<(), String> {
    if !path.is_absolute()
        || !path
            .extension()
            .is_some_and(|v| v.eq_ignore_ascii_case(ext))
    {
        return Err(format!("Choose a new local .{ext} file."));
    }
    bp_map::output_leaf(path)?;
    bp_map::output_directory(path.parent().ok_or("Missing destination folder.")?)?;
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err("Choose a new file name. Existing files are not overwritten.".into()),
    }
    Ok(())
}
pub(super) fn review(
    report: &Report,
    rows: &[TableRow],
    order: &[usize],
    all: bool,
) -> Result<(), String> {
    let (ranges, total) = plan(rows, order, report.stamp.len)?;
    let (ext, default, title) = if all {
        ("zip", "ranges.zip".into(), "Dump all")
    } else {
        let r = ranges[0];
        (
            "bin",
            format!("{:08x}_{:08x}.bin", r.offset, r.len),
            "Save dump",
        )
    };
    let Some(path) = rfd::FileDialog::new()
        .set_title(title)
        .set_file_name(default)
        .add_filter(
            if all {
                "ZIP archive of raw ranges"
            } else {
                "Raw binary range"
            },
            &[ext],
        )
        .save_file()
    else {
        return Ok(());
    };
    validate(&path, ext)?;
    let message = format!(
        "Save {} original file range(s), {} bytes, to:\n{}\n\n{}\nNo content will be run or unpacked.",
        ranges.len(),
        total,
        path.display(),
        if all {
            "One ZIP containing numbered .bin files."
        } else {
            "One raw .bin file."
        }
    );
    if rfd::MessageDialog::new()
        .set_title(title)
        .set_description(message)
        .set_buttons(rfd::MessageButtons::YesNo)
        .show()
        != rfd::MessageDialogResult::Yes
    {
        return Ok(());
    }
    let bytes = encode(report, &ranges, all)?;
    validate(&path, ext)?;
    let mut out =
        tempfile::NamedTempFile::new_in(path.parent().ok_or("Missing destination folder.")?)
            .map_err(|e| e.to_string())?;
    out.write_all(&bytes)
        .and_then(|()| out.flush())
        .map_err(|err| err.to_string())?;
    validate(&path, ext)?;
    out.persist_noclobber(path)
        .map_err(|err| err.error.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binary_pages_extractor_rejects_unverified_and_oversized_exports() {
        let mut row = TableRow {
            offset: Some(1),
            size: 2,
            cells: vec![String::new(); 8],
        };
        row.cells[6] = "Binary".into();
        assert!(plan(std::slice::from_ref(&row), &[0], 100).is_err());
        row.cells[6] = "PNG".into();
        assert_eq!(plan(std::slice::from_ref(&row), &[0], 100).unwrap().1, 2);
        assert!(plan(std::slice::from_ref(&row), &[0], 2).is_err());
        row.size = LIMIT + 1;
        assert!(plan(&[row], &[0], u64::MAX).is_err());
    }
}
