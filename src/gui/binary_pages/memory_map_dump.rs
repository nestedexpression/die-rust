// Read-only export for memory-map regions. Never opens a device, live process,
// source document or pre-existing output for writing. The JSON is data only.
type MapSpans = [(usize, usize, String)];

// Check root to leaf, before touching the destination name. Windows treats
// drive-relative names, alternate streams, and DOS devices as separate targets.
pub(super) fn output_directory(dir: &Path) -> Result<(), String> {
    use std::path::Component;
    if !dir.is_absolute() || dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("Choose an absolute folder without parent traversal.".into());
    }
    #[cfg(windows)]
    if !matches!(dir.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_)))
    {
        return Err("Choose an ordinary local drive path.".into());
    }
    let parents = dir.ancestors().collect::<Vec<_>>();
    for p in parents.into_iter().rev() {
        let meta = std::fs::symlink_metadata(p).map_err(|e| e.to_string())?;
        if !meta.is_dir() || meta.is_symlink() {
            return Err("Choose a folder without symbolic links.".into());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                return Err("Choose a folder without reparse points.".into());
            }
        }
    }
    Ok(())
}

pub(super) fn output_leaf(path: &Path) -> Result<(), String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("Choose a plain file name.")?;
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let device = matches!(
        stem.as_str(),
        "CON" | "PRN" | "NUL" | "AUX" | "CONIN$" | "CONOUT$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|s| {
            matches!(
                s,
                "0" | "1"
                    | "2"
                    | "3"
                    | "4"
                    | "5"
                    | "6"
                    | "7"
                    | "8"
                    | "9"
                    | "\u{b9}"
                    | "\u{b2}"
                    | "\u{b3}"
            )
        });
    if device
        || name.ends_with(['.', ' '])
        || name
            .chars()
            .any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
    {
        return Err("Choose a plain local file name, not a device or stream.".into());
    }
    Ok(())
}

fn dump_part(s: &str) -> String {
    let label = s
        .chars()
        .take(100)
        .map(|c| {
            if c.is_control() || "<>:\"/\\|?*".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect::<String>();
    label.trim().to_owned()
}

fn dump_leaf(at: usize, len: usize, label: &str) -> String {
    let hex = |n: usize| display_at(n as u64, width_for(n as u64));
    format!("{}_{}_{}.bin", hex(at), hex(len), dump_part(label))
}

fn dump_folder(report: &Report) -> String {
    let name = report
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Data");
    let base = dump_part(name.split('.').next().unwrap_or_default());
    format!(
        "{}.patch.json",
        if base.is_empty() {
            "Data"
        } else {
            base.as_str()
        }
    )
}

/// Return one entry per file-backed record, in the same order as the map.
pub(super) fn dump_all(report: &Report, ranges: &MapSpans) -> Result<(), String> {
    if ranges.is_empty() {
        return Err("No file-backed ranges to dump.".into());
    }
    let mut chooser = rfd::FileDialog::new().set_title("Dump all");
    if let Some(parent) = report.path.parent() {
        chooser = chooser.set_directory(parent);
    }
    let Some(dir) = chooser.pick_folder() else {
        return Ok(());
    };
    export_map(report, ranges, &dir, None)
}

pub(super) fn dump_one(report: &Report, at: usize, len: usize, label: &str) -> Result<(), String> {
    let mut chooser = rfd::FileDialog::new()
        .set_title("Save dump")
        .add_filter("Raw data", &["bin"])
        .set_file_name(dump_leaf(at, len, label));
    if let Some(parent) = report.path.parent() {
        chooser = chooser.set_directory(parent);
    }
    let Some(path) = chooser.save_file() else {
        return Ok(());
    };
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
    {
        return Err("Choose a new .bin file.".into());
    }
    let dir = path.parent().ok_or("Choose a destination directory.")?;
    export_map(report, &[(at, len, label.to_owned())], dir, Some(&path))
}

fn export_map(
    report: &Report,
    ranges: &MapSpans,
    dir: &Path,
    single: Option<&Path>,
) -> Result<(), String> {
    use std::io::{Seek, SeekFrom};
    if ranges.is_empty() || ranges.len() > 4096 || (single.is_some() && ranges.len() != 1) {
        return Err("Invalid memory-map record count.".into());
    }
    output_directory(dir)?;
    let index = if let Some(one) = single {
        if one.parent() != Some(dir) {
            return Err("Invalid dump location.".into());
        }
        let mut path = one.as_os_str().to_owned();
        path.push(".patch.json");
        PathBuf::from(path)
    } else {
        dir.join(dump_folder(report))
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut check = |p: &Path| -> Result<(), String> {
        if p.parent() != Some(dir) || !seen.insert(p.to_string_lossy().to_lowercase()) {
            return Err("Duplicate or invalid export name.".into());
        }
        output_leaf(p)?;
        match std::fs::symlink_metadata(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => Err("Choose an empty destination. Existing files are never replaced.".into()),
        }
    };
    check(&index)?;
    let mut total = 0u64;
    let mut plans = Vec::with_capacity(ranges.len());
    let mut records = Vec::with_capacity(ranges.len());
    for (offset, size, name) in ranges {
        let (at, len) = (*offset as u64, *size as u64);
        total = total.checked_add(len).ok_or("Selection size overflow.")?;
        if len == 0
            || at.checked_add(len).is_none_or(|end| end > report.stamp.len)
            || total > report.flags.max_bytes
        {
            return Err("The selected range is outside the file or its configured limit.".into());
        }
        let file = single
            .map(Path::to_owned)
            .unwrap_or_else(|| dir.join(dump_leaf(*offset, *size, name)));
        check(&file)?;
        let readable = file
            .to_str()
            .ok_or("Output path is not representable in JSON.")?;
        records.push(serde_json::json!({"filename":readable,"offset":at,"size":len}));
        plans.push((file, at, len));
    }
    let mut src = report.stamp.checked_file(&report.path)?;
    let mut queued = Vec::with_capacity(plans.len() + 1);
    // Keep only temporary paths, not thousands of open file handles. Validate
    // all data and the final scan stamp before making any final name visible.
    for (dest, at, len) in plans {
        src.seek(SeekFrom::Start(at)).map_err(|e| e.to_string())?;
        let mut file = tempfile::NamedTempFile::new_in(dir).map_err(|e| e.to_string())?;
        let n = std::io::copy(
            &mut std::io::Read::by_ref(&mut src).take(len),
            file.as_file_mut(),
        )
        .map_err(|e| e.to_string())?;
        if n != len {
            return Err("File changed during the read.".into());
        }
        queued.push((dest, file.into_temp_path()));
    }
    if model::Stamp::from_path(&report.path)? != report.stamp {
        return Err("The file has changed since this scan.".into());
    }
    let mut json = tempfile::NamedTempFile::new_in(dir).map_err(|e| e.to_string())?;
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut ser = serde_json::Serializer::with_formatter(json.as_file_mut(), formatter);
    serde::Serialize::serialize(&records, &mut ser).map_err(|e| e.to_string())?;
    json.write_all(b"\n").map_err(|e| e.to_string())?;
    queued.push((index, json.into_temp_path()));
    // A race at commit must never clobber a file created by someone else.
    // Publish the index last; on failure leave already committed user data.
    output_directory(dir)?;
    for (final_path, stage) in queued {
        stage
            .persist_noclobber(final_path)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod dump_tests {
    use super::*;
    #[test]
    fn memory_map_destinations_reject_devices_streams_and_parent_traversal() {
        let folder = tempfile::tempdir().unwrap();
        assert!(output_directory(folder.path()).is_ok());
        assert!(output_directory(Path::new("relative")).is_err());
        assert!(output_directory(&folder.path().join("..")).is_err());
        for bad in [
            "LPT3.bin",
            "nuL.bin",
            "stdout:extra.bin",
            "cOn .bin",
            "COM1.backup.bin",
            "a.bin.",
        ] {
            assert!(output_leaf(&folder.path().join(bad)).is_err(), "{bad}");
        }
        assert!(output_leaf(&folder.path().join("sample.bin")).is_ok());
    }
    #[test]
    fn memory_map_exports_are_bounded_and_never_overwrite() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("metadata.qa.bin");
        std::fs::write(&file, b"0123456789ABCDEFG").unwrap();
        let r = Report::from_file(
            file.clone(),
            Flags {
                analysis: false,
                yara: false,
                nfd: false,
                signatures: false,
                ..Default::default()
            },
        )
        .unwrap();
        let spans = [(2, 4, "Data".to_owned()), (6, 5, ".sample".to_owned())];
        assert!(export_map(&r, &[(1, 19, "Data".into())], folder.path(), None).is_err());
        assert!(
            export_map(
                &r,
                &[spans[0].clone(), spans[0].clone()],
                folder.path(),
                None
            )
            .is_err()
        );
        assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 1);
        export_map(&r, &spans, folder.path(), None).unwrap();
        let index = std::fs::read(folder.path().join("metadata.patch.json")).unwrap();
        let data: serde_json::Value = serde_json::from_slice(&index).unwrap();
        assert_eq!(data[0]["offset"], 2);
        assert_eq!(data[1]["size"], 5);
        assert_eq!(
            std::fs::read(data[0]["filename"].as_str().unwrap()).unwrap(),
            b"2345"
        );
        assert_eq!(
            std::fs::read(data[1]["filename"].as_str().unwrap()).unwrap(),
            b"6789A"
        );
        assert!(export_map(&r, &spans, folder.path(), None).is_err());
        assert_eq!(
            std::fs::read(folder.path().join("metadata.patch.json")).unwrap(),
            index
        );
        let one = folder.path().join("pick.bin");
        export_map(&r, &spans[..1], folder.path(), Some(&one)).unwrap();
        assert!(folder.path().join("pick.bin.patch.json").is_file());
        assert_eq!(std::fs::read(one).unwrap(), b"2345");
        assert_eq!(std::fs::read(file).unwrap(), b"0123456789ABCDEFG");
        assert_eq!(
            Path::new(&dump_leaf(0, 1024, "../folder\\name:sample"))
                .components()
                .count(),
            1
        );
    }
}
