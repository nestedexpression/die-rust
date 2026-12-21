//! Bounded desktop ZIP extraction. Nothing launches output or trusts a
//! member path as an absolute destination. Output is always a new directory.
use super::{Report, egui, model, widgets};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use zip::{CompressionMethod, ZipArchive};

#[path = "archive_axml.rs"]
mod axml;

const INPUT_LIMIT: u64 = 256 * 1024 * 1024;
const OUTPUT_LIMIT: u64 = 64 * 1024 * 1024;
const FILE_LIMIT: u64 = 16 * 1024 * 1024;
const COUNT_LIMIT: usize = 512;
const MANIFEST_COUNT_LIMIT: usize = 4096;

#[derive(Default)]
pub(super) struct Export {
    destination: Option<PathBuf>,
    job: Option<Receiver<Result<(PathBuf, usize), String>>>,
    status: String,
    manifest: Option<((model::Stamp, bool), Receiver<Result<String, String>>)>,
    text: Option<((model::Stamp, bool), Result<String, String>)>,
}

pub(super) fn supports(r: &Report) -> bool {
    r.value["archive"]["format"].as_str() == Some("ZIP")
        && r.stamp.len <= INPUT_LIMIT
        && r.value["archive"]["declared_entries"]
            .as_u64()
            .is_some_and(|n| n <= COUNT_LIMIT as u64)
}

pub(super) fn manifest_present(r: &Report) -> bool {
    has_manifest(r, "META-INF/MANIFEST.MF")
}

pub(super) fn android_manifest_present(r: &Report) -> bool {
    has_manifest(r, "AndroidManifest.xml")
}

fn has_manifest(r: &Report, name: &str) -> bool {
    r.value["archive"]["format"].as_str() == Some("ZIP")
        && r.stamp.len <= INPUT_LIMIT
        && r.value["archive"]["declared_entries"]
            .as_u64()
            .is_some_and(|n| n <= MANIFEST_COUNT_LIMIT as u64)
        && r.value["archive"]["entries"]
            .as_array()
            .is_some_and(|entries| {
                entries.iter().any(|e| {
                    e["name"].as_str() == Some(name) && e["directory"].as_bool() == Some(false)
                })
            })
}

fn refused(reason: impl Into<String>) -> io::Error {
    io::Error::other(reason.into())
}

fn member_path(input: &str, dir: bool) -> io::Result<PathBuf> {
    let bad = || refused("Archive contains an unsafe member name; nothing was published.");
    if input.is_empty() || input.len() > 320 || input.contains('\\') {
        return Err(bad());
    }
    let input = if dir {
        input.strip_suffix('/').unwrap_or(input)
    } else {
        input
    };
    let mut path = PathBuf::new();
    for (i, part) in input.split('/').enumerate() {
        let stem = part
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end()
            .to_ascii_uppercase();
        let device = matches!(
            stem.as_str(),
            "CON" | "NUL" | "AUX" | "PRN" | "CONIN$" | "CONOUT$"
        ) || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|n| {
                n.len() == 1 && n.as_bytes()[0].is_ascii_digit() || matches!(n, "¹" | "²" | "³")
            });
        if i >= 16 || part.is_empty() || part.len() > 120 || part.starts_with(' ')
            || part.ends_with(['.', ' ']) || device
            || part.chars().any(|c| c.is_control() || "<>:\"|?*".contains(c)
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        {
            return Err(bad());
        }
        path.push(part);
    }
    Ok(path)
}

fn ordinary_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        if !m.is_dir() || m.file_type().is_symlink() {
            return false;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if m.file_attributes() & 0x400 != 0 {
                return false;
            }
        }
        true
    })
}

fn mkdirs(root: &Path, path: &Path) -> io::Result<()> {
    let mut current = root.to_path_buf();
    for part in path.components() {
        let std::path::Component::Normal(part) = part else {
            return Err(refused("Unsafe output component."));
        };
        current.push(part);
        match fs::create_dir(&current) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        if !ordinary_dir(&current) {
            return Err(refused("Output path is not a normal directory."));
        }
    }
    Ok(())
}

fn open_zip(
    source: &Path,
    stamp: model::Stamp,
    count_limit: usize,
) -> io::Result<ZipArchive<io::BufReader<File>>> {
    if stamp.len > INPUT_LIMIT {
        return Err(refused("ZIP is over the 256 MiB input limit."));
    }
    let file = stamp.checked_file(source).map_err(refused)?;
    // Reject a huge central directory before the general ZIP reader allocates.
    // These limits are backed by the bounded structural parser of the same handle.
    let mut file = io::BufReader::new(file);
    use std::io::{Seek, SeekFrom};
    let n = stamp.len.min(65_557) as usize;
    file.seek(SeekFrom::Start(stamp.len - n as u64))?;
    let mut eocd = vec![0; n];
    file.read_exact(&mut eocd)?;
    let end = (0..n.saturating_sub(21))
        .rev()
        .find(|&at| {
            eocd.get(at..at + 4) == Some(b"PK\x05\x06")
                && (at + 22 + usize::from(u16::from_le_bytes([eocd[at + 20], eocd[at + 21]]))) == n
        })
        .ok_or_else(|| refused("ZIP directory is missing or incomplete."))?;
    let raw = &eocd[end..];
    let word = |i| u16::from_le_bytes([raw[i], raw[i + 1]]);
    let cd_size = u32::from_le_bytes(raw[12..16].try_into().unwrap());
    if word(4) != 0
        || word(6) != 0
        || word(8) != word(10)
        || usize::from(word(10)) > count_limit
        || cd_size
            > if count_limit == COUNT_LIMIT {
                1024 * 1024
            } else {
                4 * 1024 * 1024
            }
    {
        return Err(refused(
            "Split, ZIP64, or oversized directories are not supported.",
        ));
    }
    if end >= 20 && eocd.get(end - 20..end - 16) == Some(b"PK\x06\x07") {
        return Err(refused("ZIP64 archives are not supported for Unpack."));
    }
    file.seek(SeekFrom::Start(0))?;
    let zip = ZipArchive::new(file).map_err(|e| refused(e.to_string()))?;
    if zip.len() > count_limit || zip.len() != usize::from(word(10)) {
        return Err(refused("Archive directory count failed verification."));
    }
    Ok(zip)
}

fn manifest_text(source: &Path, stamp: model::Stamp, android: bool) -> io::Result<String> {
    let mut zip = open_zip(source, stamp, MANIFEST_COUNT_LIMIT)?;
    let mut entry = zip
        .by_name(if android {
            "AndroidManifest.xml"
        } else {
            "META-INF/MANIFEST.MF"
        })
        .map_err(|e| refused(e.to_string()))?;
    if entry.encrypted()
        || entry.is_dir()
        || entry.size() > 256 * 1024
        || !matches!(
            entry.compression(),
            CompressionMethod::Stored | CompressionMethod::Deflated
        )
    {
        return Err(refused(
            "The manifest is encrypted, oversized, or uses an unsupported method.",
        ));
    }
    let size = entry.size();
    let expected = entry.crc32();
    let mut data = Vec::with_capacity(size as usize);
    (&mut entry).take(size + 1).read_to_end(&mut data)?;
    if data.len() as u64 != size
        || crc32fast::hash(&data) != expected
        || model::Stamp::from_path(source).map_err(refused)? != stamp
    {
        return Err(refused("Manifest bytes could not be verified."));
    }
    if android && data.starts_with(b"\x03\0") {
        return axml::render(&data).map_err(refused);
    }
    let text = std::str::from_utf8(&data).map_err(|_| refused("Manifest is not UTF-8 text."))?;
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return Err(refused("Manifest contains non-text data."));
    }
    Ok(text.replace("\r\n", "\n"))
}

fn export(source: &Path, stamp: model::Stamp, destination: &Path) -> io::Result<(PathBuf, usize)> {
    let target = destination.canonicalize()?;
    if !ordinary_dir(&target) {
        return Err(refused("Choose a normal output directory."));
    }
    let mut zip = open_zip(source, stamp, COUNT_LIMIT)?;
    let mut files = Vec::with_capacity(zip.len());
    let mut seen = BTreeSet::new();
    let mut size = 0u64;
    for index in 0..zip.len() {
        let item = zip.by_index(index).map_err(|e| refused(e.to_string()))?;
        let dir = item.is_dir();
        let mode = item.unix_mode().unwrap_or(0) & 0o170000;
        if item.encrypted()
            || !matches!(
                item.compression(),
                CompressionMethod::Stored | CompressionMethod::Deflated
            )
            || mode != 0 && mode != if dir { 0o040000 } else { 0o100000 }
        {
            return Err(refused(
                "Encrypted, linked, or unsupported member; nothing was published.",
            ));
        }
        let displayed = item.name().map_err(|e| refused(e.to_string()))?;
        let name = member_path(&displayed, dir)?;
        let key = displayed.trim_end_matches('/').to_lowercase();
        if !seen.insert(key) {
            return Err(refused(
                "Archive member names conflict; nothing was published.",
            ));
        }
        size = size
            .checked_add(item.size())
            .ok_or_else(|| refused("Archive size overflow."))?;
        if item.size() > FILE_LIMIT || size > OUTPUT_LIMIT || dir && item.size() != 0 {
            return Err(refused("Archive exceeds the unpacking safety limits."));
        }
        files.push((name, dir, item.size(), item.crc32()));
    }
    if files.is_empty() {
        return Err(refused("Archive contains no entries."));
    }
    let pending = tempfile::Builder::new()
        .prefix("BinaryFacet-unpacked-")
        .tempdir_in(&target)?;
    for (index, (name, dir, expected, checksum)) in files.iter().enumerate() {
        let root = pending.path();
        if *dir {
            mkdirs(root, name)?;
            continue;
        }
        mkdirs(root, name.parent().unwrap_or_else(|| Path::new("")))?;
        let mut item = zip.by_index(index).map_err(|e| refused(e.to_string()))?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(root.join(name))?;
        let mut remaining = *expected;
        let mut crc = crc32fast::Hasher::new();
        let mut buffer = vec![0u8; 64 * 1024];
        while remaining != 0 {
            let want = remaining.min(buffer.len() as u64) as usize;
            item.read_exact(&mut buffer[..want])?;
            output.write_all(&buffer[..want])?;
            crc.update(&buffer[..want]);
            remaining -= want as u64;
        }
        if item.read(&mut [0u8; 1])? != 0 || crc.finalize() != *checksum {
            return Err(refused(
                "Member length or CRC does not match; nothing was published.",
            ));
        }
        output.flush()?;
    }
    if model::Stamp::from_path(source).map_err(refused)? != stamp {
        return Err(refused(
            "Source changed during unpacking; nothing was published.",
        ));
    }
    let count = files.iter().filter(|(_, dir, _, _)| !*dir).count();
    Ok((pending.keep(), count))
}

impl Export {
    pub(super) fn manifest(&mut self, ui: &mut egui::Ui, report: &Report, android: bool) {
        let stamp = report.stamp;
        let key = (stamp, android);
        if self
            .manifest
            .as_ref()
            .is_some_and(|(current, _)| *current != key)
        {
            self.manifest = None;
        }
        let done = self
            .manifest
            .as_ref()
            .and_then(|(_, job)| match job.try_recv() {
                Ok(x) => Some(x),
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Err("Manifest reader stopped.".into()))
                }
                Err(mpsc::TryRecvError::Empty) => None,
            });
        if let Some(done) = done {
            self.manifest = None;
            self.text = Some((key, done));
        }
        if let Some((_, text)) = self.text.as_ref().filter(|(current, _)| *current == key) {
            match text {
                Ok(text) => {
                    let mut readonly = text.as_str();
                    egui::ScrollArea::both()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut readonly)
                                    .font(egui::FontId::monospace(13.))
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(12),
                            );
                        });
                }
                Err(message) => {
                    ui.label(message);
                }
            }
            return;
        }
        if self.manifest.is_none() {
            let path = report.path.clone();
            let (send, receive) = mpsc::channel();
            let ctx = ui.ctx().clone();
            let viewport = ctx.viewport_id();
            match std::thread::Builder::new()
                .name("strata-manifest".into())
                .spawn(move || {
                    let _ =
                        send.send(manifest_text(&path, stamp, android).map_err(|e| e.to_string()));
                    ctx.request_repaint_of(viewport);
                }) {
                Ok(_) => self.manifest = Some((key, receive)),
                Err(e) => self.text = Some((key, Err(e.to_string()))),
            }
        }
        ui.spinner();
        ui.label("Reading manifest…");
    }

    pub(super) fn show(&mut self, ui: &mut egui::Ui, report: &Report) {
        if let Some(done) = self.job.as_ref().and_then(|job| match job.try_recv() {
            Ok(x) => Some(x),
            Err(mpsc::TryRecvError::Disconnected) => Some(Err("Unpack worker stopped.".into())),
            Err(mpsc::TryRecvError::Empty) => None,
        }) {
            self.job = None;
            self.status = match done {
                Ok((path, count)) => format!("Unpacked {count} files into {}", path.display()),
                Err(err) => err,
            };
        }
        let busy = self.job.is_some();
        let available = ui.available_rect_before_wrap();
        let button = |ui: &mut egui::Ui, x, y, w, icon, label, enabled| {
            widgets::icon_button(
                ui,
                widgets::rect(available.left() + x, available.top() + y, w, 24.),
                icon,
                label,
                enabled,
            )
        };
        ui.label(report.path.display().to_string());
        ui.label(
            "ZIP files are verified and written to a new folder. Existing files are not changed.",
        );
        ui.add_space(13.);
        let y = ui.cursor().top() - available.top();
        let browse = button(ui, 0., y, 147., "Openfile", "Choose folder…", !busy);
        if browse.clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_title("Choose unpack destination")
                .pick_folder()
        {
            self.destination = Some(path);
            self.status.clear();
        }
        let unpack = button(
            ui,
            153.,
            y,
            97.,
            "Extract",
            "Unpack",
            supports(report) && !busy && self.destination.is_some(),
        );
        if unpack.clicked()
            && let Some(destination) = self.destination.clone()
        {
            let path = report.path.clone();
            let stamp = report.stamp;
            let (send, receive) = mpsc::channel();
            let ctx = ui.ctx().clone();
            let viewport = ctx.viewport_id();
            match std::thread::Builder::new()
                .name("strata-unpack".into())
                .spawn(move || {
                    let _ =
                        send.send(export(&path, stamp, &destination).map_err(|e| e.to_string()));
                    ctx.request_repaint_of(viewport);
                }) {
                Ok(_) => {
                    self.job = Some(receive);
                    self.status = "Unpacking…".into();
                }
                Err(e) => self.status = e.to_string(),
            }
        }
        ui.add_space(34.);
        if let Some(path) = &self.destination {
            ui.label(path.display().to_string());
        }
        if !self.status.is_empty() {
            ui.add(egui::Label::new(&self.status).selectable(true).wrap());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn path_rules_for_windows_and_unix() {
        for name in [
            "../x",
            "/x",
            "C:/x",
            "x:alt",
            "foo\\..\\x",
            "NUL",
            "a/LPT1.txt",
            "a/COM¹.txt",
            "name. ",
            "a//b",
        ] {
            assert!(member_path(name, false).is_err(), "{name}");
        }
        assert_eq!(
            member_path("docs/hello.txt", false).unwrap(),
            Path::new("docs").join("hello.txt")
        );
    }

    fn create_zip(path: &Path, name: &str) {
        let mut zip = zip::ZipWriter::new(File::create(path).unwrap());
        zip.start_file(
            name,
            zip::write::SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated),
        )
        .unwrap();
        zip.write_all(b"harmless fixture").unwrap();
        zip.finish().unwrap();
    }

    #[test]
    fn manifest_reads_only_named_text_member() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("test.jar");
        create_zip(&path, "META-INF/MANIFEST.MF");
        let text = manifest_text(&path, model::Stamp::from_path(&path).unwrap(), false).unwrap();
        assert_eq!(text, "harmless fixture");
    }

    #[test]
    fn unpack_only_inside_a_fresh_folder_and_preserve_source() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("input.zip");
        create_zip(&path, "docs/hello.txt");
        let before = fs::read(&path).unwrap();
        let (output, count) = export(
            &path,
            model::Stamp::from_path(&path).unwrap(),
            fixture.path(),
        )
        .unwrap();
        assert_eq!(count, 1);
        assert!(output.starts_with(fixture.path().canonicalize().unwrap()));
        assert_eq!(
            fs::read(output.join("docs/hello.txt")).unwrap(),
            b"harmless fixture"
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        create_zip(&path, "../escape.txt");
        assert!(
            export(
                &path,
                model::Stamp::from_path(&path).unwrap(),
                fixture.path()
            )
            .is_err()
        );
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 2);
    }
}
