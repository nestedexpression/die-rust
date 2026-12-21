use super::storage::{self, Buffers, Pending};
use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicBool;

fn fixture() -> (tempfile::TempDir, Pending) {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("source");
    fs::create_dir(&src).unwrap();
    let file = src.join("ordinary.txt");
    fs::write(&file, b"plain text for collection\n").unwrap();
    let cancel = AtomicBool::new(false);
    let cfg = Buffers::default();
    let output = storage::roots(&src, Path::new("collection"), true).unwrap();
    let (data, source) = storage::load(&file, 256, cfg, true, &cancel).unwrap();
    let copy = storage::publish(&output, Path::new("files/one.txt"), &data, cfg, &cancel).unwrap();
    (
        dir,
        Pending {
            source,
            copies: vec![copy],
        },
    )
}

#[test]
fn no_overwrite_no_escape_and_no_unconfirmed_removal() {
    let (dir, pending) = fixture();
    let src = dir.path().join("source");
    let file = pending.source.path.clone();
    let output = src.join("collection");
    let cancel = AtomicBool::new(false);
    let cfg = Buffers::default();
    for rel in [
        "../bad.txt",
        "files/one.txt",
        "files/../secret.txt",
        "files/CON.txt",
        "files/x:stream",
        "files/odd.",
    ] {
        assert!(
            storage::publish(&output, Path::new(rel), b"bad", cfg, &cancel).is_err(),
            "{rel}"
        );
    }
    for bad in [src.as_path(), dir.path(), Path::new("../sibling")] {
        assert!(storage::roots(&src, bad, true).is_err());
    }
    assert_eq!(
        fs::read(&pending.copies[0].path).unwrap(),
        fs::read(&file).unwrap()
    );
    drop(pending);
    assert!(file.is_file());
    assert!(!src.join("bad.txt").exists());
}

#[test]
fn cancellation_preserves_the_original_and_no_partial_publication() {
    let (dir, pending) = fixture();
    let original = pending.source.path.clone();
    let cancelled = AtomicBool::new(true);
    assert!(storage::commit(pending, Buffers::default(), &cancelled).is_err());
    assert!(original.is_file());
    assert!(
        storage::publish(
            dir.path(),
            Path::new("not-written"),
            b"test",
            Buffers::default(),
            &cancelled
        )
        .is_err()
    );
    assert!(!dir.path().join("not-written").exists());
}

#[cfg(windows)]
#[test]
fn commit_uses_verified_file_and_preserves_every_copy() {
    let (_dir, pending) = fixture();
    let original = pending.source.path.clone();
    let target = pending.copies[0].path.clone();
    storage::commit(pending, Buffers::default(), &AtomicBool::new(false)).unwrap();
    assert!(!original.exists());
    assert_eq!(fs::read(target).unwrap(), b"plain text for collection\n");
}

#[cfg(windows)]
#[test]
fn same_bytes_replacement_content_change_link_and_named_stream_keep_original() {
    for case in 0..6 {
        let (dir, pending) = fixture();
        let file = pending.source.path.clone();
        let target = &pending.copies[0].path;
        match case {
            0 | 1 => {
                let p = if case == 0 { &file } else { target };
                let old = dir.path().join("old.txt");
                fs::rename(p, &old).unwrap();
                fs::copy(&old, p).unwrap();
            }
            2 => fs::write(target, b"changed").unwrap(),
            3 => fs::write(&file, b"changed").unwrap(),
            4 => fs::hard_link(&file, dir.path().join("linked.txt")).unwrap(),
            _ => fs::write(format!("{}:extra", file.display()), b"other stream").unwrap(),
        }
        assert!(
            storage::commit(pending, Buffers::default(), &AtomicBool::new(false)).is_err(),
            "{case}"
        );
        assert!(file.is_file(), "{case}");
    }
}

#[test]
fn test_real_link_guard() {
    let temp = tempfile::tempdir().unwrap();
    let other = temp.path().join("distinct");
    let root = temp.path().join("output");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&other).unwrap();
    let link = root.join("files");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&other, &link).unwrap();
    #[cfg(windows)]
    if let Err(e) = std::os::windows::fs::symlink_dir(&other, &link) {
        if e.raw_os_error() != Some(1314) {
            panic!("{e}");
        }
        // Creating symbolic links can require Developer Mode. The separate
        // junction integration test exercises reparse handling in that case.
        return;
    }
    assert!(storage::guard(&link, false).is_err());
    assert!(
        storage::publish(
            &root,
            Path::new("files/escaped"),
            b"test",
            Buffers::default(),
            &AtomicBool::new(false)
        )
        .is_err()
    );
    assert!(!other.join("escaped").exists());
}

use super::{
    Flags,
    core::{self, Action, Settings},
    template::Template,
};
use std::sync::Arc;
use binaryfacet::nfd::NfdMatch;

fn scan(source: &Path, cfg: Settings) -> core::Summary {
    core::run(
        source.to_owned(),
        cfg,
        Flags::default(),
        Arc::new(AtomicBool::new(false)),
        &mut |line| {
            if line.error {
                eprintln!("{}: {}", line.file.display(), line.status);
            }
        },
    )
}

#[test]
fn template_keys_and_single_pass_sanitization() {
    let hit = NfdMatch {
        kind: "Language".into(),
        name: "C/C++".into(),
        version: "".into(),
        info: "{name} : x".into(),
        offset: None,
    };
    let t=Template::parse("{ft}/{arch}/{type}/{name}({version})[{info}]/{md5}_{original_filebasename}_{original_fileextension}_{original_filename}").unwrap();
    let result = t
        .render(Path::new("one.two.dat"), "PE64", "AMD64", &hit, "abc")
        .unwrap();
    assert_eq!(
        result,
        Path::new("PE64/AMD64/Language/C_C++(_)[_name_ _ x]/abc_one.two_two.dat_one.two.dat")
    );
    for spec in [
        "",
        "../X",
        "{bad-key}",
        "{unfinished",
        "X}",
        "/{ft}",
        "C:\\tmp",
        "dir//file",
        "AUX.txt",
        "{ft}/..",
    ] {
        assert!(Template::parse(spec).is_err(), "{spec}");
    }
    for name in ["..", "CON", "NUL.txt", "x."] {
        let hit = NfdMatch {
            name: name.into(),
            ..hit.clone()
        };
        assert!(
            Template::parse("{name}/test")
                .unwrap()
                .render(Path::new("a"), "Binary", "", &hit, "")
                .is_err()
        );
    }
}

#[test]
fn real_nfd_catalog_log_filter_and_output_exclusion() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir(root.join("sub")).unwrap();
    fs::write(root.join("one.txt"), b"plain text\n").unwrap();
    fs::write(root.join("sub/two.txt"), b"more plain text\n").unwrap();
    let cfg = Settings {
        catalog: true,
        copy: true,
        log: true,
        all_types: false,
        kinds: ["Format"].into(),
        all_files: false,
        files: ["Binary"].into(),
        ..Default::default()
    };
    let result = scan(root, cfg.clone());
    assert_eq!(
        (
            result.scanned,
            result.records,
            result.copies,
            result.catalogs,
            result.errors
        ),
        (2, 2, 2, 1, 0)
    );
    let out = root.join("collection");
    let list = fs::read_to_string(out.join("catalog/Binary.Format.Plain text._.LF.txt")).unwrap();
    assert!(
        list.contains("/one.txt\r\n") && list.contains("/sub/two.txt\r\n"),
        "{list}"
    );
    let log = fs::read_to_string(out.join("info.log")).unwrap();
    assert!(log.contains("Original\r\nBinary / Format: Plain text [LF]\r\nFiltered"));
    let md5 = binaryfacet::analysis::md5(b"plain text\n");
    let saved = out.join(format!(
        "files/Binary/Format/Plain text(_)[LF]/{md5}_one.txt"
    ));
    assert_eq!(fs::read(&saved).unwrap(), b"plain text\n");
    let again = scan(
        root,
        Settings {
            action: Action::Remove,
            ..cfg
        },
    );
    assert_eq!(again.scanned, 2);
    assert!(again.errors >= 1 && again.pending.is_empty());
    assert_eq!(fs::read(&saved).unwrap(), b"plain text\n");
    assert!(root.join("one.txt").is_file());
    let filtered = scan(
        root,
        Settings {
            all_files: false,
            files: ["PE32"].into(),
            all_types: false,
            unknown: true,
            ..Default::default()
        },
    );
    assert_eq!((filtered.scanned, filtered.records), (2, 0));
    let shallow = scan(
        root,
        Settings {
            subdirs: false,
            ..Default::default()
        },
    );
    assert_eq!((shallow.scanned, shallow.records), (1, 1));
}

#[test]
fn first_copy_and_remove_all_require_separate_confirmation() {
    for action in [Action::First, Action::Remove] {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("sample.rtf");
        fs::write(&file, b"{\\rtf1\\ansi Example document.}\n").unwrap();
        let result = scan(
            tmp.path(),
            Settings {
                copy: true,
                action,
                ..Default::default()
            },
        );
        assert_eq!(result.errors, 0);
        assert!(result.records > 1, "{result:?}");
        assert_eq!(
            result.copies,
            if action == Action::First {
                1
            } else {
                result.records
            }
        );
        assert_eq!(result.pending.len(), 1);
        assert!(file.is_file());
        let mut ui = super::Collection::default();
        ui.page = super::Page::Review;
        ui.summary = Some(result);
        ui.confirm();
        assert!(ui.progress.is_none() && file.is_file());
        ui.keep();
        assert!(ui.summary.as_ref().unwrap().pending.is_empty() && file.is_file());
    }
}

#[test]
fn malformed_template_or_no_output_does_not_create_files() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("plain.txt");
    fs::write(&src, b"plain text\n").unwrap();
    let result = scan(
        dir.path(),
        Settings {
            copy: true,
            copy_format: "../bad".into(),
            ..Default::default()
        },
    );
    assert!(result.errors > 0 && !dir.path().join("collection").exists());
    let result = scan(dir.path(), Settings::default());
    assert_eq!((result.scanned, result.errors), (1, 0));
    assert!(!dir.path().join("collection").exists());
    assert!(src.is_file());
}

#[test]
fn bounded_zip_members_use_their_own_bytes_and_never_own_an_original() {
    use std::io::Write;
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("archive.zip");
    let file = fs::File::create(&path).unwrap();
    let mut zip = zip::ZipWriter::new(file);
    zip.start_file(
        "../../escape.txt",
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated),
    )
    .unwrap();
    zip.write_all(b"member text\n").unwrap();
    drop(zip.finish().unwrap());
    let mut cfg = Settings {
        all_files: false,
        files: ["Binary"].into(),
        copy: true,
        action: Action::Remove,
        copy_format: "{md5}.txt".into(),
        ..Default::default()
    };
    cfg.flags[7] = true;

    let result = scan(tmp.path(), cfg);
    assert_eq!(
        (result.scanned, result.copies, result.errors),
        (2, 1, 0),
        "{result:?}"
    );
    assert!(result.pending.is_empty() && path.exists());
    let hash = binaryfacet::analysis::md5(b"member text\n");
    let target = result.output.join("files").join(format!("{hash}.txt"));
    assert_eq!(fs::read(target).unwrap(), b"member text\n");
    assert!(!tmp.path().join("escape.txt").exists());
}

fn paint(
    ui: &mut super::Collection,
    ctx: &eframe::egui::Context,
    events: Vec<eframe::egui::Event>,
) {
    use eframe::egui::{self, Pos2, Rect, vec2};
    let frame = egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(683., 426.))),
        events,
        ..Default::default()
    };
    let _ = ctx.run(frame, |ctx| {
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.inner_margin(11.))
            .show(ctx, |panel| {
                let close = ui.draw(panel, &Flags::default());
                assert!(!close);
            });
    });
}

fn click(ui: &mut super::Collection, ctx: &eframe::egui::Context, x: f32, y: f32) {
    use eframe::egui::{self, Event, Modifiers, PointerButton};
    let pos = egui::pos2(x, y);
    for pressed in [true, false] {
        paint(
            ui,
            ctx,
            vec![
                Event::PointerMoved(pos),
                Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                },
            ],
        );
    }
    paint(ui, ctx, Vec::new());
}

fn finish_worker(ui: &mut super::Collection, ctx: &eframe::egui::Context) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while ui.progress.is_some() {
        ui.poll(ctx);
        assert!(std::time::Instant::now() < deadline, "worker timeout");
        std::thread::yield_now();
    }
    assert!(ui.failure.is_empty(), "{}", ui.failure);
}

#[test]
fn collection_gui_qt_coordinates_drive_real_scanner_in_disposable_folder() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("example.txt"), b"example text\n").unwrap();
    let mut view = super::Collection::default();
    view.root = tmp.path().into();
    let ctx = eframe::egui::Context::default();
    super::widgets::configure(&ctx);
    paint(&mut view, &ctx, vec![]);
    click(&mut view, &ctx, 18., 296.);
    assert!(view.settings.catalog);
    click(&mut view, &ctx, 18., 349.);
    assert!(view.settings.copy);
    click(&mut view, &ctx, 20., 183.);
    assert!(!view.settings.all_files);
    click(&mut view, &ctx, 20., 212.);
    assert!(!view.settings.all_types);
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    assert_eq!(view.revision(), 15);
    click(&mut view, &ctx, 625., 51.);
    finish_worker(&mut view, &ctx);
    let result = view.summary.as_ref().unwrap();
    assert_eq!(
        (
            result.scanned,
            result.copies,
            result.catalogs,
            result.errors
        ),
        (1, 1, 1, 0)
    );
    assert!(tmp.path().join("example.txt").exists());
}

#[cfg(windows)]
#[test]
fn review_confirmation_gate_commits_only_on_explicit_selection() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("keep-or-move.txt");
    fs::write(&path, b"an inert text file\n").unwrap();
    let mut view = super::Collection::default();
    view.root = tmp.path().into();
    view.settings.copy = true;
    view.settings.action = Action::First;
    let ctx = eframe::egui::Context::default();
    view.start(&Flags::default());
    finish_worker(&mut view, &ctx);
    assert!(view.page == super::Page::Review && !view.checked && path.is_file());
    assert_eq!(view.settings.action, Action::Keep);
    view.confirm();
    assert!(path.is_file() && view.progress.is_none());
    view.checked = true;
    view.confirm();
    finish_worker(&mut view, &ctx);
    let summary = view.summary.as_ref().unwrap();
    assert_eq!((summary.removed, summary.errors), (1, 0));
    assert!(!path.exists());
}

#[cfg(windows)]
#[test]
#[ignore = "optional NTFS junction test; launches Windows PowerShell to create one disposable local junction"]
fn actual_junction_fixture_cannot_redirect_a_collection() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("result");
    let outside = dir.path().join("outside");
    let link = root.join("files");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&outside).unwrap();
    let exe = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let ok=std::process::Command::new(exe)
        .env("STRATA_TEST_LINK",&link).env("STRATA_TEST_TARGET",&outside)
        .args(["-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop'; New-Item -ItemType Junction -Path $env:STRATA_TEST_LINK -Target $env:STRATA_TEST_TARGET | Out-Null"])
        .status().unwrap();
    assert!(ok.success());
    assert!(fs::symlink_metadata(&link).is_ok());
    assert!(storage::guard(&link, false).is_err());
    assert!(
        storage::publish(
            &root,
            Path::new("files/never-here.txt"),
            b"probe",
            Buffers::default(),
            &AtomicBool::new(false)
        )
        .is_err()
    );
    assert!(!outside.join("never-here.txt").exists());
}
