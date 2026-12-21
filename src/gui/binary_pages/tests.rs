use super::*;
include!("search_tests.rs");
use std::time::{Duration, Instant};

fn bytes() -> Vec<u8> {
    (0u8..=255).cycle().take(1024).collect()
}
fn report() -> (tempfile::TempDir, Report) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("synthetic.bin");
    std::fs::write(&path, bytes()).unwrap();
    let flags = Flags {
        analysis: false,
        yara: false,
        signatures: false,
        nfd: false,
        ..Default::default()
    };
    let report = Report::from_file(path, flags).unwrap();
    (temp, report)
}

#[test]
fn binary_pages_info_text_json_xml_flat_views() {
    let (_temp, r) = report();
    let details = bp_info::Details::Rows(info_fields(&r, false));
    let text = bp_info::render(&details, 0, 0, true, 1024);
    assert!(text.contains("    Size: 1024(1.00 KiB)\n"), "{text}");
    assert!(
        text.contains(
            "    File type: Binary\n    String: Binary\n    MIME: application/octet-stream\n"
        ),
        "{text}"
    );
    let json: serde_json::Value =
        serde_json::from_str(&bp_info::render(&details, 0, 1, true, 1024)).unwrap();
    assert_eq!(json["data"]["Info"]["Size"], "1024(1.00 KiB)");
    let xml = bp_info::render(&details, 0, 2, false, 1024);
    assert!(xml.starts_with("\n<data>\n    <record name=\"Info\">"));
    assert!(xml.contains("<record name=\"Size\" value=\"1024\"/>"));
    let entropy = bp_info::Details::Entropy("8".into(), "packed".into());
    assert_eq!(
        bp_info::render(&entropy, 2, 0, true, 1024),
        "Entropy: 8(packed)\n"
    );
    assert_eq!(
        bp_info::render(&entropy, 2, 1, true, 1024),
        "{\n    \"data\": {\n        \"Entropy\": \"8(packed)\"\n    }\n}\n"
    );
    let empty = bp_info::Details::Check(vec![]);
    assert_eq!(bp_info::render(&empty, 3, 2, true, 1024), "\n<data/>\n");
}

#[test]
fn binary_pages_search_matching_encodings_numbers_and_bounds() {
    let mut q = bp_data::Query {
        text: "AbA".into(),
        ..Default::default()
    };
    let rows = q.run(b"ababa").unwrap();
    assert_eq!(
        rows.iter().map(|r| r.offset.unwrap()).collect::<Vec<_>>(),
        // Native MultiSearch advances by three bytes after this match.
        [0]
    );
    q.case_sensitive = true;
    assert!(q.run(b"ababa").unwrap().is_empty());
    q.encoding = 1;
    q.text = "xy".into();
    assert_eq!(q.run(b"_x\0y\0").unwrap()[0].offset, Some(1));
    q.encoding = 2;
    q.text = "é".into();
    assert_eq!(q.run("té".as_bytes()).unwrap()[0].size, 2);
    q.kind = 1;
    q.text = "0? ?? 03".into();
    assert_eq!(q.run(&bytes()).unwrap().len(), 4);
    for invalid in ["?", "xx", "ZZ", "0", ""] {
        q.text = invalid.into();
        assert!(q.pattern().is_err());
    }
    q.kind = 2;
    q.width = 2;
    q.text = "12345678".into();
    assert_eq!(q.run(&[0x78, 0x56, 0x34, 0x12]).unwrap().len(), 1);
    q.big = true;
    assert_eq!(q.run(&[0x12, 0x34, 0x56, 0x78]).unwrap().len(), 1);
    q.width = 4;
    q.text = "-128".into();
    assert_eq!(q.run(&[0x80]).unwrap().len(), 1);
    q.width = 5;
    assert!(q.pattern().is_err());
    q.width = 12;
    q.text = "1.5".into();
    assert_eq!(q.run(&1.5f32.to_be_bytes()).unwrap().len(), 1);
    q.width = 13;
    q.text = "2.25".into();
    assert_eq!(q.run(&2.25f64.to_be_bytes()).unwrap().len(), 1);
    q.width = 3;
    q.text = "00".into();
    assert!(q.run(&[0; 7]).unwrap().is_empty());
}

fn paint(
    b: &mut BinaryPages,
    ctx: &egui::Context,
    r: &Report,
    d: Dialog,
    events: Vec<egui::Event>,
) {
    let input = egui::RawInput {
        screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(815., 486.))),
        events,
        ..Default::default()
    };
    let _ = ctx.run(input, |ctx| {
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ctx, |ui| {
                widgets::inside(
                    ui,
                    Rect::from_min_size(pos2(239., 39.), vec2(565., 436.)),
                    "bp-test",
                    |ui| {
                        b.draw(ui, d, r, &Icons::new(ctx), &mut None);
                    },
                );
            });
    });
}

fn click(b: &mut BinaryPages, ctx: &egui::Context, r: &Report, d: Dialog, x: f32, y: f32) {
    let pos = pos2(x, y);
    for pressed in [true, false] {
        paint(
            b,
            ctx,
            r,
            d,
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
    }
    paint(b, ctx, r, d, vec![]);
}

#[test]
fn binary_pages_entrypoints_paint_at_measured_size_and_drive_workers() {
    let (_temp, report) = report();
    let ctx = egui::Context::default();
    widgets::configure(&ctx);
    let mut pages = BinaryPages::default();
    for d in [
        Dialog::Info,
        Dialog::MemoryMap,
        Dialog::Tab(Tab::Histogram),
        Dialog::Tab(Tab::Hashes),
        Dialog::Tab(Tab::Entropy),
        Dialog::Metadata("Search"),
        Dialog::Metadata("Extractor"),
    ] {
        paint(&mut pages, &ctx, &report, d, vec![]);
    }
    click(
        &mut pages,
        &ctx,
        &report,
        Dialog::Metadata("Extractor"),
        781.,
        49.,
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        for d in [
            Dialog::Tab(Tab::Hashes),
            Dialog::Tab(Tab::Entropy),
            Dialog::Metadata("Extractor"),
        ] {
            paint(&mut pages, &ctx, &report, d, vec![]);
        }
        if pages.hash.report.is_some()
            && pages.entropy.report.is_some()
            && pages.extractor.pending.is_none()
        {
            break;
        }
        assert!(Instant::now() < deadline, "{:?}", pages.error);
        std::thread::yield_now();
    }
    assert!(pages.error.is_none(), "{:?}", pages.error);
    assert!(pages.extractor.ran && pages.extractor.rows.is_empty());
    let h = pages.hash.report.as_ref().unwrap();
    assert_eq!(h.hash, "b2ea9f7fcea831a4a63b213f41a8855b");
    assert_eq!(&h.rows[0].cells[..3], ["Data", "0000", "0400"]);
    let e = pages.entropy.report.as_ref().unwrap();
    assert_eq!((e.total, e.status.as_str()), (8.0, "packed"));
    assert_eq!(pages.entropy.parts, 2);
    assert_eq!(e.frequencies.len(), 256);
    pages.address = "fe".into();
    paint(&mut pages, &ctx, &report, Dialog::MemoryMap, vec![]);
    click(&mut pages, &ctx, &report, Dialog::MemoryMap, 533., 79.);
    assert_eq!(pages.jump, 254);
    let query = Dialog::Metadata("Search");
    // The map arrow now performs the numeric query and leaves Search
    // controls disabled until that worker completes.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        paint(&mut pages, &ctx, &report, query, vec![]);
        if pages.search.pending.is_none() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "memory-map numeric search did not complete"
        );
        std::thread::yield_now();
    }
    assert_eq!(
        pages
            .search
            .rows
            .iter()
            .map(|row| row.offset)
            .collect::<Vec<_>>(),
        [Some(0xfe), Some(0x1fe), Some(0x2fe), Some(0x3fe)]
    );
    // The icon-aware Search row places Signature at x=462..546.
    click(&mut pages, &ctx, &report, query, 504., 51.);
    assert!(pages.editing && pages.query.kind == 1);
    assert!(pages.dismiss_modal());
}

#[test]
fn binary_pages_visual_grid_tracks_ranges_and_flat_data() {
    let data = bytes();
    let tiles = bp_data::tiles(&data, 10, 10);
    assert_eq!(tiles.len(), 100);
    assert_eq!((tiles[0].offset, tiles[0].size), (0, 10));
    assert!((tiles[0].entropy - 10f64.log2()).abs() < 1e-10);
    assert_eq!((tiles[99].offset, tiles[99].size), (1013, 10));
    let all = bp_data::tiles(&vec![0; 16384], 3, 3);
    assert_eq!(all.iter().map(|c| c.size).sum::<usize>(), 16380);
    assert!(all.iter().all(|c| c.zero == 1.0 && c.entropy == 0.0));
    let (_tmp, report) = report();
    assert_eq!(bp_data::read_span(&report, 1022, 2).unwrap(), [254, 255]);
    assert!(bp_data::read_span(&report, 1023, 2).is_err());
    assert!(bp_data::read_span(&report, usize::MAX, 1).is_err());
}

#[test]
fn binary_pages_visual_schema_selection_and_search_worker() {
    let (_temp, r) = report();
    let ctx = egui::Context::default();
    widgets::configure(&ctx);
    let mut pages = BinaryPages::default();
    let viz = Dialog::Tab(Tab::Histogram);
    paint(&mut pages, &ctx, &r, viz, vec![]);
    click(&mut pages, &ctx, &r, viz, 323., 87.);
    let query = bp_data::Query {
        kind: 1,
        text: "01 02 03".into(),
        ..Default::default()
    };
    let raw = bytes();
    assert_eq!(query.run(&raw).unwrap().len(), 4);
    let search = Dialog::Metadata("Search");
    paint(&mut pages, &ctx, &r, search, vec![]);
    let _ = ctx.run(egui::RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let query = query.clone();
            pages
                .search
                .start(ui, &r, move |data| query.run(data))
                .unwrap();
        });
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while pages.search.pending.is_some() {
        paint(&mut pages, &ctx, &r, search, vec![]);
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert_eq!(pages.search.rows.len(), 4);
    assert_eq!(pages.search.rows[1].offset, Some(257));
}

#[test]
fn binary_pages_extractor_refreshes_async_virtual_grid_without_user_sort() {
    let (temp, r) = report();
    let mut sample = bytes();
    sample.extend_from_slice(b"GIF89a\x01\0\x01\0\0\0\0\x3b");
    std::fs::write(&r.path, sample).unwrap();
    let r = Report::from_file(r.path.clone(), r.flags.clone()).unwrap();
    let ctx = egui::Context::default();
    widgets::configure(&ctx);
    let mut p = BinaryPages::default();
    let tag = Dialog::Metadata("Extractor");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        paint(&mut p, &ctx, &r, tag, vec![]);
        if p.extractor.pending.is_none() {
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert!(p.error.is_none(), "{:?}", p.error);
    assert_eq!(p.extractor.table.order, vec![0]);
    assert_eq!(p.extractor.rows[0].cells[6], "GIF");
    click(&mut p, &ctx, &r, tag, 400., 155.);
    assert_eq!(p.extractor.table.selected, Some(0));
    drop(temp);
}
