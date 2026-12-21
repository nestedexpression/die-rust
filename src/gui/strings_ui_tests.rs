//! Synthetic, inert equivalents of the Windows Qt fixture data. These tests
//! exercise the same live widgets as the desktop app without creating a window.
use super::*;
use egui::{Event, PointerButton, RawInput, pos2};
use std::path::Path;
const EXAMPLE: &str =
    "\u{41f}\u{440}\u{438}\u{43c}\u{435}\u{440} \u{442}\u{435}\u{43a}\u{441}\u{442}\u{430}";
fn mixed() -> Vec<u8> {
    let mut b = vec![0u8; 128 * 1024];
    for pair in b[..1024].chunks_exact_mut(2) {
        pair.copy_from_slice(&[0xff, 0x80]);
    }
    for n in 1..=244 {
        let start = 0x400 + n * 0x200;
        let row: Vec<u8> = match n % 4 {
            0 => format!("https://case-{n:03}.invalid/path/{n:03}").into_bytes(),
            1 => format!("Row {n:03} - {EXAMPLE}")
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
            2 => format!("Plain text, inert string number {n:03}.").into_bytes(),
            _ => format!("Wide row for QA {n:03}.")
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
        };
        b[start..start + row.len()].copy_from_slice(&row);
    }
    b
}
fn report(dir: &Path, b: &[u8]) -> Report {
    let path = dir.join("fixture.bin");
    std::fs::write(&path, b).unwrap();
    Report {
        ribbon: Default::default(),
        profile: None,
        stamp: model::Stamp::from_path(&path).unwrap(),
        path,
        flags: Default::default(),
        elapsed: Duration::ZERO,
        raw_label: "Binary".into(),
        value: serde_json::json!({"format":{"format":"Binary","sections":[]},"info":{"File type":"Binary"}}),
    }
}
#[test]
fn icon_toolbars_keep_natural_slots_and_restored_qt_table_geometry() {
    for (width, expected) in [
        (
            565.,
            [
                239., 307., 379., 431., 501., 549., 601., 644., 709., 750., 779.,
            ],
        ),
        (
            1113.,
            [
                239., 365., 491., 548., 623., 739., 797., 842., 911., 1219., 1283.,
            ],
        ),
        (
            510.,
            [
                239., 302., 370., 418., 484., 528., 576., 617., 677., 699., 725.,
            ],
        ),
    ] {
        let widgets = controls(rect(239., 39., width, 24.));
        assert_eq!(widgets.map(|r| r.left()), expected);
        assert!(widgets.iter().all(|r| r.top() == 39. && r.height() == 24.));
        assert_eq!(widgets[10].right(), 239. + width);
        let buttons = if width >= 720. {
            (58., 69.)
        } else if width >= 552. {
            (25., 25.)
        } else {
            (24., 24.)
        };
        let gap = if width >= 643. {
            6.
        } else if width >= 552. {
            4.
        } else {
            2.
        };
        assert_eq!((widgets[9].width(), widgets[10].width()), buttons);
        assert!(
            widgets
                .windows(2)
                .all(|pair| pair[0].right() + gap == pair[1].left())
        );
    }
    let narrow = Grid::layout(rect(239., 69., 565., 384.), BASE_WIDTHS, 244);
    assert_eq!(narrow.body, rect(240., 118., 549., 320.));
    assert_eq!(narrow.page, 16);
    assert_eq!(narrow.cols, 4);
    assert_eq!(narrow.horizontal.unwrap().top(), 438.);
    assert_eq!(narrow.vertical.unwrap().left(), 789.);
    let wide = Grid::layout(rect(239., 69., 1113., 551.), BASE_WIDTHS, 244);
    assert_eq!(wide.body, rect(240., 118., 1097., 501.));
    assert!(wide.horizontal.is_none());
    assert_eq!(wide.vertical.unwrap().left(), 1337.);
    assert_eq!(wide.page, 26);
    assert_eq!(wide.widths, [34., 74., 82., 74., 58., 73., 702.]);
}
#[test]
fn pinned_binary_region_address_cyrillic_links_and_filters() {
    let dir = tempfile::tempdir().unwrap();
    let data = mixed();
    let r = report(dir.path(), &data);
    let mut strings = Strings::default();
    strings.load_fixture(&r);
    let idx = strings.index.as_deref().unwrap();
    assert_eq!(idx.spans.len(), 244);
    assert_eq!(
        &idx.cells(0)[..6],
        ["0", "00000600", "00000600", "Data", "2e", "U"]
    );
    assert_eq!(idx.cells(0)[6], format!("Row 001 - {EXAMPLE}"));
    assert_eq!(
        idx.cells(1),
        [
            "1",
            "00000800",
            "00000800",
            "Data",
            "24",
            "A",
            "Plain text, inert string number 002."
        ]
    );
    let mut f = vec![String::new(); 7];
    f[6] = "INERT".into();
    let cancel = AtomicBool::new(false);
    let ord = Order::build(idx, &f, None, &cancel).unwrap();
    assert_eq!((ord.at(0), ord.at(1), ord.at(60)), (1, 5, 241));
    assert_eq!(ord.status(idx), "61 / 244 strings");
    let q = Query {
        links: true,
        ..Query::default()
    };
    let selected = Index::search(idx.data.clone(), Layout::new(&r, &q), &q, &cancel).unwrap();
    assert_eq!(selected.spans.len(), 61);
    assert_eq!(
        &selected.cells(0)[..6],
        ["0", "00000c00", "00000c00", "Data", "21", "A"]
    );
    let small: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
    let r = report(dir.path(), &small);
    strings.load_fixture(&r);
    let idx = strings.index.unwrap();
    assert_eq!(idx.spans.len(), 4);
    assert_eq!(&idx.cells(0)[..6], ["0", "0020", "0020", "Data", "60", "A"]);
    assert_eq!(&idx.cells(3)[..6], ["3", "0320", "0320", "Data", "60", "A"]);
}
fn paint(
    ctx: &egui::Context,
    strings: &mut Strings,
    r: &Report,
    events: Vec<Event>,
) -> Vec<String> {
    let input = RawInput {
        screen_rect: Some(rect(0., 0., 1363., 653.)),
        events,
        ..Default::default()
    };
    let output = ctx.run(input, |ctx| {
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(WINDOW))
            .show(ctx, |ui| {
                inside(ui, rect(239., 39., 1113., 603.), "binary-strings", |ui| {
                    let _ = strings.pane(ui, r);
                });
            });
    });
    output
        .shapes
        .into_iter()
        .filter_map(|s| {
            if let egui::Shape::Text(t) = s.shape {
                Some(t.galley.text().to_owned())
            } else {
                None
            }
        })
        .collect()
}
#[test]
fn rendered_binary_table_selects_filters_and_reaches_last_row() {
    let dir = tempfile::tempdir().unwrap();
    let data = mixed();
    let r = report(dir.path(), &data);
    let mut panel = Strings::default();
    panel.load_fixture(&r);
    let ctx = egui::Context::default();
    widgets::configure(&ctx);
    let labels = paint(&ctx, &mut panel, &r, vec![]);
    for title in [
        "Binary",
        "Regions",
        "ANSI",
        "Unicode",
        "Null-terminated",
        "Links",
        "RegExp",
        "Save",
        "Search",
        "Offset",
        "Address",
        "Region",
        "Info",
        "String",
        "244 strings found",
        "00000600",
        "Data",
        "2e",
        "U",
    ] {
        assert!(
            labels.iter().any(|a| a == title),
            "missing {title}: {labels:?}"
        );
    }
    let click = |panel: &mut Strings, pos: Pos2| {
        let mouse = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        paint(&ctx, panel, &r, vec![Event::PointerMoved(pos), mouse(true)]);
        paint(&ctx, panel, &r, vec![mouse(false)]);
    };
    click(&mut panel, pos2(740., 128.));
    assert_eq!(panel.table.selected, Some(0));
    let end = |pressed| Event::Key {
        key: Key::End,
        physical_key: Some(Key::End),
        pressed,
        repeat: false,
        modifiers: Modifiers::NONE,
    };
    paint(&ctx, &mut panel, &r, vec![end(true), end(false)]);
    assert_eq!(panel.table.selected, Some(243));
    assert_eq!(panel.surface.top, 218);
    click(&mut panel, pos2(748., 50.));
    assert!(panel.query.links);
    click(&mut panel, pos2(748., 50.));
    assert!(!panel.query.links);
    click(&mut panel, pos2(789., 104.));
    paint(&ctx, &mut panel, &r, vec![Event::Text("inert".into())]);
    assert_eq!(panel.table.filters[6], "inert");
    assert!(panel.pending_filter.is_some());
    panel.pending_filter = Some(Instant::now() - Duration::from_secs(1));
    panel.apply_filters(&ctx);
    for _ in 0..400 {
        panel.poll(&ctx);
        if panel.worker.is_none() {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(panel.worker.is_none());
    let visible = paint(&ctx, &mut panel, &r, vec![]);
    assert!(visible.iter().any(|s| s == "61 / 244 strings"));
    assert_eq!(panel.surface.top, 0);
    assert_eq!(panel.order.at(0), 1);
    // Clear is live, not a decorative icon. It also reapplies the current sort.
    click(&mut panel, pos2(1320., 104.));
    assert_eq!(panel.table.filters[6], "");
    panel.pending_filter = Some(Instant::now() - Duration::from_secs(1));
    panel.apply_filters(&ctx);
    for _ in 0..400 {
        panel.poll(&ctx);
        if panel.worker.is_none() {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(panel.worker.is_none());
    let visible = paint(&ctx, &mut panel, &r, vec![]);
    assert!(visible.iter().any(|s| s == "244 strings found"));
    click(&mut panel, pos2(828., 45.));
    assert_eq!(panel.query.min, 6);
    click(&mut panel, pos2(828., 56.));
    assert_eq!(panel.query.min, 5);
    click(&mut panel, pos2(848., 50.));
    click(&mut panel, pos2(967., 50.));
    paint(&ctx, &mut panel, &r, vec![Event::Text("QA".into())]);
    assert_eq!(panel.query.mask, "QA");
    click(&mut panel, pos2(1322., 50.));
    for _ in 0..400 {
        panel.poll(&ctx);
        if panel.worker.is_none() {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let idx = panel.index.as_deref().unwrap();
    assert_eq!(idx.spans.len(), 61);
    assert_eq!(
        &idx.cells(0)[..6],
        ["0", "00000a00", "00000a00", "Data", "28", "U"]
    );
    assert_eq!(std::fs::read(&r.path).unwrap(), data);
}
