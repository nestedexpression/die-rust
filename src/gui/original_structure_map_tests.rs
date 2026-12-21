//! Headless equivalent of the private-desktop Qt fixture probes. Only the
//! header/section bytes are displayed. No executable image is launched.
use super::*;
use egui::{Event, PointerButton, RawInput};
fn book(base: u64) -> StructureBook {
    let mut b = StructureBook {
        base,
        ..Default::default()
    };
    b.region("Header", Some(Extent { at: 0, len: 512 }), Some(base), 4096);
    b.region(
        "Section (1) [\".idata\"]",
        Some(Extent { at: 512, len: 1024 }),
        Some(base + 4096),
        4096,
    );
    b
}
#[test]
fn pe_map_boundaries_virtual_rows_and_reload() {
    for base in [0x400000, 0x140000000] {
        let b = book(base);
        let mut m = Surface::default();
        m.reset(&b, 1536);
        let digits = if base > 0xffffffff { 16 } else { 8 };
        assert_eq!(m.digits, digits);
        assert_eq!(m.rows.len(), 4);
        assert_eq!(
            m.exports(1536),
            vec![
                (0, 512, "Header".to_owned()),
                (512, 1024, "Section (1) [\".idata\"]".to_owned())
            ]
        );
        assert_eq!(m.rows[1].cells[0], "");
        assert_eq!(m.rows[1].cells[3], "Header (virtual)");
        assert_eq!(m.rows[3].cells[3], "Section (1) [\".idata\"] (virtual)");
        assert_eq!(m.rows[2].cells[1], format!("{:0digits$x}", base + 0x1000));
        m.locate(0, 0x1ff, 1536);
        assert_eq!(m.value(1), Some(base + 0x1ff));
        m.locate(2, 0x200, 1536);
        assert_eq!(m.grid.selected, Some(1));
        assert_eq!(m.selection, None);
        assert_eq!(m.value(0), None);
        m.locate(1, base + 0x1024, 1536);
        assert_eq!(m.selection, Some(Extent { at: 0x224, len: 1 }));
        assert_eq!(m.grid.selected, Some(2));
        m.show_all = false;
        m.reset(&b, 1536);
        assert_eq!(m.rows.len(), 2);
        assert_eq!(m.value(0), Some(0x224));
        assert_eq!(m.value(2), Some(0x1024));
        assert_eq!(m.grid.selected, Some(1));
        m.locate(1, base + 0x1400, 1536);
        assert_eq!(m.grid.selected, None);
        assert_eq!(m.selection, None);
        m.locate(0, u64::MAX, 1536);
        assert_eq!(m.selection, None);
        assert_eq!(m.values[1], "");
        m.kind = Format::Binary;
        m.reset(&b, 1536);
        assert_eq!(m.rows[0].cells, ["0000", "0000", "0600", "Data"]);
        m.kind = Format::Dos;
        m.reset(&b, 1536);
        assert_eq!(
            m.rows[0].cells,
            ["00000000", "", "00000000", "MSDOS Header"]
        );
        assert_eq!(m.rows[1].cells, ["00000000", "10000000", "00000600", ""]);
    }
}
#[test]
fn pe_map_exact_width_thresholds() {
    let b = StructureBook::default();
    let mut m = Surface {
        kind: Format::Binary,
        ..Default::default()
    };
    for (n, width) in [
        (0xfe, 2),
        (0xff, 4),
        (0xfffe, 4),
        (0xffff, 8),
        (0xfffffffe, 8),
        (0xffffffff, 16),
    ] {
        m.reset(&b, n);
        assert_eq!(m.digits, width);
    }
}
fn click(x: f32, y: f32) -> Vec<Event> {
    let pos = pos2(x, y);
    let button = |pressed| Event::PointerButton {
        pos,
        button: PointerButton::Primary,
        pressed,
        modifiers: Default::default(),
    };
    vec![Event::PointerMoved(pos), button(true), button(false)]
}
#[test]
fn pe_map_actual_widgets_select_toggle_and_find() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.bin");
    std::fs::write(&path, vec![0u8; 1536]).unwrap();
    let r = Report {
        ribbon: Default::default(),
        profile: None,
        stamp: model::Stamp::from_path(&path).unwrap(),
        path,
        flags: Default::default(),
        elapsed: Duration::ZERO,
        raw_label: "PE32".into(),
        value: serde_json::json!({"format":{"format":"PE","bitness":32},"info":{"Mode":"32-bit","Endianness":"LE","Architecture":"I386"}}),
    };
    let b = book(0x400000);
    let mut m = Surface::default();
    let ctx = egui::Context::default();
    widgets::configure(&ctx);
    let draw = |m: &mut Surface, events| {
        let input = RawInput {
            screen_rect: Some(rect(0., 0., 1348., 485.)),
            events,
            ..Default::default()
        };
        let output = ctx.run(input, |ctx| {
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(WINDOW))
                .show(ctx, |ui| {
                    inside(ui, rect(263., 39., 1074., 435.), "PE memory map", |ui| {
                        m.draw(ui, &r, &b).unwrap()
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
            .collect::<Vec<_>>()
    };
    let labels = draw(&mut m, vec![]);
    for label in [
        "PE32",
        "Sections",
        "Show all",
        "Virtual address",
        "Relative virtual address",
        "32-bit",
        "LE",
        "I386",
        "00400000",
        "Header (virtual)",
        "Section (1) [\".idata\"]",
        "Hex",
    ] {
        assert!(labels.iter().any(|s| s == label), "{label}: {labels:?}");
    }
    draw(&mut m, click(1158., 163.));
    assert_eq!(
        m.selection,
        Some(Extent {
            at: 0x200,
            len: 0x400
        })
    );
    assert_eq!(m.values, ["00000200", "00401000", "00001000"]);
    draw(&mut m, vec![]);
    assert!(m.focused);
    draw(&mut m, click(785., 109.));
    assert!(!m.focused);
    assert_eq!(m.find.take(), Some(0x401000));
    let labels = draw(&mut m, click(1175., 179.));
    assert_eq!(m.values, ["", "00401400", "00001400"]);
    assert!(labels.iter().any(|s| s == "No file data at this location"));
    draw(&mut m, click(270., 109.));
    assert_eq!(m.axis, 1);
    assert_eq!(m.selection, None);
    draw(&mut m, click(522., 50.));
    assert!(!m.show_all);
    assert_eq!(m.grid.order.len(), 2);
    assert_eq!(m.values, ["00000000", "00400000", "00000000"]);
    draw(&mut m, click(1144., 103.));
    draw(&mut m, vec![Event::Text("section".into())]);
    assert_eq!(m.grid.order, vec![1]);
    assert_eq!(
        m.exports(1536),
        vec![(512, 1024, "Section (1) [\".idata\"]".to_owned())]
    );
    draw(&mut m, click(1160., 128.));
    assert_eq!(m.values, ["00000200", "00401000", "00001000"]);
}
