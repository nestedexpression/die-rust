//! Synthetic, never executed, data only. Cross-checked with the pinned Qt
//! Visualization pane on an empty binary, unaligned PE sections and overlays.
use super::*;

fn make_pe(wide: bool) -> Vec<u8> {
    let mut b = vec![0u8; 0x800];
    b[..2].copy_from_slice(b"MZ");
    b[0x3c] = 0x80;
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x86] = 1;
    b[0x94] = if wide { 0xf0 } else { 0xe0 };
    b[0x98] = 0x0b;
    b[0x99] = if wide { 2 } else { 1 };
    b[0x98 + 37] = 2;
    b[0x98 + 61] = 2;
    let section = 0x98 + b[0x94] as usize;
    b[section..section + 6].copy_from_slice(b".idata");
    b[section + 16..section + 20].copy_from_slice(&0x3f0u32.to_le_bytes());
    b[section + 20..section + 24].copy_from_slice(&0x210u32.to_le_bytes());
    b
}

#[test]
fn visualization_pe_ranges_colors_overlap_and_overlay() {
    for wide in [false, true] {
        let data = make_pe(wide);
        let mut grid = Grid::compute(
            &data,
            Config {
                pe: true,
                ..Default::default()
            },
        );
        assert_eq!(
            grid.regions
                .iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>(),
            ["Header", "Section (1) [\".idata\"]", "Overlay"]
        );
        assert_eq!(grid.regions[0].blocks, 0..25);
        assert_eq!(grid.regions[1].blocks, 25..75);
        assert_eq!(grid.regions[2].blocks, 75..100);
        assert!(grid.highlights.is_empty());
        let colors = grid.pixels(0);
        assert_eq!(colors[0], Color32::from_rgb(128, 128, 0));
        assert_eq!(colors[25], Color32::from_rgb(0, 139, 139));
        assert_eq!(colors[75], Color32::from_rgb(205, 133, 63));
        grid.regions[1].blocks.start = 21;
        assert_eq!(grid.pixels(0)[24], colors[0]);
        grid.regions[0].on = false;
        let new = grid.pixels(0);
        assert_eq!(new[0], Color32::from_gray(240));
        assert_eq!(new[24], colors[25]);
        grid.highlights.push(Area {
            name: "Example".into(),
            on: true,
            color: Color32::BLUE,
            blocks: 22..23,
        });
        assert_eq!(grid.pixels(3)[22], Color32::BLUE);
        grid.highlights[0].on = false;
        assert_eq!(grid.pixels(3)[22], Color32::from_rgb(0, 46, 46));
        assert!(
            Grid::compute(
                &data,
                Config {
                    pe: true,
                    mode: 1,
                    ..Default::default()
                }
            )
            .regions
            .is_empty()
        );
    }
}

#[test]
fn visualization_repeated_bytes_methods_and_subbyte_grids() {
    assert_eq!(model::initial_extent(0), [10, 10]);
    assert_eq!(model::initial_extent(60 * 768), [60, 120]);
    assert_eq!(model::initial_extent(u64::MAX), [100, 200]);
    let b = (0..=255u8).cycle().take(1024).collect::<Vec<_>>();
    let g = Grid::compute(&b, Config::default());
    assert_eq!(g.config.first_method(), 1);
    assert_eq!(g.cells.len(), 100);
    assert_eq!(g.pixels(1), vec![Color32::from_gray(131); 100]);
    let zeros = Grid::compute(&[0; 1000], Config::default());
    assert_eq!(zeros.pixels(3), vec![Color32::from_gray(80); 100]);
    assert_eq!(zeros.pixels(1), vec![Color32::from_gray(240); 100]);
    let chars = Grid::compute(
        &[8, 10, 13, 65, 66, 32, 126, 9, 0, 255].repeat(100),
        Config::default(),
    );
    assert_eq!(chars.cells[0].printable, 0.7);
    assert_eq!(chars.cells[0].zero, 0.1);
    assert_eq!(chars.pixels(3)[0], Color32::from_gray(240));
    assert_eq!(chars.pixels(4)[0], Color32::from_gray(200));
    assert_eq!(chars.pixels(5)[0], Color32::from_gray(240));
    assert_eq!(chars.pixels(6)[0], Color32::from_gray(100));
    assert_eq!(
        Grid::compute(&[255; 100], Config::default()).pixels(2)[0],
        Color32::from_gray(80)
    );
    for n in [0, 1, 71, 99] {
        let g = Grid::compute(&vec![1; n], Config::default());
        assert_eq!(g.cells.len(), 100);
        assert!(
            g.cells
                .iter()
                .all(|c| c.offset <= n && c.size == 0 && c.entropy == 0.)
        );
    }
}

#[test]
fn visualization_capped_and_truncated_section_tables() {
    let mut data = make_pe(false);
    for n in 0..data.len() {
        let g = Grid::compute(
            &data[..n],
            Config {
                pe: true,
                ..Default::default()
            },
        );
        assert!(g.regions.len() <= 3);
        assert_eq!(g.pixels(1).len(), 100);
    }
    data[0x86..0x88].fill(0xff);
    data[0x8c..0x94].fill(0xff);
    data.resize(65536, 0);
    data[0x188..0x190].fill(0xff);
    let g = Grid::compute(
        &data,
        Config {
            pe: true,
            ..Default::default()
        },
    );
    assert!(g.regions.len() <= 98);
    assert_eq!(g.pixels(1).len(), 100);
}

#[test]
fn visualization_export_is_native_block_size_without_selection() {
    let grid = Grid::compute(
        &[0u8; 1000],
        Config {
            dims: [10, 13],
            block: 4,
            ..Default::default()
        },
    );
    let pixels = grid.pixels(3);
    let png = Scene::default().export(&grid, &pixels, false).unwrap();
    assert_eq!((png.width, png.height), (40, 52));
    assert!(png.rgba.chunks_exact(4).all(|p| p == [80, 80, 80, 255]));
    assert!(
        png.to_png_bytes()
            .unwrap()
            .starts_with(b"\x89PNG\r\n\x1a\n")
    );
}

#[test]
fn visualization_gui_fast_tile_click_schema_and_region_toggle() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("inert.bin");
    std::fs::write(&path, make_pe(false)).unwrap();
    let mut report = Report::from_file(
        path,
        Flags {
            analysis: false,
            yara: false,
            nfd: false,
            signatures: false,
            ..Default::default()
        },
    )
    .unwrap();
    report.raw_label = "PE32".into();
    let ctx = egui::Context::default();
    widgets::configure(&ctx);
    let mut viz = Visualization::default();
    let mut error = None;
    let mut frame = |viz: &mut Visualization, point: Option<(f32, f32)>| {
        let mut events = vec![];
        if let Some((x, y)) = point {
            let pos = pos2(x, y);
            events.push(egui::Event::PointerMoved(pos));
            for pressed in [true, false] {
                events.push(egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: Default::default(),
                });
            }
        }
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(rect(0., 0., 1348., 485.)),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::NONE)
                    .show(ctx, |ui| {
                        let action = viz.draw(
                            ui,
                            BpRect(rect(263., 39., 1074., 435.)),
                            &report,
                            &Icons::new(ctx),
                            &mut error,
                        );
                        assert!(
                            action.is_none(),
                            "tile activation must remain inside Visualization"
                        );
                    });
            },
        );
        assert!(error.is_none(), "{error:?}");
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
    while viz.loaded.is_none() {
        frame(&mut viz, None);
        assert!(
            std::time::Instant::now() < deadline,
            "asynchronous visualization timed out"
        );
        std::thread::yield_now();
    }
    assert_eq!(viz.loaded.as_ref().unwrap().regions.len(), 3);
    frame(&mut viz, None);
    for _ in 0..2 {
        frame(&mut viz, Some((567., 132.)));
        assert_eq!(viz.scene.selected, [3, 0]);
    }
    frame(&mut viz, Some((356., 90.)));
    assert!(viz.schema);
    frame(&mut viz, None);
    let picture = viz
        .scene
        .export(viz.loaded.as_ref().unwrap(), &viz.pixels, true);
    #[cfg(windows)]
    {
        let picture = picture.unwrap();
        assert_eq!((picture.width, picture.height), (800, 342));
        assert!(
            picture
                .rgba
                .chunks_exact(4)
                .any(|p| p == [128, 128, 0, 255])
        );
    }
    #[cfg(not(windows))]
    assert!(picture.is_err());
    frame(&mut viz, Some((1087., 114.)));
    assert!(!viz.loaded.as_ref().unwrap().regions[0].on);
    assert_eq!(viz.scene.selected, [3, 0]);
    frame(&mut viz, Some((286., 90.)));
    assert!(!viz.schema);
    assert_eq!(viz.scene.selected, [3, 0]);
    frame(&mut viz, Some((628., 44.)));
    assert_eq!(viz.proposed.dims[0], 11);
    assert_eq!(viz.loaded.as_ref().unwrap().config.dims, [10, 10]);
}
