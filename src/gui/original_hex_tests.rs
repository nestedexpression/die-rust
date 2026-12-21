#[cfg(test)]
mod binary_hex_tests {
    use super::*;
    #[test]
    fn hex_nested_windows_share_the_integer_client_center() {
        // Measured portable Qt owner on the isolated 96-DPI desktop:
        // 815x486 client with its 16x39 native frame, not another client.
        let frame = Rect::from_min_size(pos2(656., 242.), vec2(831., 525.));
        let client = vec2(815., 486.);
        for (size, expected) in [
            (vec2(640., 540.), pos2(743., 215.)),
            (vec2(830., 599.), pos2(648., 186.)),
        ] {
            assert_eq!(hex_modal_position(frame, client, size), expected);
            let translated = frame.translate(vec2(-1920., -720.));
            assert_eq!(
                hex_modal_position(translated, client, size),
                expected - vec2(1920., 720.)
            );
        }
    }

    #[test]
    fn hex_nested_dismissal_preserves_the_owner_and_its_selection() {
        let mut dialogs = OriginalDialogs::default();
        dialogs.hex_tools.set(18, 19, 256);
        dialogs.history.push(Dialog::Tab(Tab::Hex));
        for (popup, title) in [
            (HexPopup::Strings, "Strings"),
            (HexPopup::Inspector, "Inspector"),
        ] {
            dialogs.hex_tools.popup = Some(popup);
            assert_eq!(dialogs.hex_modal_title(), Some(title));
            assert!(dialogs.dismiss_hex_modal());
            assert!(!dialogs.dismiss_hex_modal());
            assert_eq!(dialogs.hex_modal_title(), None);
            assert_eq!(dialogs.hex_tools.range(), (18, 36));
            assert_eq!(dialogs.history, [Dialog::Tab(Tab::Hex)]);
        }
        // Unrelated auxiliary windows keep their own dismissal paths.
        dialogs.hex_tools.popup = Some(HexPopup::GoTo);
        assert!(!dialogs.dismiss_hex_modal());
        assert_eq!(dialogs.hex_tools.popup, Some(HexPopup::GoTo));
    }

    fn report() -> (tempfile::TempDir, Report) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bytes.bin");
        std::fs::write(&path, (0..=255u8).cycle().take(1024).collect::<Vec<_>>()).unwrap();
        let report = Report::from_file(
            path,
            Flags {
                analysis: false,
                yara: false,
                signatures: false,
                ..Default::default()
            },
        )
        .unwrap();
        (dir, report)
    }

    #[test]
    fn hex_element_format_encoding_and_short_last_group() {
        assert_eq!(HexMode::Word.render(&[0x4d, 0x5a]), "5a4d");
        assert_eq!(HexMode::I16.render(&[0xff, 0xff]), "-1");
        assert_eq!(
            HexMode::I64.render(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80]),
            i64::MIN.to_string()
        );
        assert_eq!(HexMode::Qword.render(&[0x22, 0x11]), "0000000000001122");
        assert_eq!(HexEncoding::Ansi.symbol(&[0xc0], 0), 'À');
        assert_eq!(HexEncoding::Ansi.symbol(&[0x01], 0), '.');
        assert_eq!(HexEncoding::Windows1252.symbol(&[0x80], 0), '€');
        assert_eq!(HexEncoding::Utf8.symbol("é".as_bytes(), 0), 'é');
        for mode in HexMode::ALL {
            for n in 0..=mode.width() {
                let _ = mode.render(&[255; 8][..n]);
            }
        }
    }

    #[test]
    fn hex_reference_cell_coordinates_and_large_integer_scrolling() {
        let ctx = egui::Context::default();
        let _ = ctx.run(Default::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let g = HexLayout::new(
                    ui,
                    Rect::from_min_size(pos2(239., 97.), vec2(565., 351.)),
                    FontId::monospace(13.),
                    16,
                    HexMode::Hex,
                );
                let mut v = HexViewport::default();
                assert_eq!(g.rows, 19);
                assert_eq!(g.point(pos2(488., 241.), &v, 0, 1024).0, 0x76);
                assert_eq!(g.point(pos2(350., 126.), &v, 0, 1024), (0, 0));
                v.first = 1 << 34;
                assert_eq!(g.point(pos2(350., 126.), &v, 0, 1 << 42).0, 1 << 38);
                assert_eq!(g.rows_range(&v, 0, 1 << 42).start, 1 << 38);
                v.first += 1;
                assert_eq!(g.rows_range(&v, 0, 1 << 42).start, (1 << 38) + 16);
            });
        });
    }

    #[test]
    fn hex_embedded_map_selection_and_header_geometry() {
        let ctx = egui::Context::default();
        let _ = ctx.run(Default::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let g = HexLayout::new(
                    ui,
                    Rect::from_min_max(pos2(242., 344.), pos2(801., 472.)),
                    FontId::monospace(13.),
                    16,
                    HexMode::Hex,
                );
                assert_eq!(g.rows, 5);
                assert_eq!(g.vbar.width(), 14.);
                assert_eq!(g.hbar.height(), 14.);
                assert_eq!(g.map.left(), 766.);
                assert_eq!(g.hbar.top(), 457.);
                let mut jump = HexViewport::default();
                jump.navigate(0x556, g.cols);
                assert_eq!(g.rows_range(&jump, 0, 0x14f6), 0x556..0x5a6);
                assert_eq!(g.point(pos2(438., 389.), &jump, 0, 0x14f6), (0x569, 0x569));
                jump.first += 1;
                assert_eq!(jump.first_byte(g.cols), 0x566);
                let view = HexViewport::default();
                assert_eq!(g.point(pos2(438., 389.), &view, 0, 1024), (0x13, 0x13));
                assert_eq!(g.point(pos2(438., 389.), &view, 0x80, 0x400), (0x93, 0x93));
                assert_eq!(g.point(pos2(438., 389.), &view, 0, 0x12), (0x11, 0x11));
            });
        });
    }

    #[test]
    fn hex_glyph_strips_are_disjoint_and_bounded() {
        assert_eq!(HexInk::index(' '), Some(0));
        assert_eq!(HexInk::index('~'), Some(94));
        assert_eq!(HexInk::index(char::from(160)), Some(95));
        assert_eq!(HexInk::index(char::from(255)), Some(190));
        assert!(HexInk::index(char::from(127)).is_none());
        assert!(HexInk::index(char::from_u32(0x20ac).unwrap()).is_none());
        assert!(HexInk::index(char::from(255)).unwrap() < HexInk::ROWS * HexInk::COLUMNS);
    }

    #[test]
    fn hex_overview_is_real_and_refuses_changed_inputs() {
        let (_dir, r) = report();
        let map = HexBands::scan(&r.path, r.stamp).unwrap();
        assert_eq!(map.len(), 256);
        assert_eq!(map[0].metrics[0], 0.25);
        assert_eq!(map[0].metrics[2], 0.25);
        assert_eq!(map[10].metrics[3], 1.);
        std::fs::write(&r.path, b"new fixture").unwrap();
        assert!(HexBands::scan(&r.path, r.stamp).is_err());
        assert!(HexBytes::load(&r.path, r.stamp, 0, 4).is_err());
    }
    #[test]
    fn hex_goto_bounds_and_selection() {
        let (_dir, r) = report();
        let mut h = HexTools::default();
        h.set(0x76, 1, r.stamp.len);
        h.jump_dialog(&r, false);
        assert_eq!(h.go_to, "0000000000000076");
        assert_eq!(h.target(&r), Some((0x76, 1)));
        assert_eq!(h.summary(), "Selection: 0x76 - 0x76 | Size: 0x01 (1 byte)");
        assert_eq!(h.offset(0x1_0000_0001, true), "00000001:00000001");
        h.go_to = "0000:03ff".into();
        assert_eq!(h.target(&r), Some((1023, 1)));
        h.go_to = "0400".into();
        assert_eq!(h.target(&r), None);
        h.select_range();
        h.go_to = "0x3fe".into();
        h.actions.select_size = "2".into();
        assert_eq!(h.target(&r), Some((1022, 2)));
        h.actions.select_size = "3".into();
        assert_eq!(h.target(&r), None);
        h.actions.select_size = "ffffffffffffffff".into();
        assert_eq!(h.target(&r), None);
        h.actions.select_size = "0".into();
        assert_eq!(h.target(&r), None);
    }
    #[test]
    fn hex_find_matches_data_and_honors_endianness() {
        let mut f = HexFindSpec {
            kind: HexFind::Signature,
            pattern: "00 0? ?2 03".into(),
            ..Default::default()
        };
        let bytes = [0, 1, 2, 3, 0, 5, 0xa2, 3, 0, 0];
        assert_eq!(f.find(&bytes).unwrap().rows, [(0, 4), (4, 4)]);
        f.pattern = "g0".into();
        assert!(f.find(&bytes).is_err());
        f.kind = HexFind::Value;
        f.pattern = "0x0201".into();
        f.width = 2;
        assert_eq!(f.find(&bytes).unwrap().rows, [(1, 2)]);
        f.be = true;
        assert!(f.find(&bytes).unwrap().rows.is_empty());
        f.width = 1;
        assert!(f.find(&bytes).is_err());
        f.kind = HexFind::Multi;
        f.pattern = "ample\nEXAMPLE".into();
        f.case = false;
        assert_eq!(f.find(b"Example").unwrap().rows, [(0, 7), (2, 5)]);
        f.kind = HexFind::String;
        f.pattern = "a".into();
        let found = f.find(&vec![b'a'; 4097]).unwrap();
        assert!(found.truncated);
        assert_eq!(found.rows.len(), 4096);
    }
}
