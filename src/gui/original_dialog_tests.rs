#[cfg(test)]
mod original_dialog_tests {
    use super::*;
    // Same 1024-byte synthetic file as tools/parity.py::pe(False): .rdata
    // only, no code, no entry point. Nothing in this suite executes a sample.
    fn pe32() -> [u8; 1024] {
        let mut b = [0u8; 1024];
        b[..2].copy_from_slice(b"MZ");
        b[60] = 128;
        b[128..130].copy_from_slice(b"PE");
        for (off, v) in [
            (132, 0x14cu16),
            (134, 1),
            (148, 224),
            (150, 0x2102),
            (152, 0x10b),
            (220, 3),
        ] {
            b[off..off + 2].copy_from_slice(&v.to_le_bytes());
        }
        for (off, v) in [
            (160, 512u32),
            (180, 0x400000),
            (184, 4096),
            (188, 512),
            (208, 8192),
            (212, 512),
            (244, 16),
            (384, 32),
            (388, 4096),
            (392, 512),
            (396, 512),
            (412, 0x40000040),
        ] {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        b[376..382].copy_from_slice(b".rdata");
        b[512..525].copy_from_slice(b"data fixture\n");
        b
    }
    fn calc(hash: bool) -> Calculation {
        Calculation {
            hash,
            method: 1,
            parts: 2,
            whole: false,
        }
    }
    #[test]
    fn region_widget_real_scales_and_binary_view() {
        let path = Path::new("headers-only.bin");
        let bytes = pe32();
        let data = RegionReport::calculate(&bytes, path, calc(false)).unwrap();
        let chart = data.plot(false, true, bytes.len());
        assert_eq!(
            (chart.x_max, chart.x_step, chart.y_max, chart.y_step),
            (1200., 200., 8., 1.)
        );
        assert_eq!(region_axis(1536., 7), (2000., 500.));
        assert_eq!(region_axis(1396., 8), (1400., 200.));
        assert_eq!(region_number(1500.), "1,500");
        assert_eq!(region_number(1000000.), "1e+06");
        let hist = data.plot(true, true, bytes.len());
        assert_eq!((hist.x_max, hist.x_step, hist.grid), (256., 32., false));
        let stream = hist.png().unwrap();
        assert_eq!(&stream[16..20], &1004u32.to_be_bytes());
        assert_eq!(&stream[20..24], &669u32.to_be_bytes());
        let binary = RegionReport::calculate(
            &bytes,
            path,
            Calculation {
                whole: true,
                ..calc(false)
            },
        )
        .unwrap();
        assert_eq!(binary.rows.len(), 1);
        assert_eq!(
            binary.rows[0].cells,
            ["0000", "0400", "0.46247", "not packed", "Data"]
        );
        let dos = RegionReport::calculate_mapped(&bytes, path, calc(false), true).unwrap();
        assert_eq!(dos.rows.len(), 2);
        assert_eq!(
            dos.rows[0].cells,
            [
                "00000000",
                "00000000",
                "0.00000",
                "not packed",
                "MSDOS Header"
            ]
        );
        assert_eq!(dos.rows[1].size, 1024);
    }
    #[test]
    fn region_widget_hash_uses_case_preserving_pe_imports() {
        // Data-only import descriptors from the pinned imp32 conformance fixture.
        let mut b = pe32().to_vec();
        b.resize(1536, 0);
        fn put(b: &mut [u8], off: usize, n: u32) {
            b[off..off + 4].copy_from_slice(&n.to_le_bytes());
        }
        put(&mut b, 384, 1024);
        put(&mut b, 392, 1024);
        put(&mut b, 256, 0x1000);
        put(&mut b, 260, 60);
        b[512..].fill(0);
        for (i, dll) in ["ALPHA.dll", "BetaCase.DLL"].iter().enumerate() {
            let at = 512 + 20 * i;
            put(&mut b, at, 0x1080 + 16 * i as u32);
            put(&mut b, at + 12, 0x1180 + 32 * i as u32);
            put(&mut b, at + 16, 0x1100 + 16 * i as u32);
            let name = 0x380 + i * 32;
            b[name..name + dll.len()].copy_from_slice(dll.as_bytes());
        }
        for (slot, name, hint) in [
            (0, "AlphaTitle", 0u16),
            (1, "", 42),
            (2, "AlphaVersion", 291),
            (4, "BetaFormat", 7),
            (5, "BetaSize", 59),
            (6, "", 513),
        ] {
            let value = if name.is_empty() {
                0x80000000 | u32::from(hint)
            } else {
                let p = 0x400 + slot * 32;
                b[p..p + 2].copy_from_slice(&hint.to_le_bytes());
                b[p + 2..p + 2 + name.len()].copy_from_slice(name.as_bytes());
                0x1200 + 32 * slot as u32
            };
            for at in [0x280, 0x300] {
                put(&mut b, at + 4 * slot, value);
            }
        }
        for method in [1, 4] {
            let h = RegionReport::calculate(
                &b,
                Path::new("test.bin"),
                Calculation {
                    method,
                    ..calc(true)
                },
            )
            .unwrap();
            let sums: Vec<_> = h.rows.iter().skip(2).map(|r| r.cells[3].as_str()).collect();
            assert_eq!(
                sums,
                ["8c275f7c", "000000030c88cc4e", "325a4a7a", "d0308d6a"]
            );
        }
    }
    #[test]
    fn exact_pe_region_values_and_diagram() {
        let bytes = pe32();
        let path = Path::new("pe32.bin");
        let h = RegionReport::calculate(&bytes, path, calc(true)).unwrap();
        assert_eq!(h.hash, "f330edc42733efeaefd48606f6989a99");
        assert_eq!(h.rows.len(), 4);
        assert_eq!(
            h.rows[0].cells,
            [
                "Header",
                "00000000",
                "00000200",
                "2a829919683d5a68eddc296198863ec2"
            ]
        );
        assert_eq!(h.rows[1].cells[3], "b7506c0f7bc875792671488513c1b1a8");
        assert_eq!(h.rows[2].cells, ["Import 32(CRC)", "", "", "ffffffff"]);
        assert_eq!(
            h.rows[3].cells,
            ["Import 64(CRC)", "", "", "0000000000000000"]
        );
        let e = RegionReport::calculate(&bytes, path, calc(false)).unwrap();
        assert_eq!(format!("{:.5}", e.total), "0.46247");
        assert_eq!(e.rows[0].cells[2], "0.60404");
        assert_eq!(e.rows[1].cells[2], "0.25687");
        assert_eq!(e.curve.len(), 3);
        assert_eq!(e.curve[2], (1024, e.curve[1].1));
        assert_eq!(e.counts.iter().map(|x| x.1).sum::<f64>(), 1024.);
        for histogram in [false, true] {
            let png = e.plot(histogram, true, bytes.len()).png().unwrap();
            assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        }
        let empty = RegionReport::calculate(
            &[],
            path,
            Calculation {
                whole: true,
                ..calc(false)
            },
        )
        .unwrap();
        assert!(empty.curve.is_empty());
        assert_eq!(empty.frequencies.len(), 256);
    }
    #[test]
    fn read_only_structure_bounds_and_filters() {
        let bytes = pe32();
        for stop in 0..bytes.len() {
            if let Ok(rows) = header_fields(&bytes[..stop]) {
                assert!(rows.iter().all(|r| r.offset + r.size <= stop));
            }
        }
        let fields = header_fields(&bytes).unwrap();
        assert!(
            fields
                .iter()
                .any(|r| r.name == "ImageBase" && r.value == "00400000" && r.offset == 180)
        );
        assert!(
            fields
                .iter()
                .any(|r| r.name == "e_lfanew" && r.value == "00000080")
        );
        let data = RegionReport::calculate(&bytes, Path::new("pe32.bin"), calc(true)).unwrap();
        let mut grid = DataGrid {
            filters: vec!["import".into()],
            sort: Some((0, true)),
            ..Default::default()
        };
        grid.filter(&data.rows);
        assert_eq!(grid.order, [3, 2]);
        let text = grid.export(&HASH_COLUMNS, &data.rows);
        assert!(text.contains("Import 32(CRC)\t\t\tffffffff"));
        assert!(!text.contains("Header"));
    }
    fn rules(dir: &Path) -> YaraData {
        let file = dir.join("fixture.yar");
        std::fs::write(&file,b"// file comment\nrule Alpha {\n strings:\n  $literal = \"data fixture\"\n condition: $literal\n}\nrule Beta { condition: true }\n").unwrap();
        let data = scan_yara(&pe32(), dir).unwrap();
        assert!(data.diagnostics.is_empty(), "{:?}", data.diagnostics);
        assert_eq!(data.matches.len(), 2);
        assert_eq!(data.groups.len(), 1);
        data
    }
    #[cfg(not(strata_local_yara))]
    #[test]
    fn yara_public_gui_scans_the_original_format_profile() {
        let mut c = Classic::default();
        let mut flags = Flags::default();
        profile::Profile::default().apply(&mut c, &mut flags);
        assert!(flags.yara_dir.ends_with("resources/yara-default"));
        assert!(rules_directory(&flags.yara_dir).unwrap().is_absolute());
        let data = scan_yara(&pe32(), &flags.yara_dir).unwrap();
        assert!(data.diagnostics.is_empty(), "{:?}", data.diagnostics);
        assert!(data.status.starts_with("16 rules, 1 matches,"));
        assert_eq!(data.text(), "formats\r\n    Format_PE\r\n");
        assert_eq!(data.matches[0].patterns[0].offset, 128);
        let (source, at) = source_lines(&flags.yara_dir, &data.matches[0]).unwrap();
        assert!(source[at.unwrap()].starts_with("rule Format_PE "));
    }

    #[cfg(strata_local_yara)]
    #[test]
    fn yara_gui_default_has_seven_hits_and_legacy_keeps_all_three_diagnostics() {
        let mut c = Classic::default();
        let mut flags = Flags::default();
        profile::Profile::default().apply(&mut c, &mut flags);
        assert!(flags.yara_dir.ends_with("yara_rules"));
        assert_eq!(
            rules_directory(&flags.yara_dir).unwrap(),
            std::path::absolute(&flags.yara_dir).unwrap()
        );
        let data = scan_yara(&pe32(), &flags.yara_dir).unwrap();
        assert!(data.diagnostics.is_empty(), "{:?}", data.diagnostics);
        assert_eq!(data.matches.len(), 7);
        assert_eq!(data.matches[0].id, "Anomaly__ZeroTimestamp");
        assert_eq!(data.matches[1].id, "Anomaly__DOSStubCustom");
        assert!(data.status.starts_with("10045 rules, 7 matches,"));
        let legacy = binaryfacet::bundled_yara_dialog_dir();
        assert_eq!(
            rules_directory(&legacy).unwrap(),
            std::path::absolute(&legacy).unwrap()
        );
        let old = scan_yara(&pe32(), &legacy).unwrap();
        assert_eq!(old.matches.len(), 5);
        assert_eq!(old.diagnostics.len(), 3);
        for (msg, suffix) in old.diagnostics.iter().zip([
            r#"[182] unreferenced string "$np""#,
            "[367] unterminated regular expression",
            "[367] syntax error, unexpected end of file, expecting '}'",
        ]) {
            assert!(msg.ends_with(suffix), "{msg}");
        }
        assert_eq!(
            old.matches.iter().map(|m| &m.id).collect::<Vec<_>>(),
            data.matches[2..].iter().map(|m| &m.id).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn yara_custom_errors_do_not_fall_back_to_bundled_rules() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let missing = root.join("missing");
        let empty = scan_yara(&pe32(), &missing).unwrap();
        assert!(empty.matches.is_empty());
        assert_eq!(empty.diagnostics.len(), 1);
        assert!(empty.diagnostics[0].contains("YARA rules path not found"));
        assert!(rules_directory(&missing).is_err());
        #[cfg(windows)]
        assert!(rules_directory(Path::new(r"\\invalid\rules")).is_err());
        let custom = rules(root);
        assert_eq!(custom.text(), "fixture\r\n    Alpha\r\n    Beta\r\n");
        assert_eq!(rules_directory(root).unwrap(), root);
        assert_eq!(rules_directory(&root.join("fixture.yar")).unwrap(), root);
        std::fs::write(root.join("broken.yar"), "rule unfinished { condition:").unwrap();
        let partial = scan_yara(&pe32(), root).unwrap();
        assert!(partial.diagnostics.iter().any(|d| d.contains("broken.yar")));
        assert_eq!(partial.text(), custom.text());
        std::fs::write(root.join("broken.yar"), "rule Extra { condition: true }").unwrap();
        let valid = scan_yara(&pe32(), root).unwrap();
        assert!(valid.diagnostics.is_empty());
        assert_eq!(valid.matches.len(), 3);
        assert!(valid.text().contains("broken\r\n    Extra\r\n"));
    }

    #[test]
    fn real_yara_group_selection_source_and_offset() {
        let d = tempfile::tempdir().unwrap();
        let data = rules(d.path());
        let index = data.matches.iter().position(|m| m.id == "Alpha").unwrap();
        assert_eq!(data.matches[index].patterns[0].offset, 512);
        assert_eq!(data.matches[index].patterns[0].length, 12);
        let mut panel = YaraDialog {
            folder: d.path().to_owned(),
            report: Some(data),
            ..Default::default()
        };
        panel.select(Some(index));
        assert_eq!(panel.highlight, Some(1));
        assert!(panel.source[6].contains("Beta"));
        panel.select(None);
        assert!(panel.source.is_empty());
    }
    fn client(size: egui::Vec2) -> egui::RawInput {
        let id = egui::ViewportId::from_hash_of("secondary-window");
        let mut input = egui::RawInput {
            viewport_id: id,
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        };
        input.viewports.insert(id, Default::default());
        input
    }
    #[test]
    fn native_child_widget_layout() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pe32.bin");
        std::fs::write(&path, pe32()).unwrap();
        let rules_dir = dir.path().join("rules");
        std::fs::create_dir(&rules_dir).unwrap();
        for (dialog, shot, expected) in [
            (Dialog::Info, "format-info", "Comment"),
            (
                Dialog::Tab(Tab::Hashes),
                "format-hash",
                "2a829919683d5a68eddc296198863ec2",
            ),
            (Dialog::Tab(Tab::Entropy), "format-entropy", "0.60404"),
            (Dialog::Tab(Tab::Yara), "format-yara", "Alpha"),
            (Dialog::Tab(Tab::Hex), "format-hex", "0000:0000"),
            (Dialog::Tab(Tab::Strings), "format-strings", "data fixture"),
        ] {
            let ctx = egui::Context::default();
            let mut app = Inspector::new(&ctx, None);
            let report = Report::from_file(
                path.clone(),
                Flags {
                    analysis: false,
                    yara: false,
                    signatures: false,
                    ..Default::default()
                },
            )
            .unwrap();
            if dialog == Dialog::Tab(Tab::Hex) {
                app.view.show_page(
                    HexPage::read(std::fs::File::open(&path).unwrap(), report.stamp, 0).unwrap(),
                    false,
                );
            }
            if dialog == Dialog::Tab(Tab::Strings) {
                app.classic.strings.load_fixture(&report);
            }
            app.report = Some(Box::new(report));
            app.options.yara_dir = rules_dir.clone();
            app.show(dialog);
            let orig = &mut app.classic.original;
            if dialog == Dialog::Tab(Tab::Yara) {
                let data = rules(&rules_dir);
                let i = data.matches.iter().position(|m| m.id == "Alpha").unwrap();
                orig.yara = YaraDialog {
                    started: true,
                    folder: rules_dir.clone(),
                    report: Some(data),
                    ..Default::default()
                };
                orig.yara.select(Some(i));
            }
            if matches!(dialog, Dialog::Tab(Tab::Entropy | Tab::Hashes)) {
                let is_hash = dialog == Dialog::Tab(Tab::Hashes);
                let panel = if is_hash {
                    &mut orig.hash
                } else {
                    &mut orig.entropy
                };
                let q = calc(is_hash);
                panel.computed = Some(q);
                panel.report = Some(RegionReport::calculate(&pe32(), &path, q).unwrap());
            }
            let size = preferred_size(dialog);
            let output = ctx.run(client(size), |ctx| app.dialog_window(ctx, dialog));
            let labels = output
                .shapes
                .iter()
                .filter_map(|s| {
                    if let egui::Shape::Text(t) = &s.shape {
                        Some((t.galley.text(), t.pos))
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>();
            for label in [
                "Reload",
                "Info",
                "Yara rules",
                "Hex",
                "Hash",
                "Entropy",
                "IMAGE_DOS_HEADER",
                expected,
            ] {
                assert!(
                    labels
                        .iter()
                        .any(|(s, p)| *s == label && p.x < size.x && p.y < size.y),
                    "Missing {label}: {labels:?}"
                );
            }
            crate::app::preview::render_png(&ctx, output, size.x as usize, size.y as usize, shot);
        }
        assert_eq!(std::fs::read(path).unwrap(), pe32());
    }
    #[test]
    fn native_error_stack_and_hex_ranges() {
        let mut dialogs = OriginalDialogs::default();
        dialogs.yara.report = Some(YaraData::new(
            vec![],
            vec!["[182]".into(), "[367a]".into(), "[367b]".into()],
            String::new(),
        ));
        for value in ["[367b]", "[367a]", "[182]"] {
            assert_eq!(dialogs.yara.current_diagnostic(), Some(value));
            assert!(dialogs.dismiss_modal());
        }
        assert!(!dialogs.dismiss_modal());
        dialogs.visit(Dialog::Tab(Tab::Yara));
        assert_eq!(dialogs.cursor, 0);
        let mut hex = HexTools::default();
        hex.next = Some((512, 12));
        hex.enter(512, 1024);
        assert_eq!(hex.range(), (512, 523));
        hex.set(1023, 99, 1024);
        assert_eq!(hex.range(), (1023, 1023));
        hex.decimal = true;
        hex.set(67, 1, 1024);
        assert_eq!(hex.summary(), "Selection: 67 - 67 | Size: 1 (1 byte)");
        assert_eq!(inspector_rows(b"MZ", false)[5].1, "5a4d");
        assert_eq!(inspector_rows(b"MZ", true)[5].1, "4d5a");
    }
}
