// Pinned DiE 4.1 release, synthetic 0..=255 repeated four times.
#[test]
fn binary_pages_search_native_columns_and_zero_based_rows() {
    for (kind, input, label, size, info, value, status) in [
        (
            0,
            "123",
            "A: 123",
            "3",
            "A",
            "",
            "Ready. 3 of 256 characters used.",
        ),
        (
            1,
            "313233",
            "Signature: 313233",
            "3",
            "",
            "313233",
            "Signature is valid. 6 of 256 characters used.",
        ),
        (
            2,
            "34333231",
            "dword: 34333231",
            "4",
            "dword",
            "34333231",
            "Ready to search for 4 bytes.",
        ),
    ] {
        let q = bp_data::Query {
            kind,
            text: input.to_string(),
            ..Default::default()
        };
        assert_eq!(q.label(), label);
        assert_eq!(q.status(&q.pattern()), status);
        let rows = q.run(&bytes()).unwrap();
        assert_eq!(rows.len(), 4);
        for (i, row) in rows.iter().enumerate() {
            let at = i * 256 + 0x31;
            assert_eq!(row.offset, Some(at));
            let offset = format!("{at:04x}");
            assert_eq!(
                row.cells,
                [
                    i.to_string(),
                    offset.clone(),
                    offset,
                    "Data".into(),
                    size.into(),
                    info.into(),
                    value.into()
                ]
            );
        }
    }
}

#[test]
fn binary_pages_search_kind_validation_and_quotes() {
    let mut q = bp_data::Query {
        kind: 1,
        text: "'01' 3? ??".into(),
        ..Default::default()
    };
    assert_eq!(
        q.run(b"01230119")
            .unwrap()
            .iter()
            .map(|r| r.offset)
            .collect::<Vec<_>>(),
        [Some(0), Some(4)]
    );
    for invalid in ["'01", "AA ?", "0'1'", "  "] {
        q.text = invalid.into();
        assert!(q.pattern().is_err());
    }
    q.kind = 0;
    q.text = "\u{1f4a1}".repeat(128);
    assert_eq!(
        q.status(&q.pattern()),
        "Ready. The 256-character limit has been reached."
    );
    q.text.push('a');
    assert!(q.pattern().is_err());
    q.encoding = 1;
    q.text = "M\u{00c4}RZ".into();
    let data: Vec<_> = "m\u{00e4}rz"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let rows = q.run(&data).unwrap();
    assert_eq!(&rows[0].cells[4..], ["8", "U", "m\u{00e4}rz"]);
    q.encoding = 2;
    assert_eq!(q.run("m\u{00e4}rz".as_bytes()).unwrap()[0].cells[5], "UTF");
    q.case_sensitive = true;
    assert!(q.run("m\u{00e4}rz".as_bytes()).unwrap().is_empty());
}

#[test]
fn binary_pages_search_endian_and_type_bounds() {
    let mut q = bp_data::Query {
        kind: 2,
        text: "123".into(),
        width: 1,
        big: true,
        ..Default::default()
    };
    assert_eq!(q.label(), "word: 0123");
    assert_eq!(q.run(&[1, 35]).unwrap()[0].cells[6], "0123");
    q.big = false;
    assert_eq!(q.run(&[35, 1]).unwrap()[0].cells[6], "0123");
    for (i, valid, invalid) in [
        (0, "ff", "100"),
        (1, "ffff", "10000"),
        (2, "ffffffff", "100000000"),
        (3, "ffffffffffffffff", "10000000000000000"),
        (4, "-128", "-129"),
        (5, "255", "256"),
        (6, "-32768", "32768"),
        (7, "65535", "65536"),
        (8, "-2147483648", "2147483648"),
        (9, "4294967295", "4294967296"),
        (10, "-9223372036854775808", "9223372036854775808"),
        (11, "18446744073709551615", "18446744073709551616"),
        (12, "0.125", "NaN"),
        (13, "-1.5", "inf"),
    ] {
        q.width = i;
        q.text = valid.into();
        assert!(q.pattern().is_ok(), "{valid}");
        q.text = invalid.into();
        assert!(q.pattern().is_err(), "{invalid}");
    }
}

#[test]
fn binary_pages_search_repeat_preserves_committed_query_after_cancel() {
    let (_temp, report) = report();
    let ctx = egui::Context::default();
    widgets::configure(&ctx);
    let mut pages = BinaryPages::default();
    let search = Dialog::Metadata("Search");
    // Run the previous action, not the uncommitted text from a dismissed editor.
    pages.last_search = Some(bp_data::Query {
        text: "123".into(),
        ..Default::default()
    });
    pages.begin_query(2);
    pages.query.text = "0".into();
    assert!(pages.dismiss_modal());
    paint(&mut pages, &ctx, &report, search, vec![]);
    click(&mut pages, &ctx, &report, search, 772., 51.);
    let deadline = Instant::now() + Duration::from_secs(10);
    while pages.search.pending.is_some() {
        paint(&mut pages, &ctx, &report, search, vec![]);
        assert!(Instant::now() < deadline, "Search worker failed to finish.");
        std::thread::yield_now();
    }
    assert!(pages.search.ran && !pages.editing);
    assert_eq!(pages.search_label, "A: 123");
    assert_eq!(pages.search.rows.len(), 4);
    assert_eq!(
        pages.search.rows[1].cells,
        ["1", "0131", "0131", "Data", "3", "A", ""]
    );
    assert_eq!(pages.search.table.order.len(), 4);
    pages.search.table.filters[1] = "0231".into();
    pages.search.table.dirty = true;
    paint(&mut pages, &ctx, &report, search, vec![]);
    assert_eq!(pages.search.table.order, [2]);
}

#[test]
fn binary_pages_search_whole_file_and_section_locations() {
    let (_temp, mut report) = report();
    let q = bp_data::Query {
        text: "123".into(),
        ..Default::default()
    };
    report.raw_label = "Binary".into();
    report.value["info"]["File type"] = serde_json::json!("Text");
    let mut rows = q.run(&bytes()).unwrap();
    bp_query::Locations::new(&report, false).apply(&mut rows);
    assert_eq!(&rows[0].cells[2..4], ["", "Text content"]);
    let mut rows = q.run(&bytes()).unwrap();
    bp_query::Locations::new(&report, true).apply(&mut rows);
    assert_eq!(&rows[0].cells[2..4], ["0031", "Data"]);
    report.raw_label = "PE32".into();
    report.value["pe_metadata"] = serde_json::json!({"image_base":0x400000});
    report.value["format"]["sections"] = serde_json::json!([
        {"name":"Fixture","offset":0x200,"size":0x100,"address":0x1000}
    ]);
    bp_query::Locations::new(&report, false).apply(&mut rows);
    assert_eq!(&rows[0].cells[2..4], ["00400031", "Header"]);
    assert_eq!(
        &rows[2].cells[2..4],
        ["00401031", "Section (1) [\"Fixture\"]"]
    );
}

#[test]
fn binary_pages_search_visible_row_selection_and_sort() {
    let (_temp, report) = report();
    let ctx = egui::Context::default();
    widgets::configure(&ctx);
    let mut pages = BinaryPages::default();
    let dialog = Dialog::Metadata("Search");
    let q = bp_data::Query {
        text: "123".into(),
        ..Default::default()
    };
    pages.search.rows = q.run(&bytes()).unwrap();
    pages.search.ran = true;
    paint(&mut pages, &ctx, &report, dialog, vec![]);
    click(&mut pages, &ctx, &report, dialog, 319., 144.);
    assert_eq!(pages.search.table.selected, Some(1));
    click(&mut pages, &ctx, &report, dialog, 250., 78.);
    assert_eq!(pages.search.table.order, [3, 2, 1, 0]);
    click(&mut pages, &ctx, &report, dialog, 319., 123.);
    assert_eq!(pages.search.table.selected, Some(3));
    pages.search.table.filters[1] = "0131".into();
    pages.search.table.dirty = true;
    paint(&mut pages, &ctx, &report, dialog, vec![]);
    assert_eq!(pages.search.table.selected, None);
    assert_eq!(pages.search.table.order, [1]);
}
