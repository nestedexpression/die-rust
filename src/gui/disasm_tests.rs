//! Windows reference fixtures are inert bytes. Neither these tests nor the
//! GUI load the sample as a module or transfer control to its contents.
use super::*;
use address::Segment;
use dialogs::SearchKind;
use serde_json::json;
fn sample(dir: &std::path::Path, bytes: &[u8], kind: &str) -> Report {
    let path = dir.join(format!("{kind}.bin"));
    std::fs::write(&path, bytes).unwrap();
    let value = match kind {
        "PE32" | "PE64" => {
            let base: u64 = if kind == "PE64" {
                0x140000000
            } else {
                0x400000
            };
            json!({"pe_metadata":{"image_base":base},"format":{"format":"PE","architecture":if kind=="PE64"{"x86-64"}else{"x86"},"bitness":if kind=="PE64"{64}else{32},"sections":[{"offset":512,"size":512,"address":base+4096,"name":".rdata"}]}})
        }
        "ELF64" => {
            json!({"format":{"format":"ELF","architecture":"x86-64","bitness":64,"sections":[]}})
        }
        _ => json!({"format":{"format":"Binary","sections":[]}}),
    };
    Report {
        profile: None,
        ribbon: Default::default(),
        stamp: model::Stamp::from_path(&path).unwrap(),
        path,
        flags: Default::default(),
        elapsed: Duration::ZERO,
        raw_label: kind.into(),
        value,
    }
}
#[test]
fn viewer_menu_uses_original_asset_stems_and_reserves_blank_actions() {
    for (caption, stem) in [
        ("Inspector", "Inspector"),
        ("Go to", "Goto"),
        ("New", "Add"),
        ("Hex", "Binary"),
        ("Dump to file", "Download"),
        ("Selection", "Select"),
        ("Multisearch", "Search"),
        ("Find", "Search"),
        ("Visualization", "Image"),
        ("Strings", "String"),
        ("Virtual address", "Address"),
        ("Follow in", "Follow"),
        ("Bookmarks", "Bookmark"),
        ("Entry point", "Entry"),
        ("Memory map", "MemoryMap"),
    ] {
        assert_eq!(viewer_icon(caption), Some(stem), "{caption}");
    }
    for caption in ["Start", "End", "Text", "Opcode", "Row", "Regions"] {
        assert_eq!(viewer_icon(caption), None, "{caption}");
    }
}

fn pe_bytes() -> Vec<u8> {
    let mut b = vec![0; 1024];
    b[..2].copy_from_slice(b"MZ");
    b[60] = 128;
    b[128..132].copy_from_slice(b"PE\0\0");
    b[512..525].copy_from_slice(b"data fixture\n");
    b
}
fn decode(r: &Report, kind: ViewType, syntax: &str) -> Page {
    let mut page = Page::new(r, kind).unwrap();
    let p = Preferences {
        disasm_syntax: syntax.into(),
        ..Default::default()
    };
    page.refresh(r, &p, 21);
    assert_eq!(page.loading_error, None);
    page
}
#[test]
fn pinned_pe32_pe64_dos_and_binary_frames() {
    let dir = tempfile::tempdir().unwrap();
    let b = pe_bytes();
    let r = sample(dir.path(), &b, "PE32");
    let page = decode(&r, ViewType::File, "Default");
    assert_eq!(page.records[0].code, "dec ebp");
    assert_eq!(page.records[1].code, "pop edx");
    assert_eq!(page.records[2].code, "add byte ptr [eax], al");
    assert_eq!(page.records[2].hex, "0000");
    assert_eq!(page.records[20].off, 0x26);
    assert_eq!(
        Location::Address.render(&page.records[0], &page.map, true),
        "0040:0000"
    );
    assert_eq!(page.map.address(512), Some(0x401000));
    assert_eq!(page.map.offset(0x401000), Some(512));
    assert_eq!(page.map.offset(0x400800), None);
    let dos = decode(&r, ViewType::Dos, "Default");
    assert_eq!(address::label(dos.mode), "8086 mode");
    assert_eq!(
        Location::Address.render(&dos.records[0], &dos.map, true),
        "1000:0000"
    );
    assert_eq!(dos.records[2].code, "add byte ptr [bx + si], al");
    let r64 = sample(dir.path(), &b, "PE64");
    let p64 = decode(&r64, ViewType::File, "Intel");
    assert_eq!(p64.records[0].code, "pop r10");
    assert_eq!(
        Location::Address.render(&p64.records[0], &p64.map, true),
        "00000001:40000000"
    );
    assert_eq!(p64.records[1].code, "add byte ptr [rax], al");
    let rb = sample(dir.path(), &(0..=255u8).collect::<Vec<_>>(), "Binary");
    let raw = decode(&rb, ViewType::File, "Default");
    assert_eq!(raw.records[0].code, "add byte ptr [bx + di], al");
    assert_eq!(raw.records[2].code, "add al, 5");
    assert_eq!(raw.records[7].code, "or al, 0xd");
    assert_eq!(address::MODES.len(), 46);
    assert_eq!(std::fs::read(&r.path).unwrap(), b);
}
#[test]
fn unlinked_elf_and_mapped_segments() {
    let d = tempfile::tempdir().unwrap();
    let mut b = vec![0; 512];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16] = 1;
    b[18] = 62;
    b[20] = 1;
    let r = sample(d.path(), &b, "ELF64");
    let page = decode(&r, ViewType::File, "Default");
    assert_eq!(page.map.address(0), None);
    assert_eq!(page.records[0].code, "jg 0x46");
    assert_eq!(page.records[1].code, "add r8b, byte ptr [rcx]");
    assert_eq!(page.records[1].hex, "4c460201");
    assert_eq!(
        Location::Address.render(&page.records[0], &page.map, true),
        "Offset: 0000:0000"
    );
    b[16] = 2;
    b[32] = 64;
    b[54] = 56;
    b[56] = 1;
    b[64] = 1;
    b[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
    b[96..104].copy_from_slice(&256u64.to_le_bytes());
    let r = sample(d.path(), &b, "ELF64");
    let map = Layout::read(&r, ViewType::File).unwrap();
    assert_eq!(map.address(1), Some(0x400001));
    assert_eq!(map.offset(0x4000ff), Some(255));
    assert_eq!(map.address(256), None);
}
#[test]
fn formatting_and_locations_do_not_mutate_input() {
    let d = tempfile::tempdir().unwrap();
    let mut bytes = pe_bytes();
    bytes[0] = 0x89;
    bytes[1] = 0xd8;
    let r = sample(d.path(), &bytes, "PE32");
    let mut page = decode(&r, ViewType::File, "AT&T");
    let before = page.records[0].code.clone();
    assert!(before.contains("%ebx") && before.contains("%eax"));
    page.refresh(
        &r,
        &Preferences {
            disasm_uppercase: true,
            ..Default::default()
        },
        21,
    );
    assert_eq!(page.records[0].code, "MOV EAX, EBX");
    let mut loc = Location::Address;
    loc.cycle();
    assert_eq!(loc.render(&page.records[0], &page.map, false), "00000000");
    loc.cycle();
    assert_eq!(
        loc.render(&page.records[0], &page.map, true),
        "Header:0000:0000"
    );
    let this = Location::This {
        off: 4,
        address: Some(0x400004),
    };
    assert_eq!(this.render(&page.records[0], &page.map, true), "$-4");
    assert_eq!(this.render(&page.records[2], &page.map, true), "$ ==>");
    assert_eq!(std::fs::read(&r.path).unwrap(), bytes);
}
#[test]
fn virtual_paging_history_and_bounds() {
    let d = tempfile::tempdir().unwrap();
    let mut bytes = vec![0; 2 * 1024 * 1024];
    bytes[..2].copy_from_slice(b"MZ");
    let r = sample(d.path(), &bytes, "Binary");
    let mut page = decode(&r, ViewType::File, "Default");
    let p = Preferences::default();
    let prev = page.records.clone();
    page.refresh(&r, &p, 21);
    assert!(Arc::ptr_eq(&page.records, &prev));
    page.scroll(&r, &p, 10);
    page.refresh(&r, &p, 21);
    assert_eq!(page.records[0].off, 10);
    page.jump(0x10_0000, 5);
    page.refresh(&r, &p, 21);
    assert_eq!(page.records[0].off, 0x10_0000);
    assert_eq!(page.selection(), (0x10_0000, 5));
    page.visit(false);
    assert_eq!(page.pos.first, 10);
    page.visit(true);
    assert_eq!(page.pos.first, 0x10_0000);
    page.jump(r.stamp.len, 1);
    assert!(page.error.is_some());
    let mut map = (*page.map).clone();
    map.segments = vec![
        Segment {
            start: 0,
            end: 1,
            address: Some(0),
            name: "A".into(),
        },
        Segment {
            start: 1,
            end: 3,
            address: Some(999),
            name: "B".into(),
        },
    ];
    let rows = decode::lines(&map, &[0, 0, 0], 0, "X86_32", "Intel", false, 4).unwrap();
    assert_eq!(rows[0].len, 1);
    assert_eq!(rows[1].addr, Some(999));
    std::fs::write(&r.path, b"shorter").unwrap();
    assert!(checked_bytes(&r, 0, 1).is_err());
}
#[test]
fn search_types_across_chunks() {
    let mut b = vec![0u8; 16400];
    b[8190..8198].copy_from_slice(b"TestDATA");
    let s = model::WorkerSettings::default();
    let n = b.len() as u64;
    for (kind, term) in [
        (SearchKind::String, "TESTdata"),
        (SearchKind::Signature, "54 65 ?? 74 4. 41"),
        (SearchKind::Value, "0x74736554"),
    ] {
        let p = dialogs::Pattern::parse(kind, term, false, false, 4, false).unwrap();
        assert_eq!(
            p.find(std::io::Cursor::new(&b), 0, n, s).unwrap(),
            Some(8190)
        );
        assert_eq!(p.find(std::io::Cursor::new(&b), 8191, n, s).unwrap(), None);
    }
    assert!(dialogs::Pattern::parse(SearchKind::Value, "65536", false, false, 2, false).is_err());
    assert!(dialogs::Pattern::parse(SearchKind::Signature, "1", false, false, 2, false).is_err());
}

#[test]
fn interactive_disassembly_view_renders_and_navigates() {
    use egui::{Event, PointerButton, RawInput};
    let d = tempfile::tempdir().unwrap();
    let bytes = pe_bytes();
    let r = sample(d.path(), &bytes, "PE32");
    let prefs = Preferences::default();
    let ctx = egui::Context::default();
    let size = vec2(1074., 435.);
    let run = |events: Vec<Event>| {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
            events,
            ..Default::default()
        };
        let output = ctx.run(input, |ctx| {
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(widgets::WINDOW))
                .show(ctx, |ui| {
                    let _ = draw(ui, &r, &prefs);
                });
        });
        output
            .shapes
            .iter()
            .filter_map(|s| {
                if let egui::Shape::Text(t) = &s.shape {
                    Some(t.galley.text().to_owned())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
    };
    let labels = run(vec![]);
    for text in [
        "Address",
        "Bytes",
        "Opcode",
        "PE32",
        "Compact",
        "0040:0000",
        "4d",
        "dec ebp",
        "add byte ptr [eax], al",
    ] {
        assert!(
            labels.iter().any(|label| label == text),
            "Missing {text} in {labels:?}"
        );
    }
    let pos = pos2(66., 80.);
    let mouse = |pressed| Event::PointerButton {
        pos,
        button: PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    run(vec![Event::PointerMoved(pos), mouse(true)]);
    run(vec![mouse(false)]);
    let labels = run(vec![]);
    assert!(labels.iter().any(|s| s == "Offset"));
    assert!(labels.iter().any(|s| s == "0000:0000"));
    let key = |key, pressed| Event::Key {
        key,
        physical_key: Some(key),
        pressed,
        repeat: false,
        modifiers: Modifiers::NONE,
    };
    let labels = run(vec![key(Key::PageDown, true), key(Key::PageDown, false)]);
    assert!(labels.iter().any(|s| s == "0000:000a"), "{labels:?}");
    let labels = run(vec![key(Key::G, true), key(Key::G, false)]);
    let labels2 = run(vec![]);
    assert!(
        labels
            .iter()
            .chain(&labels2)
            .any(|s| s == "Virtual address:"),
        "{labels2:?}"
    );
    // Enter an actual mapped virtual address in the selected edit field.
    // Submission must navigate to its physical offset under Offset display.
    run(vec![Event::Text("401000".into())]);
    run(vec![key(Key::Enter, true), key(Key::Enter, false)]);
    let labels = run(vec![]);
    assert!(labels.iter().any(|s| s == "0000:0200"), "{labels:?}");
    assert!(!labels.iter().any(|s| s == "Virtual address:"));
    run(vec![key(Key::G, true), key(Key::G, false)]);
    run(vec![key(Key::Escape, true), key(Key::Escape, false)]);
    assert!(!run(vec![]).iter().any(|s| s == "Virtual address:"));
    assert_eq!(std::fs::read(&r.path).unwrap(), bytes);
}
#[test]
fn input_changes_and_endian_choices_are_bounded() {
    let d = tempfile::tempdir().unwrap();
    let r = sample(d.path(), &pe_bytes(), "PE32");
    let map = Layout::read(&r, ViewType::File).unwrap();
    for &(mode, _) in address::MODES {
        let rows = decode::lines(&map, &[0x01, 0, 0, 0], 0, mode, "Default", false, 20).unwrap();
        assert_eq!(rows.iter().map(|r| r.len).sum::<u64>(), 4, "{mode}");
    }
    assert!(
        decode::lines(&map, &[], 0, "X86_32", "Intel", false, 0)
            .unwrap()
            .is_empty()
    );
    let mut loc = Location::Address;
    loc.cycle();
    loc.cycle();
    loc.cycle();
    assert_eq!(loc, Location::Address);
}

/// Manual, reproducible CPU measurement. No test fixture is loaded as code.
/// Run with: cargo test --release --all-features --bin binaryfacet-gui
/// profile_disasm_scroll -- --ignored --nocapture --test-threads=1
#[test]
#[ignore = "local timing experiment, never a wall-clock CI assertion"]
fn profile_disasm_scroll() {
    fn distribution(label: &str, values: &mut [u128]) {
        values.sort_unstable();
        let p = |n: usize| values[n * (values.len() - 1) / 100] as f64 / 1000.;
        println!(
            "disasm/{label} n={} us p50={:.2} p95={:.2} p99={:.2} max={:.2}",
            values.len(),
            p(50),
            p(95),
            p(99),
            p(100)
        );
    }
    let dir = tempfile::tempdir().unwrap();
    // Inert, repeatable bytes; nonuniform widths exercise real boundary work.
    let bytes = (0..4 * 1024 * 1024u32)
        .map(|i| (i.wrapping_mul(2654435761).rotate_left(11) >> 12) as u8)
        .collect::<Vec<_>>();
    let r = sample(dir.path(), &bytes, "Binary");
    let prefs = Preferences::default();
    let mut page = Page::new(&r, ViewType::Binary).unwrap();
    page.mode = "X86_64";
    page.refresh(&r, &prefs, 54);
    let mut decode = Vec::new();
    let mut touched = 0;
    for i in 0..2048 {
        let start = std::time::Instant::now();
        page.scroll(&r, &prefs, page.pos.first + 10);
        page.refresh(&r, &prefs, 54);
        std::hint::black_box(&page.records);
        let ns = start.elapsed().as_nanos();
        if i >= 48 {
            decode.push(ns);
        }
        touched += page.records.len();
    }
    println!(
        "disasm/adjacent10 final_offset={} rows={touched}",
        page.pos.first
    );
    distribution("adjacent10+decode54", &mut decode);
    let mut decode = Vec::new();
    for i in 0..1048 {
        let start = std::time::Instant::now();
        page.pos.first += page.records[0].len;
        page.refresh(&r, &prefs, 54);
        std::hint::black_box(&page.records);
        let ns = start.elapsed().as_nanos();
        if i >= 48 {
            decode.push(ns);
        }
    }
    distribution("single-row+decode54", &mut decode);
    for (name, dy) in [("stationary", 0.), ("touchpad", 2.), ("wheel", 40.)] {
        let ctx = egui::Context::default();
        let mut page = Page::new(&r, ViewType::Binary).unwrap();
        page.mode = "X86_64";
        let mut frames = vec![];
        let mut draw = vec![];
        let mut tess = vec![];
        let mut skipped = 0;
        let mut changed = 0;
        let mut biggest = 0;
        for i in 0..640 {
            let previous = Arc::clone(&page.records);
            let mut input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1074., 960.))),
                time: Some(i as f64 / 120.),
                ..Default::default()
            };
            input
                .events
                .push(egui::Event::PointerMoved(pos2(431., 385.)));
            if dy != 0. && i >= 40 {
                input.events.push(egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: vec2(0., -dy),
                    modifiers: Modifiers::NONE,
                });
            }
            let start = std::time::Instant::now();
            let output = ctx.run(input, |ctx| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().fill(widgets::WINDOW))
                    .show(ctx, |ui| {
                        let area = ui.available_rect_before_wrap();
                        page.header(ui, &r, area);
                        let table =
                            Rect::from_min_max(pos2(area.left(), area.top() + 69.), area.max);
                        let _ = page.table(ui, &r, &prefs, table);
                    });
            });
            let middle = std::time::Instant::now();
            std::hint::black_box(ctx.tessellate(output.shapes, output.pixels_per_point));
            let end = std::time::Instant::now();
            assert!(page.loading_error.is_none());
            if i >= 40 {
                frames.push((end - start).as_nanos());
                draw.push((middle - start).as_nanos());
                tess.push((end - middle).as_nanos());
                if previous[0].off != page.pos.first {
                    changed += 1;
                    if let Some(n) = previous.iter().position(|row| row.off == page.pos.first) {
                        biggest = biggest.max(n);
                    } else {
                        skipped += 1;
                    }
                }
            }
        }
        println!(
            "disasm/{name} final_offset={} changed={changed} largest_row_jump={biggest} lost_boundary={skipped}",
            page.pos.first
        );
        distribution(&format!("{name}-cpu-frame"), &mut frames);
        distribution(&format!("{name}-layout"), &mut draw);
        distribution(&format!("{name}-tess"), &mut tess);
    }
    assert_eq!(std::fs::read(&r.path).unwrap(), bytes);
}

#[test]
fn scrolling_strip_reuses_only_exact_boundaries_of_same_snapshot_and_syntax() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = (0..128 * 1024u32)
        .map(|i| (i.wrapping_mul(2654435761).rotate_left(11) >> 12) as u8)
        .collect::<Vec<_>>();
    let r = sample(dir.path(), &bytes, "Binary");
    let prefs = Preferences::default();
    let mut page = Page::new(&r, ViewType::Binary).unwrap();
    page.mode = "X86_64";
    page.refresh(&r, &prefs, 36);
    let mut starts = Vec::new();
    for i in 0..400 {
        let start = page.pos.first;
        starts.push(start);
        let full = decode::lines(
            &page.map,
            &bytes[start as usize..],
            start,
            page.mode,
            &prefs.disasm_syntax,
            false,
            36,
        )
        .unwrap();
        assert_eq!(page.records.len(), full.len());
        assert!(
            page.records
                .iter()
                .zip(full.iter())
                .all(|(stored, fresh)| stored.as_ref() == fresh),
            "cached rows differ at {start}"
        );
        let advance = 1 + i % 8;
        let next = page.records[advance].clone();
        page.pos.first = next.off;
        page.refresh(&r, &prefs, 36);
        assert!(Arc::ptr_eq(&next, &page.records[0]));
    }
    for at in starts.into_iter().rev().take(48) {
        page.scroll(&r, &prefs, at);
        page.refresh(&r, &prefs, 36);
        assert_eq!(page.records[0].off, at);
    }
    let prev = page.records[0].clone();
    page.refresh(
        &r,
        &Preferences {
            disasm_syntax: "AT&T".into(),
            disasm_uppercase: true,
            ..Default::default()
        },
        36,
    );
    assert!(!Arc::ptr_eq(&prev, &page.records[0]));
    assert!(
        page.records
            .iter()
            .all(|row| row.code == row.code.to_ascii_uppercase())
    );
    // A user jump into an instruction may not be rounded to an old start.
    let inside = page.records.iter().find(|row| row.len > 1).unwrap().off + 1;
    page.jump(inside, 1);
    page.refresh(&r, &prefs, 36);
    assert_eq!(page.records[0].off, inside);
    let first = decode::lines(
        &page.map,
        &bytes[inside as usize..],
        inside,
        page.mode,
        "Default",
        false,
        1,
    )
    .unwrap();
    assert_eq!(page.records[0].as_ref(), &first[0]);
}

#[test]
fn wheel_animates_subrows_reverses_without_drift_and_keeps_native_notches() {
    use egui::{Event, MouseWheelUnit, RawInput};
    let d = tempfile::tempdir().unwrap();
    let bytes = pe_bytes();
    let r = sample(d.path(), &bytes, "PE32");
    let mut page = Page::new(&r, ViewType::File).unwrap();
    let prefs = Preferences::default();
    let height = (prefs.font(4).size + 3.).max(13.).ceil();
    let ctx = egui::Context::default();
    let mut clock = 0.;
    let mut frame = |page: &mut Page, unit: MouseWheelUnit, y: f32| {
        clock += 1. / 120.;
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1074., 435.))),
            events: vec![Event::PointerMoved(pos2(491., 251.))],
            time: Some(clock),
            ..Default::default()
        };
        if y != 0. {
            input.events.push(Event::MouseWheel {
                unit,
                delta: vec2(0., y),
                modifiers: Modifiers::NONE,
            });
        }
        let output = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let a = ui.available_rect_before_wrap();
                let _ = page.table(ui, &r, &prefs, a);
            });
        });
        assert!(page.loading_error.is_none());
        assert!(page.wheel.phase >= 0. && page.wheel.phase < 1.);
        assert_eq!(page.records.first().unwrap().off, page.pos.first);
        assert!(
            page.records
                .windows(2)
                .all(|pair| pair[0].last() + 1 == pair[1].off)
        );
        output.shapes.iter().find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == "0040:0000" => Some(t.pos.y),
            _ => None,
        })
    };
    let p = MouseWheelUnit::Point;
    let line = MouseWheelUnit::Line;
    let initial = frame(&mut page, p, 0.).unwrap();
    for i in 1..8 {
        let pos = frame(&mut page, p, -height / 8.).unwrap();
        assert_eq!(page.pos.first, 0);
        assert!((initial - pos - height * i as f32 / 8.).abs() < 0.1);
    }
    frame(&mut page, p, -height / 8.);
    assert_eq!(page.pos.first, 1);
    for _ in 0..8 {
        frame(&mut page, p, height / 8.);
    }
    assert_eq!((page.pos.first, page.wheel.phase), (0, 0.));
    frame(&mut page, line, -1.);
    assert!(page.pos.first < 10 && page.wheel.pending > 0.);
    for _ in 0..48 {
        frame(&mut page, p, 0.);
    }
    assert_eq!(
        (page.pos.first, page.wheel.phase, page.wheel.pending),
        (10, 0., 0.)
    );
    frame(&mut page, line, 1.);
    for _ in 0..48 {
        frame(&mut page, p, 0.);
    }
    assert_eq!(
        (page.pos.first, page.wheel.phase, page.wheel.pending),
        (0, 0., 0.)
    );
    frame(&mut page, p, 2.);
    assert_eq!((page.pos.first, page.wheel.phase), (0, 0.));
    frame(&mut page, line, -1.);
    page.jump(512, 1);
    frame(&mut page, p, 0.);
    assert_eq!(
        (page.pos.first, page.wheel.phase, page.wheel.pending),
        (512, 0., 0.)
    );
    page.jump(1023, 1);
    frame(&mut page, p, -2.);
    assert_eq!((page.pos.first, page.wheel.phase), (1023, 0.));
    assert_eq!(std::fs::read(&r.path).unwrap(), bytes);
}

#[test]
fn movement_never_stalls_in_a_one_row_window_or_crosses_eof() {
    let d = tempfile::tempdir().unwrap();
    let bytes = (0..=255u8).cycle().take(6000).collect::<Vec<_>>();
    let r = sample(d.path(), &bytes, "Binary");
    let prefs = Preferences::default();
    for mode in ["8086", "X86_64", "ARM_LE", "THUMB_LE"] {
        let mut page = Page::new(&r, ViewType::Binary).unwrap();
        page.mode = mode;
        page.refresh(&r, &prefs, 1);
        assert_eq!(page.loading_error, None);
        let src = decode::Source {
            report: &r,
            map: &page.map,
            mode,
            prefs: &prefs,
        };
        let (next, edge) = page.strip.move_rows(src, &mut page.cache, 0, 1).unwrap();
        assert!(!edge);
        assert_eq!(next, page.records[0].len);
        let (prev, _) = page
            .strip
            .move_rows(src, &mut page.cache, next, -1)
            .unwrap();
        assert_eq!(prev, 0);
        page.jump(4096, 1);
        page.refresh(&r, &prefs, 1);
        let src = decode::Source {
            report: &r,
            map: &page.map,
            mode,
            prefs: &prefs,
        };
        let (prev, edge) = page
            .strip
            .move_rows(src, &mut page.cache, 4096, -1)
            .unwrap();
        assert!(prev < 4096 && !edge);
        let (again, _) = page.strip.move_rows(src, &mut page.cache, prev, 1).unwrap();
        assert_eq!(again, 4096);
    }
}
