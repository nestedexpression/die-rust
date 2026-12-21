//! Shared XEntropyWidget / XHashWidget surface for the binary and structured windows.
use super::*;
use bp_extract::grid::TableKind;
use widgets::rect;

fn selectors(
    s: &mut RegionDialog,
    ui: &mut Ui,
    report: &Report,
    kind: Rect,
    mode: Rect,
    structured: bool,
) {
    let native = if report.raw_label.is_empty() {
        "Binary"
    } else {
        &report.raw_label
    };
    let pe = report.value["format"]["format"] == "PE" || matches!(native, "PE32" | "PE64");
    let title = if s.binary {
        "Binary"
    } else if s.dos {
        "MSDOS"
    } else {
        native
    };
    widgets::combo(ui, kind, "region-type", title, |ui| {
        if structured && native != "Binary" {
            if ui.selectable_label(s.binary, "Binary").clicked() {
                s.binary = true;
                s.dos = false;
                ui.close_menu();
            }
            if pe && ui.selectable_label(s.dos, "MSDOS").clicked() {
                s.binary = false;
                s.dos = true;
                ui.close_menu();
            }
        }
        if ui.selectable_label(!s.binary && !s.dos, native).clicked() {
            s.binary = false;
            s.dos = false;
            ui.close_menu();
        }
    });
    let mode_label = if !structured || s.binary {
        "Regions"
    } else if s.dos {
        "Segments"
    } else if pe {
        "Sections"
    } else {
        map_name(report)
    };
    widgets::combo(ui, mode, "region-map", mode_label, |ui| {
        if ui.selectable_label(true, mode_label).clicked() {
            ui.close_menu();
        }
    });
}

// A spin edit changes the proposed part size immediately, but the expensive
// data pass belongs to Reload. Typing a multi-digit count must not rescan.
fn spin(ui: &mut Ui, r: Rect, s: &mut RegionDialog) {
    if r.width() < 23. {
        return;
    }
    let area = r.shrink2(vec2(0., 1.));
    let entry = rect(area.left(), area.top(), area.width() - 14., area.height());
    if s.count_text.is_empty() {
        s.count_text = s.parts.to_string();
    }
    let response = crate::app::strings::surface::edit(
        ui,
        entry,
        "region-count",
        &mut s.count_text,
        "",
        true,
        widgets::controls(ui),
        4,
        true,
    );
    if response.changed() {
        s.count_text.retain(|c| c.is_ascii_digit());
        if let Ok(n) = s.count_text.parse::<usize>() {
            s.parts = n.clamp(1, 1000);
        }
    }
    if response.lost_focus() {
        s.count_text = s.parts.to_string();
    }
    let mut step = 0;
    if response.has_focus() {
        step = ui.input(|i| {
            i32::from(i.key_pressed(egui::Key::ArrowUp))
                - i32::from(i.key_pressed(egui::Key::ArrowDown))
        });
    }
    response.on_hover_text("Count");
    if ui.rect_contains_pointer(r) {
        let d = ui.input(|i| i.raw_scroll_delta.y);
        if d.abs() > 0.1 {
            step = if d > 0. { 1 } else { -1 };
        }
    }
    let bar = rect(entry.right() - 1., area.top(), 15., area.height());
    for (i, d) in [1, -1].into_iter().enumerate() {
        let cell = rect(bar.left(), bar.top() + 11. * i as f32, 15., 11.);
        let hit = ui
            .interact(
                cell,
                ui.make_persistent_id(("count-step", i)),
                Sense::click(),
            )
            .on_hover_text("Count");
        ui.painter().rect_filled(
            cell,
            0,
            Color32::from_gray(if hit.is_pointer_button_down_on() {
                220
            } else if hit.hovered() {
                232
            } else if i == 0 {
                250
            } else {
                243
            }),
        );
        let center = cell.center() + vec2(0., d as f32 * 1.5);
        let y = 2. * d as f32;
        ui.painter().add(egui::Shape::convex_polygon(
            vec![
                center + vec2(-4., y),
                center + vec2(4., y),
                center - vec2(0., y),
            ],
            Color32::from_gray(90),
            Stroke::NONE,
        ));
        if hit.clicked() {
            step = d;
        }
    }
    ui.painter().rect_stroke(
        bar,
        1,
        Stroke::new(1.0_f32, widgets::EDGE),
        egui::StrokeKind::Inside,
    );
    if step != 0 {
        s.parts = (s.parts as i32 + step).clamp(1, 1000) as usize;
        s.count_text = s.parts.to_string();
    }
}

fn progress(ui: &Ui, status: Rect, data: &RegionReport) {
    let value = (data.total * 100.).floor().clamp(0., 800.) as i32;
    let label = format!("{}({}%)", data.status, value / 8);
    let mut fill = status;
    fill.max.x = (fill.min.x + fill.width() * value as f32 / 800.).round();
    let blue = Color32::from_rgb(0, 132, 235);
    if fill.width() >= 1. {
        ui.painter().rect(
            fill,
            2,
            blue,
            Stroke::new(1.0_f32, Color32::from_rgb(0, 91, 173)),
            egui::StrokeKind::Inside,
        );
        if fill.width() > 3. {
            ui.painter().rect_stroke(
                fill.shrink(1.),
                1,
                Stroke::new(1.0_f32, Color32::from_rgb(44, 158, 253)),
                egui::StrokeKind::Inside,
            );
        }
    }
    let clip = ui.clip_rect().intersect(status);
    for (part, fg, bg) in [
        (
            Rect::from_min_max(fill.right_top(), status.max),
            widgets::TEXT,
            Color32::WHITE,
        ),
        (fill, Color32::WHITE, blue),
    ] {
        if part.width() > 0. {
            widgets::text(
                &ui.painter().with_clip_rect(part.intersect(clip)),
                status.center(),
                Align2::CENTER_CENTER,
                &label,
                widgets::controls(ui),
                fg,
                bg,
            );
        }
    }
}

fn poll(s: &mut RegionDialog, ui: &Ui, error: &mut Option<String>) {
    if let Some(result) = s.pending.as_ref().and_then(|job| job.poll(ui.ctx())) {
        s.pending = None;
        match result {
            Ok(data) => s.report = Some(data),
            Err(e) => *error = Some(e),
        }
    }
}

pub(super) fn draw(
    s: &mut RegionDialog,
    ui: &mut Ui,
    p: BpRect,
    report: &Report,
    icons: &Icons,
    hash: bool,
    error: &mut Option<String>,
) -> Option<Action> {
    draw_mapped(s, ui, p, report, icons, hash, error, false)
}
#[allow(clippy::too_many_arguments)]
pub(super) fn draw_mapped(
    s: &mut RegionDialog,
    ui: &mut Ui,
    p: BpRect,
    report: &Report,
    icons: &Icons,
    hash: bool,
    error: &mut Option<String>,
    structured: bool,
) -> Option<Action> {
    let size = report.stamp.len as usize;
    if s.parts == 0 {
        s.parts = (size / 512).clamp(1, 100);
    }
    poll(s, ui, error);
    let save;
    let mut diagram = false;
    let reload;
    if hash {
        let row = p.toolbar(
            0.,
            [35., 150., 34., 150., 45., 120., 70., 58.],
            &[1, 3, 5],
            6,
        );
        bp_label(ui, row[0], "Type:");
        bp_label(ui, row[2], "Mode:");
        selectors(s, ui, report, row[1], row[3], structured);
        bp_label(ui, row[4], "Method:");
        widgets::combo(ui, row[5], "bp-hash-method", METHODS[s.method], |ui| {
            for (i, key) in METHODS.iter().enumerate() {
                if ui.selectable_value(&mut s.method, i, *key).clicked() {
                    ui.close_menu();
                }
            }
        });
        reload = icons
            .button(ui, row[6], "Refresh", "Reload", s.pending.is_none())
            .clicked();
        save = icons
            .button(ui, row[7], "Save", "Save", s.report.is_some())
            .clicked();
        bp_label(ui, row[0].translate(vec2(0., 27.)), "Offset:");
        widgets::field(ui, row[1].translate(vec2(0., 27.)), "00000000", false);
        bp_label(ui, row[2].translate(vec2(0., 27.)), "Size:");
        widgets::field(
            ui,
            row[3].translate(vec2(0., 27.)),
            &display_hex(size),
            true,
        );
        bp_label(ui, p.at(0., 56., 37., 23.), "Hash:");
        let out = Rect::from_min_size(
            p.0.min + vec2(36., 56.),
            vec2((p.0.width() - 36.).max(40.), 23.),
        );
        widgets::edit_frame(ui, out, false);
        if let Some(data) = &s.report {
            bp_label(ui, out.shrink(3.), &data.hash);
            let hit = ui
                .interact(out, ui.make_persistent_id("bp-digest"), Sense::click())
                .on_hover_text(&data.hash);
            if hit.double_clicked() {
                ui.ctx().copy_text(data.hash.clone());
            }
            hit.context_menu(|ui| {
                if ui.button("Copy").clicked() {
                    ui.ctx().copy_text(data.hash.clone());
                    ui.close_menu();
                }
            });
            bp_label(
                ui,
                p.at(0., 81., 500., 22.),
                &format!("Calculated {} for {size} bytes.", METHODS[s.method]),
            );
        } else {
            bp_label(ui, p.at(0., 81., 500., 22.), "Calculating...");
        }
        bp_label(ui, p.at(0., 102., 130., 22.), "Regions:");
    } else {
        let row = p.toolbar(
            0.,
            [120., 120., 120., 120., 70., 120., 70.],
            &[0, 1, 2, 3, 5],
            4,
        );
        selectors(s, ui, report, row[0], row[1], structured);
        widgets::field(ui, row[2], "00000000", false);
        widgets::field(ui, row[3], &display_hex(size), true);
        spin(ui, row[4], s);
        widgets::field(ui, row[5], &display_hex(size / s.parts.max(1)), true);
        reload = icons
            .button(ui, row[6], "Refresh", "Reload", s.pending.is_none())
            .clicked();
        let actions = p.toolbar(30., [80., 180., 58., 105.], &[1], 2);
        widgets::field(
            ui,
            actions[0],
            &s.report
                .as_ref()
                .map(|r| format!("{:.5}", r.total))
                .unwrap_or_default(),
            false,
        );
        let status = Rect::from_min_max(actions[1].min, actions[2].left_bottom() - vec2(6., 0.));
        widgets::edit_frame(ui, status, false);
        if let Some(data) = &s.report {
            progress(ui, status, data);
        }
        save = icons
            .button(ui, actions[2], "Save", "Save", s.report.is_some())
            .clicked();
        diagram = icons
            .button(ui, actions[3], "Save", "Save diagram", s.report.is_some())
            .clicked();
    }
    let request = Calculation {
        hash,
        method: s.method,
        parts: if reload {
            s.parts
        } else {
            s.computed.map_or(s.parts, |q| q.parts)
        },
        whole: !structured || s.binary,
    };
    if s.pending.is_none() && (reload || s.computed != Some(request) || s.calculated_dos != s.dos) {
        s.launch(ui.ctx(), report, request);
        if let Some(e) = s.error.take() {
            *error = Some(e);
        }
    }
    let Some(data) = s.report.as_ref() else {
        if s.pending.is_some() {
            widgets::inside(
                ui,
                p.span(1., if hash { 127. } else { 84. }, 1., 1.),
                "stats-busy",
                |ui| {
                    ui.spinner();
                },
            );
        }
        return None;
    };
    if save {
        let value = if hash {
            s.table.export(&HASH_COLUMNS, &data.rows)
        } else if s.show_bytes {
            s.frequencies.export(&BYTE_COLUMNS, &data.frequencies)
        } else {
            s.table.export(&ENTROPY_COLUMNS, &data.rows)
        };
        *error = save_new(
            report,
            if hash { "Hash" } else { "Entropy" },
            "txt",
            value.as_bytes(),
        )
        .err();
    }
    if diagram {
        *error = data
            .plot(s.show_bytes, s.grid, size)
            .export_png(s.table.selected.and_then(|i| data.rows.get(i)))
            .and_then(|bytes| save_new(report, "Entropy", "png", &bytes))
            .err();
    }
    let column = if request.whole {
        None
    } else if data
        .rows
        .first()
        .and_then(|row| row.cells.get(usize::from(hash)))
        .is_some_and(|v| v.len() == 16)
    {
        Some(-132.)
    } else {
        Some(-88.)
    };
    if hash {
        let mut cols = HASH_COLUMNS;
        cols[1].1 = column.unwrap_or(-74.);
        cols[2].1 = column.unwrap_or(-66.);
        s.regions_view.region(
            ui,
            p.span(0., 127., 0., 0.),
            &mut s.table,
            &data.rows,
            &cols,
            TableKind::Hash,
        );
        return None;
    }
    let area = p.span(0., 84., 0., 0.);
    if area.height() < 74. || area.width() < 128. {
        return None;
    }
    ui.painter().rect(
        area,
        0,
        Color32::from_gray(252),
        Stroke::new(1.0_f32, widgets::EDGE),
        egui::StrokeKind::Inside,
    );
    if bp_panels::tab(ui, p.at(0., 59., 66., 26.), "Entropy", !s.show_bytes) {
        s.show_bytes = false;
    }
    if bp_panels::tab(ui, p.at(65., 59., 52., 26.), "Bytes", s.show_bytes) {
        s.show_bytes = true;
    }
    let chart = if s.show_bytes {
        let (mut table, mut diagram) = divider(ui, area.shrink(2.), false, &mut s.split_x);
        table.max.x = table.max.x.round();
        diagram.min.x = diagram.min.x.round() - 2.;
        s.bytes_view.region(
            ui,
            table,
            &mut s.frequencies,
            &data.frequencies,
            &BYTE_COLUMNS,
            TableKind::Bytes,
        );
        diagram
    } else {
        let (table, _) = divider(ui, area, true, &mut s.split_y);
        let y = (table.bottom() + 3.).round();
        let table = Rect::from_min_max(area.min + vec2(5., 23.), pos2(area.right() - 5., y - 4.));
        bp_label(ui, p.at(2., 85., 80., 18.), "Regions");
        let chart = Rect::from_min_max(pos2(area.left() + 2., y + 22.), area.max - vec2(2., 2.));
        let mut group_box = table.expand(3.);
        group_box.min.y += 1.;
        for group in [group_box, chart] {
            if group.is_positive() {
                ui.painter().rect(
                    group,
                    2,
                    Color32::from_gray(249),
                    Stroke::new(1.0_f32, Color32::from_gray(226)),
                    egui::StrokeKind::Inside,
                );
                ui.painter().rect_stroke(
                    group.shrink(1.),
                    1,
                    Stroke::new(1.0_f32, Color32::from_gray(245)),
                    egui::StrokeKind::Inside,
                );
            }
        }
        let mut cols = ENTROPY_COLUMNS;
        cols[0].1 = column.unwrap_or(-74.);
        cols[1].1 = column.unwrap_or(-66.);
        s.regions_view.region(
            ui,
            table,
            &mut s.table,
            &data.rows,
            &cols,
            TableKind::Entropy,
        );
        bp_label(
            ui,
            Rect::from_min_size(chart.min - vec2(0., 20.), vec2(120., 19.)),
            "Diagram",
        );
        for i in -2..=2 {
            ui.painter().rect_filled(
                rect(area.center().x + (i * 3) as f32, y, 1., 1.),
                0,
                Color32::from_gray(172),
            );
        }
        bp_check(
            ui,
            Rect::from_min_size(chart.min + vec2(3., 3.), vec2(65., 21.)),
            "Grid",
            &mut s.grid,
        );
        Rect::from_min_max(chart.min + vec2(3., 28.), chart.max - vec2(3., 3.))
    };
    let plot = data.plot(s.show_bytes, s.grid, size);
    let zone = s.table.selected.and_then(|i| data.rows.get(i));
    plot.draw(ui, chart, zone, size)
}
