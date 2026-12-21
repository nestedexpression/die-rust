// QToolButton::TextBesideIcon with a 16px stock icon and four-pixel gap.
// Collapse captions (never the controls) if there is less room at small sizes.
fn tool_boxes(pane: Rect, reserve: f32, widths: [f32; 3]) -> ([Rect; 3], bool) {
    let labels = pane.width() >= reserve + widths.iter().sum::<f32>() + 12.;
    let widths = if labels { widths } else { [24.; 3] };
    let mut x = pane.right() - widths.iter().sum::<f32>() - 12.;
    let boxes = widths.map(|w| {
        let r = widgets::rect(x, pane.top(), w, 23.);
        x += w + 6.;
        r
    });
    (boxes, labels)
}

pub(super) fn tools_at_right(
    ui: &mut Ui,
    pane: Rect,
    reserve: f32,
    tools: [(&str, &str, f32, bool); 3],
) -> [bool; 3] {
    let (boxes, labels) = tool_boxes(pane, reserve, tools.map(|tool| tool.2));
    std::array::from_fn(|i| {
        let (key, caption, _, enabled) = tools[i];
        widgets::icon_button(
            ui,
            boxes[i],
            key,
            if labels { caption } else { "" },
            enabled,
        )
        .on_hover_text(caption)
        .clicked()
    })
}

pub(super) fn map_toolbar(ui: &mut Ui, pane: Rect, can_dump: bool) -> [bool; 3] {
    tools_at_right(
        ui,
        pane,
        324.,
        [
            ("Refresh", "Reload", 70., true),
            ("Download", "Dump all", 82., can_dump),
            ("Save", "Save", 58., true),
        ],
    )
}

pub(super) fn find_button(ui: &mut Ui, area: Rect, enabled: bool) -> bool {
    widgets::icon_button(ui, area, "Search", "", enabled)
        .on_hover_text("Find")
        .clicked()
}

fn action_icon(ui: &Ui, r: Rect, icon: &str, enabled: bool) {
    let at = r.left_center() + vec2(2., -8.);
    widgets::paint_icon(ui, icon, Rect::from_min_size(at, vec2(16., 16.)), enabled);
}

pub(super) fn menu_action(ui: &mut Ui, icon: &str, name: &str, enabled: bool) -> bool {
    let font = widgets::controls(ui);
    let name = widgets::elide(ui, name, &font, 336.);
    let w = (widgets::text_width(ui, &name, &font) + 32.).max(112.);
    let (bounds, hit) = ui.allocate_exact_size(
        vec2(w, 23.),
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    hit.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, name.as_str()));
    let active = enabled && (hit.hovered() || hit.has_focus());
    let bg = if active {
        widgets::HIGHLIGHT
    } else {
        Color32::WHITE
    };
    if active {
        ui.painter().rect_filled(hit.rect, 0, bg);
    }
    action_icon(ui, bounds, icon, enabled);
    widgets::text(
        ui.painter(),
        bounds.left_center() + vec2(24., 0.),
        Align2::LEFT_CENTER,
        &name,
        font,
        if !enabled {
            widgets::DISABLED
        } else if active {
            Color32::WHITE
        } else {
            widgets::TEXT
        },
        bg,
    );
    if enabled && hit.clicked() {
        ui.close_menu();
        return true;
    }
    false
}

pub(super) fn submenu(ui: &mut Ui, label: &str, icon: &str, body: impl FnOnce(&mut Ui)) {
    // Keep egui's submenu hit testing, hover delay, edge placement and arrow.
    // The em spaces reserve the same icon gutter as the individual actions.
    let hit = ui
        .menu_button(format!("\u{2003}\u{2003}{label}"), |ui| {
            ui.spacing_mut().item_spacing.y = 0.;
            body(ui);
        })
        .response;
    action_icon(ui, hit.rect, icon, true);
}

fn copy_pairs<'a>(
    titles: &'a [(&'a str, f32)],
    record: &'a TableRow,
    values: bool,
) -> impl Iterator<Item = (&'a str, &'a str)> {
    titles
        .iter()
        .zip(&record.cells)
        .filter_map(move |((name, _), v)| {
            let title = if values { v.as_str() } else { *name };
            (!title.is_empty()).then_some((title, v.as_str()))
        })
}

pub(super) fn table_copy_menu(ui: &mut Ui, titles: &[(&str, f32)], record: &TableRow) {
    ui.set_min_width(117.);
    ui.spacing_mut().item_spacing.y = 0.;
    submenu(ui, "Copy", "Copy", |ui| {
        for values in [false, true] {
            if values {
                ui.separator();
            }
            for (name, value) in copy_pairs(titles, record, values) {
                if menu_action(ui, "Copy", name, true) {
                    ui.ctx().copy_text(value.to_owned());
                }
            }
        }
    });
}

/// Mirrors XShortcuts::adjustContextMenu: the column names and the actual
/// nonempty values are two views of the same copy operation. A column name
/// is never itself the payload.
pub(super) fn table_menu(
    ui: &mut Ui,
    titles: &[(&str, f32)],
    record: &TableRow,
    can_dump: bool,
    follow: bool,
) -> (bool, bool) {
    ui.set_min_width(117.);
    ui.spacing_mut().item_spacing.y = 0.;
    let dump = menu_action(ui, "Download", "Dump to file", can_dump);
    table_copy_menu(ui, titles, record);
    let mut open = false;
    if follow {
        submenu(ui, "Follow in", "Follow", |ui| {
            open = menu_action(ui, "Binary", "Hex", record.offset.is_some());
        });
    }
    (dump, open)
}

#[cfg(test)]
mod menu_tests {
    use super::*;
    #[test]
    fn memory_map_toolbars_fit_both_modal_widths_and_collapse() {
        for (width, labels) in [(565., true), (1074., true), (530., false)] {
            let pane = widgets::rect(239., 39., width, 436.);
            let (r, captions) = tool_boxes(pane, 324., [70., 82., 58.]);
            assert_eq!(captions, labels);
            assert!(r[0].left() >= pane.left() + 324.);
            assert_eq!(r[2].right(), pane.right());
            assert!(r.iter().all(|v| v.width() >= 22. && v.height() == 23.));
            assert!(
                r.windows(2)
                    .all(|pair| pair[1].left() - pair[0].right() == 6.)
            );
        }
    }
    #[test]
    fn memory_map_menu_titles_copy_the_value_and_skip_blank_value_rows() {
        let row = TableRow {
            offset: None,
            size: 512,
            cells: vec![
                "".into(),
                "00400000".into(),
                "0200".into(),
                "Header (virtual)".into(),
            ],
        };
        let titles: Vec<_> = copy_pairs(BP_MAP, &row, false).collect();
        let values: Vec<_> = copy_pairs(BP_MAP, &row, true).collect();
        assert_eq!(titles[0], ("Offset", ""));
        assert_eq!(titles[1], ("Address", "00400000"));
        assert_eq!(titles[3], ("Name", "Header (virtual)"));
        assert_eq!(values.len(), 3);
        assert_eq!(values[0], ("00400000", "00400000"));
    }
}
