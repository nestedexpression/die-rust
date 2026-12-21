// Independent flat-file pages for DialogMultiFormats. Structured PE, ELF
// and Mach-O windows keep their original, format-specific models.
#[path = "binary_pages/data.rs"]
mod bp_data;
#[path = "binary_pages/grid.rs"]
mod bp_grid;
#[path = "binary_pages/info.rs"]
mod bp_info;
#[path = "binary_pages/memory_map.rs"]
mod bp_map;
#[path = "binary_pages/panels.rs"]
mod bp_panels;
#[path = "binary_pages/query.rs"]
mod bp_query;
#[path = "binary_pages/stats.rs"]
mod bp_stats;
const BP_FOUND: [(&str, f32); 7] = [
    ("#", -34.),
    ("Offset", -74.),
    ("Address", -82.),
    ("Region", 74.),
    ("Size", -58.),
    ("Info", 73.),
    ("Value", 329.),
];
#[path = "binary_pages/extractor.rs"]
mod bp_extract;

struct BinaryPages {
    info: bp_info::Info,
    hash: RegionDialog,
    entropy: RegionDialog,
    mapping: DataGrid,
    map_view: bp_map::MapView,
    address: String,
    address_kind: usize,
    show_all: bool,
    jump: u64,
    search: BpTask,
    search_view: bp_grid::View,
    extractor: BpTask,
    query: bp_data::Query,
    last_search: Option<bp_data::Query>,
    search_label: String,
    search_binary: bool,
    search_revision: usize,
    editing: bool,
    query_entries: [String; 3],
    query_focus: bool,
    #[cfg(windows)]
    query_owner: strata_winui::BinaryModalOwner,
    extraction: bp_extract::State,
    error: Option<String>,
    viz: bp_panels::Visualization,
    next: Option<(u64, u64)>,
}
impl Default for BinaryPages {
    fn default() -> Self {
        Self {
            info: Default::default(),
            hash: Default::default(),
            entropy: Default::default(),
            mapping: Default::default(),
            map_view: Default::default(),
            address: "0000".into(),
            address_kind: 0,
            show_all: true,
            jump: 0,
            search: Default::default(),
            search_view: Default::default(),
            extractor: Default::default(),
            query: Default::default(),
            last_search: None,
            search_label: String::new(),
            search_binary: false,
            search_revision: 0,
            editing: false,
            query_entries: [String::new(), String::new(), "0".into()],
            query_focus: false,
            #[cfg(windows)]
            query_owner: Default::default(),
            extraction: Default::default(),
            error: None,
            viz: Default::default(),
            next: None,
        }
    }
}
#[derive(Default)]
struct BpTask {
    table: DataGrid,
    pending: Option<Pending<Vec<TableRow>>>,
    rows: Vec<TableRow>,
    ran: bool,
}
impl BpTask {
    fn start(
        &mut self,
        ui: &Ui,
        r: &Report,
        job: impl FnOnce(&[u8]) -> Result<Vec<TableRow>, String> + Send + 'static,
    ) -> Result<(), String> {
        if self.pending.is_some() {
            return Ok(());
        }
        self.pending = Some(Pending::start(ui.ctx(), r, job)?);
        self.table.reset();
        self.rows.clear();
        self.ran = true;
        Ok(())
    }
    fn poll(&mut self, ui: &Ui, error: &mut Option<String>) {
        if let Some(result) = self.pending.as_ref().and_then(|p| p.poll(ui.ctx())) {
            self.pending = None;
            match result {
                Ok(rows) => {
                    self.rows = rows;
                    // The initial paint may have filtered an empty pending model.
                    self.table.reset();
                    if self.rows.len() >= 50_000 {
                        *error = Some("Showing the first 50,000 matches.".into());
                    }
                }
                Err(e) => *error = Some(e),
            }
        }
    }
}

#[derive(Clone, Copy)]
struct BpRect(Rect);
impl BpRect {
    fn at(self, x: f32, y: f32, w: f32, h: f32) -> Rect {
        let d = (self.0.width() - 565.).max(0.);
        let left = if x >= 480. { x + d } else { x };
        Rect::from_min_size(self.0.min + vec2(left, y), vec2(w, h))
    }
    fn span(self, x: f32, y: f32, right: f32, bottom: f32) -> Rect {
        Rect::from_min_max(self.0.min + vec2(x, y), self.0.max - vec2(right, bottom))
    }
    fn end(self, x: f32, y: f32, w: f32, h: f32) -> Rect {
        Rect::from_min_size(pos2(self.0.right() - x - w, self.0.top() + y), vec2(w, h))
    }
    /// Keep the native button widths (16 px art + 4 px gap + text).
    /// Narrow clients give up selector space first. The remaining free
    /// space separates left- and right-aligned groups, never their hit areas.
    fn toolbar<const N: usize>(
        self,
        y: f32,
        widths: [f32; N],
        flexible: &[usize],
        align_right: usize,
    ) -> [Rect; N] {
        let width = self.0.width().floor().max(1.);
        let gap = 6.0_f32.min((width / (2 * N.max(1)) as f32).floor());
        let room = (width - gap * N.saturating_sub(1) as f32).max(0.);
        let total: f32 = widths.iter().sum();
        let flex: f32 = flexible.iter().map(|&i| widths[i]).sum();
        let fixed = total - flex;
        let reduce_all = room < fixed + 30. * flexible.len() as f32;
        let mut x = 0.0_f32;
        std::array::from_fn(|i| {
            if i == align_right {
                x += (room - total).max(0.);
            }
            let left = x.round();
            x += if reduce_all {
                widths[i] * (room / total.max(1.)).min(1.)
            } else if flexible.contains(&i) {
                widths[i] * ((room - fixed) / flex.max(1.)).clamp(0., 1.)
            } else {
                widths[i]
            };
            let right = x.round();
            x += gap;
            Rect::from_min_size(
                self.0.min + vec2(left, y),
                vec2((right - left).max(0.), 23.),
            )
        })
    }

    fn types(self, ui: &mut Ui, r: &Report) {
        self.type_fields(
            ui,
            r,
            self.at(0., 0., 120., 23.),
            self.at(126., 0., 120., 23.),
        );
    }

    fn type_fields(self, ui: &mut Ui, r: &Report, kind: Rect, mode: Rect) {
        let t = if r.raw_label.is_empty() {
            "Binary"
        } else {
            &r.raw_label
        };
        widgets::combo(ui, kind, "bp-type", t, |ui| {
            let _ = ui.selectable_label(true, t);
        });
        let mapping = if r.value["format"]["format"] == "PE" || matches!(t, "PE32" | "PE64") {
            "Sections"
        } else {
            "Regions"
        };
        widgets::combo(ui, mode, "bp-regions", mapping, |ui| {
            let _ = ui.selectable_label(true, mapping);
        });
    }
}
fn bp_check(ui: &mut Ui, r: Rect, name: &str, target: &mut bool) -> bool {
    let mut response = ui.interact(r, ui.make_persistent_id(("bp-check", name)), Sense::click());
    if response.clicked() {
        *target = !*target;
        response.mark_changed();
    }
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::Checkbox, ui.is_enabled(), *target, name)
    });
    let mark = Rect::from_min_size(r.min + vec2(0., 2.), vec2(14., 14.));
    let edge = if response.hovered() || response.has_focus() {
        widgets::HIGHLIGHT
    } else {
        widgets::EDGE
    };
    ui.painter().rect(
        mark,
        0,
        Color32::WHITE,
        Stroke::new(1.0_f32, edge),
        egui::StrokeKind::Inside,
    );
    if *target {
        ui.painter().add(egui::Shape::line(
            vec![
                mark.min + vec2(3.5, 6.),
                mark.min + vec2(6., 10.),
                mark.min + vec2(10.5, 3.),
            ],
            Stroke::new(1.75_f32, widgets::TEXT),
        ));
    }
    widgets::text(
        ui.painter(),
        mark.left_center() + vec2(19., 0.5),
        Align2::LEFT_CENTER,
        name,
        widgets::controls(ui),
        widgets::TEXT,
        widgets::WINDOW,
    );
    response.changed()
}
fn bp_label(ui: &Ui, r: Rect, name: &str) {
    widgets::text(
        &ui.painter().with_clip_rect(r.intersect(ui.clip_rect())),
        r.left_center(),
        Align2::LEFT_CENTER,
        name,
        widgets::controls(ui),
        widgets::TEXT,
        widgets::WINDOW,
    );
}

impl BinaryPages {
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    pub(super) fn search_capture(&self) -> (bool, usize) {
        let grid = &self.search.table;
        let stage = ((self.search.ran as usize) << 1)
            ^ (self.editing as usize)
            ^ (self.search.rows.len() << 4)
            ^ (grid.selected.map_or(0, |row| row + 1) << 20)
            ^ (grid.order.len() << 8)
            ^ self.search_revision.rotate_left(15);
        (self.search.pending.is_some(), stage)
    }

    pub(super) fn dismiss_modal(&mut self) -> bool {
        let pending = self.editing;
        self.editing = false;
        #[cfg(windows)]
        self.query_owner.reconcile(false);
        pending
    }
    fn follow_len(&self, at: u64) -> Option<u64> {
        self.next.filter(|v| v.0 == at).map(|v| v.1)
    }
    fn draw(
        &mut self,
        ui: &mut Ui,
        dialog: Dialog,
        report: &Report,
        icons: &Icons,
        choice: &mut Option<Dialog>,
    ) -> Option<Action> {
        let pane = BpRect(ui.max_rect());
        self.next = None;
        self.search.poll(ui, &mut self.error);
        self.extractor.poll(ui, &mut self.error);
        let action = match dialog {
            Dialog::Info => {
                self.info.draw(ui, pane, report, icons, &mut self.error);
                None
            }
            Dialog::Tab(Tab::Hashes) => bp_stats::draw(
                &mut self.hash,
                ui,
                pane,
                report,
                icons,
                true,
                &mut self.error,
            ),
            Dialog::Tab(Tab::Entropy) => bp_stats::draw(
                &mut self.entropy,
                ui,
                pane,
                report,
                icons,
                false,
                &mut self.error,
            ),
            Dialog::Tab(Tab::Histogram) => self.viz.draw(ui, pane, report, icons, &mut self.error),
            Dialog::MemoryMap => self.map(ui, pane, report, icons, choice),
            Dialog::Metadata("Search") => self.find(ui, pane, report, icons, choice),
            Dialog::Metadata("Extractor") => self.extract(ui, pane, report, icons),
            _ => None,
        };
        if let Some(Action::OpenHex(at)) = action.as_ref() {
            let row = match dialog {
                Dialog::Metadata("Search") => self
                    .search
                    .rows
                    .iter()
                    .find(|row| row.offset == Some(*at as usize)),
                Dialog::Metadata("Extractor") => self
                    .extractor
                    .rows
                    .iter()
                    .find(|row| row.offset == Some(*at as usize)),
                _ => None,
            };
            self.next = Some((*at, row.map_or(1, |r| r.size as u64)));
        }
        if let Some(error) = self.error.clone() {
            let area = pane.span(0., (pane.0.height() - 26.).max(0.), 0., 0.);
            ui.painter()
                .rect_filled(area, 0, Color32::from_rgb(255, 244, 227));
            widgets::inside(ui, area, "bp-error", |ui| {
                ui.horizontal(|ui| {
                    if ui.button("×").clicked() {
                        self.error = None;
                    }
                    ui.colored_label(Color32::DARK_RED, &error)
                        .on_hover_text(error);
                });
            });
        }
        action
    }

    fn begin_query(&mut self, kind: usize) {
        // DialogSearch is newly constructed for each toolbar command.
        // Cancellation must not replace the committed query or results.
        self.query = bp_data::Query {
            kind,
            ..Default::default()
        };
        self.query_entries = [String::new(), String::new(), "0".into()];
        self.query_focus = true;
        self.editing = true;
    }

    fn search_for(&mut self, ui: &Ui, report: &Report, query: bp_data::Query) -> bool {
        if self.search.pending.is_some() {
            return false;
        }
        let work = query.clone();
        let layout = bp_query::Locations::new(report, self.search_binary);
        let job = move |data: &[u8]| {
            let mut rows = work.run(data)?;
            layout.apply(&mut rows);
            Ok(rows)
        };
        if let Err(message) = self.search.start(ui, report, job) {
            self.error = Some(message);
            return false;
        }
        self.error = None;
        self.search_label = query.label();
        self.last_search = Some(query);
        self.search.table = DataGrid::default();
        self.search_view = Default::default();
        self.search_revision = self.search_revision.wrapping_add(1);
        true
    }

    fn find(
        &mut self,
        ui: &mut Ui,
        p: BpRect,
        r: &Report,
        icons: &Icons,
        choice: &mut Option<Dialog>,
    ) -> Option<Action> {
        let font = widgets::controls(ui);
        let label_room = (widgets::text_width(ui, &self.search_label, &font) + 4.)
            .clamp(45., (p.0.width() - 457.).max(45.));
        // Preserve the full query and readable type selectors in a narrow
        // client by dropping only the Save caption, retaining its tooltip.
        let compact = label_room + 516. > p.0.width();
        let widths = if compact {
            [120., 120., 62., 82., 59., label_room, 25., 69.]
        } else {
            [120., 120., 65., 84., 62., label_room, 58., 69.]
        };
        let row = p.toolbar(0., widths, &[0, 1], 6);
        bp_query::selectors(ui, r, p, row[0], row[1], &mut self.search_binary);
        let idle = self.search.pending.is_none();
        for (i, name) in ["String", "Signature", "Value"].into_iter().enumerate() {
            if icons
                .button(ui, row[i + 2], name, name, idle)
                .on_hover_text(["Search string", "Search signature", "Search value"][i])
                .clicked()
            {
                self.begin_query(i);
            }
        }
        let save = icons
            .button(ui, row[6], "Save", if compact { "" } else { "Save" }, idle)
            .on_hover_text("Save")
            .clicked();
        if icons
            .button(ui, row[7], "Search", "Search", idle)
            .on_hover_text("Search")
            .clicked()
        {
            if let Some(previous) = self.last_search.clone() {
                self.search_for(ui, r, previous);
            } else {
                self.search_label = "Unknown: ".into();
            }
        }
        let area = p.span(0., 29., 0., 0.);
        #[cfg(windows)]
        self.query_owner.reconcile(self.editing);
        if self.editing
            && let Some(find) = bp_query::dialog(
                ui.ctx(),
                &mut self.query,
                &mut self.query_entries,
                icons,
                &mut self.query_focus,
            )
        {
            self.dismiss_modal();
            if find {
                self.search_for(ui, r, self.query.clone());
            }
            ui.ctx().request_repaint();
        }
        if !self.search_label.is_empty() {
            let label_area = Rect::from_min_max(row[5].min, row[6].left_bottom() - vec2(6., 0.));
            bp_label(
                ui,
                label_area,
                &widgets::elide(ui, &self.search_label, &font, label_area.width()),
            );
            ui.interact(
                label_area,
                ui.make_persistent_id("bp-query-summary"),
                Sense::hover(),
            )
            .on_hover_text(&self.search_label);
        }
        let mut labels = BP_FOUND;
        if self.last_search.as_ref().is_some_and(|v| v.kind == 1) {
            labels[6].0 = "Signature";
        }
        if save {
            self.error = save_new(
                r,
                "Values",
                "txt",
                self.search
                    .table
                    .export(&labels, &self.search.rows)
                    .as_bytes(),
            )
            .err();
        }
        if !self.search.ran || self.search.pending.is_some() {
            body(ui, area, "bp-search-empty", |ui| {
                if self.search.pending.is_some() {
                    ui.spinner();
                }
            });
            return None;
        }
        let (action, follow) =
            self.search_view
                .draw(&mut self.search.table, ui, area, &labels, &self.search.rows);
        if let Some(offset) = follow {
            disasm::request_offset(ui.ctx(), r, offset);
            *choice = Some(Dialog::Tab(Tab::Disassembly));
        }
        action
    }
}
#[test]
fn binary_icon_rows_reserve_button_glyphs_without_hit_overlap() {
    for width in [410., 510., 565., 1113.] {
        let p = BpRect(widgets::rect(239., 39., width, 436.));
        let slots = p.toolbar(0., [120., 120., 65., 84., 62., 45., 58., 69.], &[0, 1], 6);
        assert_eq!(slots[0].left(), p.0.left());
        assert_eq!(slots[7].right(), p.0.right());
        assert!(slots.iter().all(|r| r.width() > 0. && r.height() == 23.));
        assert!(slots.windows(2).all(|s| s[0].right() + 6. <= s[1].left()));
        if width >= 510. {
            assert_eq!(slots[6].width(), 58.);
            assert_eq!(slots[7].width(), 69.);
        }
        let info = p.toolbar(0., [120., 170., 78., 90., 70., 58.], &[1], 2);
        let entropy = p.toolbar(30., [80., 180., 58., 105.], &[1], 2);
        for row in [&info[..], &entropy[..]] {
            assert!(row.windows(2).all(|s| s[0].right() < s[1].left()));
            assert_eq!(row.last().unwrap().right(), p.0.right());
        }
    }
}

#[cfg(test)]
#[path = "binary_pages/tests.rs"]
mod bp_tests;
