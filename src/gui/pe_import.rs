//! Native PE inspector, Import and its child Info. As in PEWidget the
//! descriptor and thunk tables have independent proxies; all actions use
//! original model indexes, never the transient position in a sorted view.
use super::{
    pe_import_aux::ImportAux,
    pe_import_model::{FUNCTION_HEADERS, INFO_HEADERS, Imports, LIBRARY_HEADERS},
    *,
};
use crate::app::strings::surface::{edit as filter_edit, scrollbar, table_header};
use egui::{CursorIcon, Pos2, StrokeKind};
use std::io::BufWriter;
use widgets::{HIGHLIGHT, TEXT, WINDOW, inside, rect, text};

const BAR: f32 = 14.;
const WHITE: Color32 = Color32::WHITE;
const GRID: Color32 = Color32::from_gray(200);
const EDGE: Color32 = Color32::from_gray(185);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Libraries,
    Functions,
    Info,
}
impl Kind {
    fn labels(self) -> &'static [&'static str] {
        match self {
            Self::Libraries => &LIBRARY_HEADERS,
            Self::Functions => &FUNCTION_HEADERS,
            Self::Info => &INFO_HEADERS,
        }
    }
    fn id(self) -> &'static str {
        match self {
            Self::Libraries => "ImportLibraries",
            Self::Functions => "ImportFunctions",
            Self::Info => "Import_Info",
        }
    }
    fn widths(self) -> &'static [f32] {
        match self {
            Self::Libraries => &[120., 153., 120., 121., 120., 120., 120., 120.],
            Self::Functions => &[120.; 5],
            Self::Info => &[100.; 4],
        }
    }
    fn row_height(self) -> f32 {
        if self == Self::Info { 15. } else { 19. }
    }
    fn header_height(self) -> f32 {
        if self == Self::Info { 19. } else { 48. }
    }
    fn is_numeric(self, col: usize) -> bool {
        self != Self::Info && col + 1 < self.labels().len()
    }
}

/// One compact table stores coordinates into the backing model. Text is
/// requested only for visible rows or an explicit sort, filter or export.
#[derive(Clone, Copy)]
struct Source<'a> {
    model: &'a Imports,
    kind: Kind,
    dll: Option<usize>,
}
impl<'a> Source<'a> {
    fn library(self) -> Option<&'a pe_import_model::Library> {
        self.model.libraries.get(self.dll?)
    }
    fn len(self) -> usize {
        if self.kind == Kind::Functions {
            self.library().map_or(0, |dll| dll.functions.len())
        } else {
            self.model.libraries.len()
        }
    }
    fn row(self, index: usize) -> Option<Vec<String>> {
        match self.kind {
            Kind::Libraries => Some(self.model.libraries.get(index)?.cells().into()),
            Kind::Functions => Some(
                self.library()?
                    .functions
                    .get(index)?
                    .cells(self.model.wide)
                    .into(),
            ),
            Kind::Info => Some(self.model.libraries.get(index)?.info_cells().into()),
        }
    }
}
#[derive(Default)]
struct Grid {
    order: Vec<usize>,
    selected: Option<usize>,
    column: usize,
    sorted: Option<(usize, bool)>,
    filters: Vec<String>,
    due: Option<Instant>,
    widths: Vec<f32>,
    top: usize,
    left: usize,
    drag: Option<(bool, f32)>,
    revision: usize,
}
impl Grid {
    fn initialize(&mut self, source: Source<'_>) {
        *self = Self {
            order: (0..source.len()).collect(),
            selected: (source.kind != Kind::Info && source.len() != 0).then_some(0),
            filters: vec![String::new(); source.kind.labels().len()],
            widths: source.kind.widths().to_vec(),
            revision: self.revision.wrapping_add(1),
            ..Default::default()
        };
    }
    fn rebuild(&mut self, source: Source<'_>) {
        let terms: Vec<_> = self
            .filters
            .iter()
            .enumerate()
            .filter(|(_, term)| !term.is_empty())
            .map(|(i, term)| (i, term.to_lowercase()))
            .collect();
        self.order.clear();
        self.order.extend((0..source.len()).filter(|&i| {
            terms.is_empty()
                || source.row(i).is_some_and(|row| {
                    terms
                        .iter()
                        .all(|(col, term)| row[*col].to_lowercase().contains(term))
                })
        }));
        if let Some((col, descending)) = self.sorted {
            if col == 0 {
                if descending {
                    self.order.reverse();
                }
            } else {
                // All descriptor fields are valueToHex strings. Qt compares
                // these as text; only the # column carries numeric DisplayRole.
                let key = |i: usize| {
                    source
                        .row(i)
                        .map(|mut row| row.swap_remove(col))
                        .unwrap_or_default()
                };
                if descending {
                    self.order
                        .sort_by_cached_key(|&i| std::cmp::Reverse(key(i)));
                } else {
                    self.order.sort_by_cached_key(|&i| key(i));
                }
            }
        }
        if self
            .selected
            .is_none_or(|selected| !self.order.contains(&selected))
        {
            self.selected = self.order.first().copied();
        }
        self.due = None;
        self.top = 0;
        self.revision = self.revision.wrapping_add(1);
    }
    fn save(&self, source: Source<'_>, r: &Report) -> Result<(), String> {
        if let Some(file) = choose_new(r, source.kind.id(), "txt")? {
            let mut out = BufWriter::new(file);
            self.export(source, &mut out)
                .and_then(|_| out.flush())
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    fn export(&self, source: Source<'_>, out: &mut impl Write) -> std::io::Result<()> {
        if source.kind != Kind::Info {
            out.write_all(source.kind.labels().join("\t").as_bytes())?;
            out.write_all(b"\r\n")?;
        }
        for &idx in &self.order {
            if let Some(cells) = source.row(idx) {
                out.write_all(cells.join("\t").as_bytes())?;
                out.write_all(b"\r\n")?;
            }
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct ImportPanel {
    data: Option<Imports>,
    load: Option<Pending<Imports>>,
    started: bool,
    libs: Grid,
    funcs: Grid,
    info: Grid,
    library: Option<usize>,
    split: Option<f32>,
    menu: Option<RowMenu>,
    error: Option<String>,
    pub(super) aux: ImportAux,
}

impl ImportPanel {
    pub(super) fn dismiss(&mut self) -> bool {
        if self.aux.is_open() {
            return self.aux.dismiss();
        }
        self.menu.take().is_some()
    }
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    pub(super) fn capture(&self) -> (bool, usize) {
        let mut key = self.split.map_or(0, |s| s.to_bits() as usize);
        let mut busy = !self.started || self.load.is_some() || self.aux.is_open();
        for grid in [&self.libs, &self.funcs, &self.info] {
            busy |= grid.due.is_some();
            for item in [
                grid.revision,
                grid.top,
                grid.left,
                grid.selected.map_or(0, |i| i + 1),
                grid.column,
            ] {
                key = key.wrapping_mul(65599).wrapping_add(item);
            }
        }
        (
            busy,
            key.wrapping_mul(65599)
                .wrapping_add(self.menu.as_ref().map_or(0, RowMenu::capture)),
        )
    }
    fn populate(&mut self, data: Imports) {
        let s = Source {
            model: &data,
            kind: Kind::Libraries,
            dll: None,
        };
        self.libs.initialize(s);
        self.info.initialize(Source {
            kind: Kind::Info,
            ..s
        });
        self.library = self.libs.selected;
        self.funcs.initialize(Source {
            kind: Kind::Functions,
            dll: self.library,
            ..s
        });
        self.data = Some(data);
    }
    fn prepare(&mut self, ctx: &egui::Context, report: &Report) {
        if !self.started {
            self.started = true;
            match Pending::start(ctx, report, |bytes| Ok(Imports::parse(bytes))) {
                Ok(task) => self.load = Some(task),
                Err(message) => self.error = Some(message),
            }
        }
        if let Some(result) = self.load.as_ref().and_then(|task| task.poll(ctx)) {
            self.load = None;
            match result {
                Ok(model) => self.populate(model),
                Err(message) => self.error = Some(message),
            }
            ctx.request_repaint();
        }
    }
    fn toolbar(ui: &mut Ui, area: Rect, data: &Imports) {
        for (x, w, name, value) in [
            (0., 150., "Hash 64", format!("{:016x}", data.hash64)),
            (156., 120., "Hash 32", format!("{:08x}", data.hash32)),
        ] {
            let group = rect(area.left() + x, area.top() + 1., w, 46.);
            widgets::border(ui, Rect::from_min_max(group.min + vec2(1., 18.), group.max));
            text(
                ui.painter(),
                group.left_top(),
                Align2::LEFT_TOP,
                name,
                widgets::controls(ui),
                TEXT,
                WINDOW,
            );
            let label = rect(group.left(), group.top(), w, 18.);
            ui.interact(
                label,
                ui.make_persistent_id(("import-directory", name)),
                Sense::hover(),
            )
            .on_hover_text(format!(
                "Import directory\nRVA: {:08x}\nSize: {:08x}",
                data.directory_rva, data.directory_size
            ));
            let field = rect(group.left() + 3., group.top() + 20., w - 6., 23.);
            widgets::field(ui, field, &value, true);
        }
    }
    fn split(ui: &mut Ui, area: Rect, ratio: &mut Option<f32>) -> (Rect, Rect) {
        let available = (area.height() - 4.).max(1.);
        let height = |r: Option<f32>| {
            (available * r.unwrap_or(0.525))
                .round()
                .clamp(0., available)
        };
        let grip = rect(area.left(), area.top() + height(*ratio), area.width(), 4.);
        let resp = ui
            .interact(
                grip,
                ui.make_persistent_id("import-splitter"),
                Sense::click_and_drag(),
            )
            .on_hover_cursor(CursorIcon::ResizeVertical);
        if resp.double_clicked() {
            *ratio = None;
        } else if resp.dragged()
            && let Some(p) = resp.interact_pointer_pos()
        {
            let pos = (p.y - area.top() - 2.).clamp(0., available);
            let min_a = 120.0_f32.min(available * 0.52);
            let min_b = 96.0_f32.min(available * 0.43);
            *ratio = Some(if pos < 24. {
                0.
            } else if pos > available - 24. {
                1.
            } else {
                pos.clamp(min_a, available - min_b) / available
            });
        }
        let y = area.top() + height(*ratio);
        let mut handle = egui::epaint::Mesh::default();
        for i in 0..6 {
            let x = area.center().x.round() - 7. + 3. * i as f32;
            handle.add_colored_rect(rect(x, y + 1., 2., 2.), Color32::from_gray(245));
            handle.add_colored_rect(rect(x, y + 1., 1., 1.), Color32::from_gray(187));
        }
        ui.painter().add(egui::Shape::mesh(handle));
        (
            Rect::from_min_max(area.min, pos2(area.right(), y)),
            Rect::from_min_max(pos2(area.left(), y + 4.), area.max),
        )
    }
    pub(super) fn draw(&mut self, ui: &mut Ui, report: &Report, info: bool) {
        self.prepare(ui.ctx(), report);
        if self.load.is_some() {
            ui.spinner();
            return;
        }
        show_error(ui, &mut self.error);
        let Some(model) = self.data.as_ref() else {
            return;
        };
        if model.limited {
            ui.colored_label(
                Color32::DARK_RED,
                "Import list truncated at the inspection safety limit.",
            );
        }
        let area = ui.available_rect_before_wrap();
        if area.width() < 80. || area.height() < 50. {
            return;
        }
        let s = Source {
            model,
            kind: Kind::Libraries,
            dll: None,
        };
        let blocked = self.menu.is_some();
        let mut command = None;
        inside(ui, area, "pe-import-body", |ui| {
            if blocked {
                ui.disable();
            }
            if info {
                let info_source = Source {
                    kind: Kind::Info,
                    ..s
                };
                for (i, (caption, tip)) in [("+", "Expand all"), ("-", "Collapse all")]
                    .into_iter()
                    .enumerate()
                {
                    let r = rect(area.left() + 30. * i as f32, area.top(), 24., 23.);
                    // Import_Info has only root records, so Qt's expandAll /
                    // collapseAll leave every library visible.
                    if widgets::button(ui, r, caption, true)
                        .on_hover_text(tip)
                        .clicked()
                    {
                        self.info.revision = self.info.revision.wrapping_add(1);
                    }
                }
                if save_button(ui, area, 0.) {
                    self.error = self.info.save(info_source, report).err();
                }
                command = self.info.draw(ui, below(area, 29.), info_source);
            } else {
                let (upper, lower) = Self::split(ui, area, &mut self.split);
                if upper.height() >= 53. {
                    Self::toolbar(ui, upper, model);
                    if save_button(ui, upper, 12.) {
                        self.error = self.libs.save(s, report).err();
                    }
                    command = self.libs.draw(ui, below(upper, 53.), s);
                }
                let dll = self.libs.selected;
                let funcs = Source {
                    kind: Kind::Functions,
                    dll,
                    ..s
                };
                if self.library != dll {
                    self.library = dll;
                    self.funcs.initialize(funcs);
                    ui.ctx().request_repaint();
                }
                if lower.height() >= 29. {
                    if save_button(ui, lower, 0.) {
                        self.error = self.funcs.save(funcs, report).err();
                    }
                    command = command
                        .take()
                        .or(self.funcs.draw(ui, below(lower, 29.), funcs));
                }
            }
        });
        if let Some(menu) = &mut self.menu {
            match menu.draw(ui) {
                MenuResult::Open => {}
                MenuResult::Close => self.menu = None,
                MenuResult::Invoke(cmd) => {
                    command = Some(cmd);
                    self.menu = None;
                }
            }
        }
        match command {
            Some(Command::Header(row)) => self.aux.open_header(model, row),
            Some(Command::Demangle(symbol)) => self.aux.open_demangle(&symbol),
            Some(Command::Menu(menu)) => self.menu = Some(menu),
            None => return,
        }
        ui.ctx().request_repaint();
    }
}

fn save_button(ui: &mut Ui, area: Rect, dy: f32) -> bool {
    widgets::button(
        ui,
        rect(area.right() - 80., area.top() + dy, 80., 23.),
        "Save",
        true,
    )
    .clicked()
}
fn below(mut area: Rect, dy: f32) -> Rect {
    area.min.y += dy;
    area
}

include!("pe_import_grid.rs");
include!("pe_import_menu.rs");
#[cfg(test)]
#[path = "pe_import_tests.rs"]
mod tests;
