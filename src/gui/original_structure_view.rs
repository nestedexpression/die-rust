#[derive(Default)]
struct HeaderDialog {
    visible: bool,
    pending: Option<Pending<StructureBook>>,
    book: Option<StructureBook>,
    error: Option<String>,
    started: bool,
    state: StructurePanel,
}
#[derive(Default)]
struct StructurePanel {
    current: Option<Dialog>,
    table: DataGrid,
    split: f32,
    preview: StructurePreview,
    selected: Option<usize>,
    error: Option<String>,
    next: Option<Extent>,
    map: InspectorMap,
    disassembly: Option<u64>,
    section_header: Option<(usize, [String; 10])>,
    debug_header: Option<(usize, [String; 8])>,
    directory_header: Option<(usize, [String; 2])>,
    pe: PePageState,
    section_entropy: Option<Pending<String>>,
    entropy_text: Option<String>,
}
#[derive(Default)]
struct StructurePreview {
    strings: bool,
    search: strings::Strings,
    page: Option<HexBytes>,
    active: Option<Extent>,
    focus: Option<Extent>,
    jump: bool,
    error: Option<String>,
}
fn primary_structure(family: &str, wide: bool) -> Dialog {
    match family {
        "PE" => Dialog::Metadata("IMAGE_FILE_HEADER"),
        "ELF" => Dialog::Metadata("Elf_Ehdr"),
        "MACH" => Dialog::Metadata(if wide {
            "mach_header_64"
        } else {
            "mach_header"
        }),
        "MSDOS" => Dialog::Metadata("DOS_HEADER"),
        "NE" | "LE" | "LX" => Dialog::Metadata("IMAGE_DOS_HEADER"),
        "DEX" => Dialog::Metadata("Header"),
        _ => Dialog::Tab(Tab::Hex),
    }
}
fn canonical_structure(dialog: Dialog, r: &Report) -> Dialog {
    match dialog {
        Dialog::Metadata(
            "PE" | "ELF" | "MSDOS" | "MACH" | "DEX" | "Binary" | "NE" | "LE" | "LX",
        ) => primary_structure(
            r.value["format"]["format"].as_str().unwrap_or("Binary"),
            r.value["format"]["bitness"] == 64,
        ),
        Dialog::Metadata("IMAGE_DATA_DIRECTORY_ENTRIES") => {
            Dialog::Metadata("IMAGE_DIRECTORY_ENTRIES")
        }
        _ => dialog,
    }
}
/// Qt-style, icon-bearing read-only actions shared by the structure
/// viewers. Keep the whole row clickable (including the icon gutter).
fn structure_menu_item(ui: &mut Ui, icon: &str, caption: &str, enabled: bool) -> egui::Response {
    let font = widgets::controls(ui);
    let enabled = enabled && ui.is_enabled();
    let w = (widgets::text_width(ui, caption, &font) + 51.).clamp(120., 460.);
    let (row, response) = ui.allocate_exact_size(
        vec2(w, 23.),
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let hot = enabled && (response.hovered() || response.has_focus());
    let fill = if hot {
        widgets::HIGHLIGHT
    } else {
        Color32::WHITE
    };
    let ink = if !enabled {
        widgets::DISABLED
    } else if hot {
        Color32::WHITE
    } else {
        widgets::TEXT
    };
    ui.painter().rect_filled(row, 0, fill);
    widgets::paint_icon(
        ui,
        icon,
        widgets::rect(row.left() + 5., row.center().y - 8., 16., 16.),
        enabled,
    );
    let name = widgets::elide(ui, caption, &font, (w - 32.).max(0.));
    widgets::text(
        &ui.painter().with_clip_rect(row.intersect(ui.clip_rect())),
        row.left_center() + vec2(28., 0.),
        Align2::LEFT_CENTER,
        &name,
        font,
        ink,
        fill,
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, caption));
    response
}

impl OriginalDialogs {
    fn forward_section_header(&mut self) {
        if let Some((at, fields)) = self.headers.state.section_header.take() {
            self.imports.aux.open_section(at, fields);
        }
        if let Some((at, fields)) = self.headers.state.debug_header.take() {
            self.imports.aux.open_debug(at, fields);
        }
        if let Some((at, fields)) = self.headers.state.directory_header.take() {
            self.imports.aux.open_directory(at, fields);
        }
    }
}

impl HeaderDialog {
    fn take_disassembly(&mut self) -> Option<u64> {
        self.state.disassembly.take()
    }
    fn prepare(&mut self, ctx: &egui::Context, r: &Report, dialog: Dialog) {
        let family = r.value["format"]["format"].as_str().unwrap_or("Binary");
        if !self.started
            && (matches!(
                family,
                "ELF" | "MACH" | "PE" | "MSDOS" | "DEX" | "NE" | "LE" | "LX"
            ) || dialog == Dialog::MemoryMap)
        {
            self.started = true;
            if matches!(
                family,
                "ELF" | "MACH" | "PE" | "MSDOS" | "DEX" | "NE" | "LE" | "LX"
            ) {
                let kind = family.to_owned();
                match Pending::start(ctx, r, move |bytes| StructureBook::parse(bytes, &kind)) {
                    Ok(p) => self.pending = Some(p),
                    Err(e) => self.error = Some(e),
                }
            } else {
                let mut book = StructureBook::default();
                book.region(
                    "Data",
                    Some(Extent {
                        at: 0,
                        len: r.stamp.len as usize,
                    }),
                    Some(0),
                    0,
                );
                self.book = Some(book);
            }
        }
        if let Some(done) = self.pending.as_ref().and_then(|p| p.poll(ctx)) {
            self.pending = None;
            match done {
                Ok(book) => self.book = Some(book),
                Err(e) => self.error = Some(e),
            }
            ctx.request_repaint();
        }
    }
    fn handles(&self, dialog: Dialog) -> bool {
        matches!(
            dialog,
            Dialog::MemoryMap
                | Dialog::Structure(_)
                | Dialog::Metadata(
                    "Tools"
                        | "IMAGE_DOS_HEADER"
                        | "DOS_HEADER"
                        | "DOS stub"
                        | "IMAGE_NT_HEADERS"
                        | "IMAGE_FILE_HEADER"
                        | "IMAGE_OPTIONAL_HEADER"
                        | "IMAGE_DIRECTORY_ENTRIES"
                        | "Elf_Ehdr"
                        | "Programs"
                        | "Commands"
                        | "Segments"
                        | "Header"
                        | "Map items"
                        | "mach_header"
                        | "mach_header_64"
                        | "Section headers"
                )
        ) || self.book.as_ref().is_some_and(|b| b.find(dialog).is_some())
            || (self.pending.is_some()
                && matches!(
                    dialog,
                    Dialog::Tab(Tab::Sections | Tab::Imports)
                        | Dialog::Metadata(
                            "Export" | "Overlay" | "Resources" | "TLS" | ".NET" | "Debug"
                        )
                ))
    }
    fn draw(
        &mut self,
        ui: &mut Ui,
        r: &Report,
        dialog: Dialog,
        icons: &Icons,
        colons: bool,
    ) -> Option<Action> {
        if self.pending.is_some() {
            ui.spinner();
            ui.label("Reading structures...");
            return None;
        }
        if let Some(msg) = self.error.as_deref() {
            ui.colored_label(Color32::DARK_RED, msg);
            return None;
        }
        let book = self.book.as_ref()?;
        if self.state.current != Some(dialog) {
            self.state = StructurePanel {
                current: Some(dialog),
                ..Default::default()
            };
        }
        let state = &mut self.state;
        show_error(ui, &mut state.error);
        if book.limited {
            ui.label("Table incomplete: unsupported or truncated records, or inspector row limit reached.");
        }
        if dialog == Dialog::MemoryMap {
            return state.memory_map(ui, r, book, icons, colons);
        }
        let Some(page) = book.find(dialog) else {
            ui.label("The selected structure is not present in this file.");
            return None;
        };
        ui.push_id(format!("structure-{dialog:?}"), |ui| {
            state.page(ui, r, page, book, icons, colons)
        })
        .inner
    }
}
impl StructurePage {
    fn text(&self, grid: &DataGrid) -> String {
        if self.mode == StructureMode::Fields {
            let mut out = String::from("Name\tOffset\tType\tValue\t\t\r\n");
            for f in &self.fields {
                out.push_str(&format!(
                    "{}\t{:04x}\t{}\t{}\t{}\t{}\r\n",
                    f.name,
                    f.offset - self.span.at,
                    f.ty,
                    f.value,
                    f.meaning,
                    f.note
                ));
            }
            return out;
        }
        if self.mode == StructureMode::Table && grid.filters.len() == self.columns.len() {
            return grid.export(&self.columns, &self.rows);
        }
        let mut out = self
            .columns
            .iter()
            .map(|(n, _)| *n)
            .collect::<Vec<_>>()
            .join("\t");
        out.push_str("\r\n");
        for row in &self.rows {
            out.push_str(&row.cells.join("\t"));
            out.push_str("\r\n");
        }
        out
    }
    fn split_height(&self) -> f32 {
        match (self.title.as_str(), self.mode) {
            ("DOS_HEADER", _) => 101.,
            ("IMAGE_DOS_HEADER" | "IMAGE_DIRECTORY_ENTRIES", _) => 166.,
            ("Header", _) => 112.,
            ("mach_header" | "mach_header_64" | "Segments", _) => 98.,
            ("Commands", _) => 153.,
            ("DOS stub", _) => 124.,
            ("Sections", _) if self.columns.len() == 11 => 159.,
            ("Elf_Ehdr" | "Programs" | "Sections", _) => 144.,
            (_, StructureMode::Table) => 160.,
            _ => 128.,
        }
    }
}
fn checked_dump(report: &Report, ranges: &[Extent], multi: bool) -> Result<(), String> {
    use std::io::{Seek, SeekFrom};
    let ext = if multi { "zip" } else { "bin" };
    let mut total = 0usize;
    for s in ranges {
        if s.len == 0 || Extent::new(s.at, s.len, report.stamp.len as usize).is_none() {
            return Err("The selected range is outside the file.".into());
        }
        total = total.checked_add(s.len).ok_or("Selection size overflow.")?;
    }
    if total == 0 || total as u64 > report.flags.max_bytes {
        return Err("Selection exceeds the configured file limit.".into());
    }
    let Some(path) = rfd::FileDialog::new()
        .set_title(if multi { "Dump all" } else { "Dump" })
        .add_filter(if multi { "ZIP file" } else { "Binary file" }, &[ext])
        .set_file_name(format!("{}.dump.{ext}", report.title()))
        .save_file()
    else {
        return Ok(());
    };
    if !path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
    {
        return Err(format!("Choose a new .{ext} file."));
    }
    let mut input = report.stamp.checked_file(&report.path)?;
    let parent = path.parent().ok_or("Choose a destination directory.")?;
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    let mut write = |span: Extent, out: &mut dyn Write| -> Result<(), String> {
        input
            .seek(SeekFrom::Start(span.at as u64))
            .map_err(|e| e.to_string())?;
        let n = std::io::copy(
            &mut std::io::Read::by_ref(&mut input).take(span.len as u64),
            out,
        )
        .map_err(|e| e.to_string())?;
        if n != span.len as u64 {
            return Err("File changed during the read.".into());
        }
        Ok(())
    };
    if multi {
        let mut zip = zip::ZipWriter::new(temp.as_file_mut());
        for (i, &span) in ranges.iter().enumerate() {
            zip.start_file(
                format!("region-{i:04}-{:08x}.bin", span.at),
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            )
            .map_err(|e| e.to_string())?;
            write(span, &mut zip)?;
        }
        zip.finish().map_err(|e| e.to_string())?;
    } else {
        write(ranges[0], temp.as_file_mut())?;
    }
    if model::Stamp::from_path(&report.path)? != report.stamp {
        return Err("File changed. Rescan before exporting.".into());
    }
    temp.persist_noclobber(path)
        .map_err(|e| e.error.to_string())?;
    Ok(())
}
fn inspect_text(ui: &Ui, r: Rect, text: &str, align: Align2, bg: Color32, fg: Color32) {
    let at = if align == Align2::CENTER_CENTER {
        r.center()
    } else if align == Align2::RIGHT_CENTER {
        r.right_center() - vec2(4., 0.)
    } else {
        r.left_center() + vec2(3., 0.)
    };
    widgets::text(
        &ui.painter().with_clip_rect(r.intersect(ui.clip_rect())),
        at,
        align,
        text,
        FontId::monospace(13.),
        fg,
        bg,
    );
}
fn inspect_cell(ui: &Ui, r: Rect, text: &str, align: Align2, bg: Color32, fg: Color32) {
    let paint = ui.painter();
    paint.rect_filled(r, 0, bg);
    paint.hline(
        r.x_range(),
        r.bottom() - 0.5,
        Stroke::new(1.0_f32, Color32::from_gray(200)),
    );
    paint.vline(
        r.right() - 0.5,
        r.y_range(),
        Stroke::new(1.0_f32, Color32::from_gray(200)),
    );
    inspect_text(ui, r, text, align, bg, fg);
}
#[derive(Copy, Clone)]
enum SectionOp {
    Header,
    Hex,
    Disasm,
    Entropy,
    Dump,
}

/// Read-only section actions follow source-model indexes, not the current
/// position of an item after sorting/filtering. Header records live in the
/// section table, not at PointerToRawData.
fn section_descriptor(
    base: usize,
    index: usize,
    total: usize,
    row: &TableRow,
) -> Option<(usize, [String; 10])> {
    let at = base.checked_add(index.checked_mul(40)?)?;
    Extent::new(at, 40, total)?;
    let fields = row.cells.get(1..11)?.to_vec().try_into().ok()?;
    Some((at, fields))
}
include!("original_structure_grid.rs");
include!("original_structure_records.rs");
impl StructurePanel {
    fn section_control(
        &mut self,
        ui: &mut Ui,
        top: Rect,
        r: &Report,
        page: &StructurePage,
        book: &StructureBook,
    ) -> Option<Action> {
        let total = r.stamp.len as usize;
        let command = section_browser(ui, top, &mut self.table, page, &mut self.pe);
        if let Some(done) = self
            .section_entropy
            .as_ref()
            .and_then(|pending| pending.poll(ui.ctx()))
        {
            self.section_entropy = None;
            match done {
                Ok(text) => self.entropy_text = Some(text),
                Err(error) => self.error = Some(error),
            }
        }
        if self.section_entropy.is_some() || self.entropy_text.is_some() {
            let mut open = true;
            egui::Window::new("Entropy")
                .collapsible(false)
                .resizable(false)
                .open(&mut open)
                .show(ui.ctx(), |ui| {
                    if let Some(value) = &self.entropy_text {
                        ui.monospace(value);
                    } else {
                        ui.spinner();
                    }
                });
            if !open {
                self.section_entropy = None;
                self.entropy_text = None;
            }
        }
        let (index, cmd) = command?;
        let row = page.rows.get(index)?;
        if matches!(cmd, SectionOp::Header) {
            if page.mode == StructureMode::Directories {
                self.directory_header = directory_descriptor(page, index, total);
                if self.directory_header.is_none() {
                    self.error =
                        Some("The directory header is outside the optional header.".into());
                }
                return None;
            }
            if page.route == Dialog::Metadata("Debug") {
                self.debug_header = debug_descriptor(page, index, total);
                if self.debug_header.is_none() {
                    self.error = Some("The debug header is outside the file.".into());
                }
                return None;
            }
            self.section_header = book
                .find(Dialog::Metadata("IMAGE_OPTIONAL_HEADER"))
                .and_then(|p| p.span.at.checked_add(p.span.len))
                .and_then(|at| section_descriptor(at, index, total, row));
            if self.section_header.is_none() {
                self.error = Some("The section header is outside the file.".into());
            }
            return None;
        }
        let span = Extent::new(row.offset?, row.size, total).filter(|s| s.len > 0)?;
        match cmd {
            SectionOp::Header => {}
            SectionOp::Hex => return self.jump(span),
            SectionOp::Disasm => self.disassembly = Some(span.at as u64),
            SectionOp::Entropy => {
                self.entropy_text = None;
                match Pending::start(ui.ctx(), r, move |bytes| {
                    let data = bytes
                        .get(span.at..span.at + span.len)
                        .ok_or("Section is outside the file.")?;
                    Ok(format!(
                        "Offset: {:08x}\nSize: {:08x}\nEntropy: {:.5}",
                        span.at,
                        span.len,
                        analysis::entropy(data)
                    ))
                }) {
                    Ok(task) => self.section_entropy = Some(task),
                    Err(e) => self.error = Some(e),
                }
            }
            SectionOp::Dump => {
                if let Err(e) = checked_dump(r, &[span], false) {
                    self.error = Some(e);
                }
            }
        }
        None
    }
}

impl StructurePanel {
    fn jump(&mut self, span: Extent) -> Option<Action> {
        self.next = Some(span);
        Some(Action::OpenHex(span.at as u64))
    }
    fn page(
        &mut self,
        ui: &mut Ui,
        r: &Report,
        page: &StructurePage,
        book: &StructureBook,
        icons: &Icons,
        colons: bool,
    ) -> Option<Action> {
        let mut action = None;
        let family = r.value["format"]["format"].as_str().unwrap_or("");
        if family == "PE"
            && matches!(
                page.route,
                Dialog::Tab(Tab::Sections)
                    | Dialog::Metadata("Section headers" | "Debug" | "IMAGE_DIRECTORY_ENTRIES")
            )
        {
            return self.pe_records(ui, r, page, book, icons);
        }
        if page.mode == StructureMode::Tools {
            for (key, label) in [("DOS stub", "Dos stub"), ("Overlay", "Overlay")] {
                let span = book.find(Dialog::Metadata(key)).map(|p| p.span);
                ui.add_space(6.);
                let (frame, _) = ui
                    .allocate_exact_size(vec2(ui.available_width().min(260.), 49.), Sense::hover());
                let content = widgets::group(ui, frame, label);
                widgets::inside(ui, content, "format-tools", |ui| {
                    ui.horizontal(|ui| {
                        for caption in ["Add", "Remove"] {
                            let (r, _) = ui.allocate_exact_size(vec2(80., 23.), Sense::hover());
                            icons.button(ui, r, "", caption, false).on_hover_text(
                                "File modification is not available in the read-only inspector.",
                            );
                        }
                        if tool(ui, icons, "", "Dump", 80., span.is_some())
                            && let Some(data) = span
                            && let Err(e) = checked_dump(r, &[data], false)
                        {
                            self.error = Some(e);
                        }
                    })
                });
            }
            return None;
        }
        if matches!(family, "PE" | "ELF")
            && page.mode != StructureMode::Raw
            && page.title != "Notes"
            && !page.title.starts_with("Notes[")
        {
            ui.horizontal(|ui| {
                ui.set_height(23.);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if page.mode == StructureMode::Stub {
                        if tool(ui, icons, "", "Dump", 80., page.span.len > 0)
                            && let Err(e) = checked_dump(r, &[page.span], false)
                        {
                            self.error = Some(e);
                        }
                    } else {
                        if tool(ui, icons, "", "Save", 80., true)
                            && let Err(e) =
                                save_new(r, &page.title, "txt", page.text(&self.table).as_bytes())
                        {
                            self.error = Some(e);
                        }
                    }
                });
            });
            ui.add_space(1.);
        }
        let area = ui.available_rect_before_wrap();
        if area.height() < 50. || area.width() < 80. {
            return None;
        }
        let mut lower = area;
        let mut preview = page.span;
        if page.mode != StructureMode::Raw {
            if self.split == 0. {
                self.split = ((page.split_height() + 3.) / area.height()).clamp(0.20, 0.70);
            }
            let (top, bottom) = divider(ui, area, true, &mut self.split);
            lower = bottom;
            match page.mode {
                StructureMode::Fields => action = self.fields(ui, top, page),
                StructureMode::Stub => action = self.stub(ui, top, page.span, r),
                StructureMode::Table => {
                    action = structure_grid(
                        ui,
                        top,
                        "structure-list",
                        &mut self.table,
                        &page.columns,
                        &page.rows,
                    );
                    if let Some(span) = self
                        .table
                        .selected
                        .and_then(|i| page.rows.get(i))
                        .and_then(Extent::of)
                    {
                        if page.title == "Sections" && family == "ELF" {
                            if self.selected != self.table.selected {
                                self.preview.select(span);
                            }
                            self.selected = self.table.selected;
                        } else {
                            preview = span;
                        }
                        if action.is_some() {
                            self.next = Some(span);
                        }
                    }
                }
                _ => {}
            }
        }
        let base = book.address(preview.at);
        let hit = self
            .preview
            .draw(ui, lower, r, preview, base, icons, colons, true);
        if let Some(Action::OpenHex(n)) = &hit {
            self.next = Some(Extent {
                at: *n as usize,
                len: self.preview.search.follow_len(*n).unwrap_or(1) as usize,
            });
        }
        ui.advance_cursor_after_rect(area);
        hit.or(action)
    }

    fn fields(&mut self, ui: &mut Ui, area: Rect, page: &StructurePage) -> Option<Action> {
        let mut action = None;
        let (name_w, ty_w) = match page.title.as_str() {
            "IMAGE_FILE_HEADER" => (167., 47.),
            "IMAGE_OPTIONAL_HEADER" => (223., 47.),
            "IMAGE_NT_HEADERS" => (79., 47.),
            "Elf_Ehdr" => (111., 111.),
            "Header" => (127., 79.),
            "mach_header" | "mach_header_64" => (87., 55.),
            "TLS" | ".NET" => (232., 64.),
            _ => (87., 39.),
        };
        body(ui, area, "structure-fields", |ui| {
            let cols = [
                name_w,
                52.,
                ty_w,
                132.,
                220.,
                (area.width() - name_w - ty_w - 404.).max(0.),
            ];
            let (head, _) = ui.allocate_exact_size(vec2(ui.available_width(), 20.), Sense::hover());
            let mut x = head.left();
            for (col, w) in ["Name", "Offset", "Type", "Value", "", ""]
                .into_iter()
                .zip(cols)
            {
                inspect_cell(
                    ui,
                    Rect::from_min_size(pos2(x, head.top()), vec2(w, 20.)),
                    col,
                    Align2::CENTER_CENTER,
                    Color32::from_gray(245),
                    widgets::TEXT,
                );
                x += w;
            }
            ScrollArea::vertical()
                .id_salt("fields")
                .auto_shrink([false, false])
                .show_rows(ui, 19., page.fields.len(), |ui, range| {
                    for i in range {
                        let f = &page.fields[i];
                        let (r, resp) =
                            ui.allocate_exact_size(vec2(ui.available_width(), 19.), Sense::click());
                        let marked = self.selected == Some(i);
                        let bg = if marked {
                            widgets::HIGHLIGHT
                        } else if resp.hovered() {
                            Color32::from_rgb(225, 240, 255)
                        } else {
                            Color32::WHITE
                        };
                        let fg = if marked {
                            Color32::WHITE
                        } else {
                            widgets::TEXT
                        };
                        let mut x = r.left();
                        let delta = format!("{:04x}", f.offset - page.span.at);
                        for (index, (s, w)) in [
                            f.name.as_str(),
                            delta.as_str(),
                            f.ty.as_str(),
                            f.value.as_str(),
                            f.meaning.as_str(),
                            f.note.as_str(),
                        ]
                        .into_iter()
                        .zip(cols)
                        .enumerate()
                        {
                            let cell = Rect::from_min_size(pos2(x, r.top()), vec2(w, 19.));
                            x += w;
                            match index {
                                3 => {
                                    let rect = cell.shrink(0.5);
                                    ui.painter().rect(
                                        rect,
                                        2,
                                        Color32::WHITE,
                                        Stroke::new(1.0_f32, Color32::from_gray(170)),
                                        egui::StrokeKind::Inside,
                                    );
                                    inspect_text(
                                        ui,
                                        rect,
                                        s,
                                        Align2::CENTER_CENTER,
                                        Color32::WHITE,
                                        widgets::TEXT,
                                    );
                                }
                                4 if f.target.is_some() || !s.is_empty() => {
                                    let shade = Color32::from_gray(243);
                                    ui.painter().rect(
                                        cell.shrink(0.5),
                                        1,
                                        shade,
                                        Stroke::new(1.0_f32, Color32::from_gray(171)),
                                        egui::StrokeKind::Inside,
                                    );
                                    if f.target.is_some() {
                                        inspect_text(
                                            ui,
                                            cell,
                                            "Hex",
                                            Align2::CENTER_CENTER,
                                            shade,
                                            widgets::TEXT,
                                        );
                                    } else {
                                        inspect_text(
                                            ui,
                                            cell,
                                            s,
                                            Align2::LEFT_CENTER,
                                            shade,
                                            widgets::TEXT,
                                        );
                                        let mid = cell.right_center() - vec2(10., 0.);
                                        ui.painter().add(egui::Shape::convex_polygon(
                                            vec![
                                                mid + vec2(-4., -2.),
                                                mid + vec2(4., -2.),
                                                mid + vec2(0., 2.),
                                            ],
                                            Color32::DARK_GRAY,
                                            Stroke::NONE,
                                        ));
                                    }
                                }
                                _ => inspect_cell(
                                    ui,
                                    cell,
                                    s,
                                    if index == 1 {
                                        Align2::RIGHT_CENTER
                                    } else {
                                        Align2::LEFT_CENTER
                                    },
                                    bg,
                                    fg,
                                ),
                            }
                        }
                        let span = Extent {
                            at: f.offset,
                            len: f.size,
                        };
                        if resp.clicked() {
                            self.selected = Some(i);
                            self.preview.select(span);
                            if let Some(at) = f.target
                                && resp.interact_pointer_pos().is_some_and(|p| {
                                    let col = p.x - r.left() - name_w - ty_w - 184.;
                                    (0.0..220.).contains(&col)
                                })
                            {
                                action = self.jump(Extent { at, len: 1 });
                            }
                        }
                        if resp.double_clicked() {
                            action = self.jump(span);
                        }
                        resp.context_menu(|ui| {
                            if structure_menu_item(ui, "Copy", "Copy value", true).clicked() {
                                ui.ctx().copy_text(f.value.clone());
                                ui.close_menu();
                            }
                            if structure_menu_item(ui, "Copy", "Copy file offset", true).clicked() {
                                ui.ctx().copy_text(format!("{:08x}", f.offset));
                                ui.close_menu();
                            }
                            if structure_menu_item(ui, "Binary", "Hex", true).clicked() {
                                action = self.jump(span);
                                ui.close_menu();
                            }
                        });
                    }
                });
        });
        action
    }

    fn stub(&mut self, ui: &mut Ui, area: Rect, span: Extent, r: &Report) -> Option<Action> {
        let mut action = None;
        body(ui, area, "stub-list", |ui| {
            row(
                ui,
                &[
                    ("", 20.),
                    ("Address", 91.),
                    ("Bytes", 100.),
                    ("Opcode", 400.),
                ],
                true,
                false,
            );
            ScrollArea::vertical().show_rows(ui, 16., span.len, |ui, range| {
                let at = span.at + range.start;
                if !self.preview.buffer(r, at, range.len()) {
                    return;
                }
                for i in range {
                    let Some(&v) = self
                        .preview
                        .page
                        .as_ref()
                        .and_then(|p| p.get((span.at + i) as u64, 1))
                        .and_then(|s| s.first())
                    else {
                        continue;
                    };
                    let (line, resp) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 16.), Sense::click());
                    for (x, w, t) in [
                        (20., 91., format!("{:04x}:{:04x}", i >> 16, i & 65535)),
                        (120., 92., format!("{v:02x}")),
                        (220., 240., format!("db {v:02x}")),
                    ] {
                        inspect_text(
                            ui,
                            Rect::from_min_size(line.min + vec2(x, 0.), vec2(w, 16.)),
                            &t,
                            Align2::LEFT_CENTER,
                            Color32::WHITE,
                            Color32::from_rgb(0, 55, 179),
                        );
                    }
                    let part = Extent {
                        at: span.at + i,
                        len: 1,
                    };
                    if resp.clicked() {
                        self.preview.select(part);
                    }
                    if resp.double_clicked() {
                        action = self.jump(part);
                    }
                }
            });
        });
        action
    }
}

include!("original_structure_preview.rs");
