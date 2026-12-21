// Hex actions never open a target as a program or write back into the input.
// Export uses an explicit destination and exclusive create, as for reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum HexFind {
    #[default]
    String,
    Signature,
    Value,
    Multi,
}
impl HexFind {
    fn title(self) -> &'static str {
        match self {
            Self::String => "Find string",
            Self::Signature => "Find signature",
            Self::Value => "Find value",
            Self::Multi => "Multisearch",
        }
    }
}
#[derive(Clone, Debug)]
struct HexFindSpec {
    kind: HexFind,
    pattern: String,
    width: usize,
    be: bool,
    case: bool,
    wide: bool,
}
impl Default for HexFindSpec {
    fn default() -> Self {
        Self {
            kind: HexFind::String,
            pattern: String::new(),
            width: 4,
            be: false,
            case: true,
            wide: false,
        }
    }
}
#[derive(Default)]
struct HexHits {
    rows: Vec<(u64, u64)>,
    truncated: bool,
}
impl HexHits {
    fn add(&mut self, at: usize, size: usize) -> bool {
        if self.rows.len() >= 4096 {
            self.truncated = true;
            return false;
        }
        self.rows.push((at as u64, size as u64));
        true
    }
}
fn hex_parse(text: &str, hex: bool) -> Option<u64> {
    let s = text.trim().replace(':', "");
    if let Some(raw) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(raw, 16).ok()
    } else if hex {
        u64::from_str_radix(&s, 16).ok()
    } else {
        s.parse().ok()
    }
}
impl HexFindSpec {
    fn find(&self, bytes: &[u8]) -> Result<HexHits, String> {
        let mut hits = HexHits::default();
        if self.pattern.is_empty() || self.pattern.len() > 4096 {
            return Err("Enter a pattern (up to 4096 bytes).".into());
        }
        match self.kind {
            HexFind::String | HexFind::Multi => {
                let words = if self.kind == HexFind::Multi {
                    self.pattern
                        .lines()
                        .filter(|l| !l.is_empty())
                        .collect::<Vec<_>>()
                } else {
                    vec![self.pattern.as_str()]
                };
                if words.is_empty() || words.len() > 128 {
                    return Err("Enter from 1 to 128 text patterns.".into());
                }
                let patterns = words
                    .iter()
                    .map(|s| {
                        if self.wide {
                            s.encode_utf16()
                                .flat_map(u16::to_le_bytes)
                                .collect::<Vec<_>>()
                        } else {
                            s.as_bytes().to_owned()
                        }
                    })
                    .collect::<Vec<_>>();
                let engine = aho_corasick::AhoCorasickBuilder::new()
                    .ascii_case_insensitive(!self.case)
                    .build(patterns)
                    .map_err(|e| e.to_string())?;
                for m in engine.find_overlapping_iter(bytes) {
                    if !hits.add(m.start(), m.len()) {
                        break;
                    }
                }
            }
            HexFind::Signature => {
                let pairs = self
                    .pattern
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect::<String>();
                if pairs.is_empty()
                    || !pairs.len().is_multiple_of(2)
                    || !pairs
                        .bytes()
                        .all(|c| c.is_ascii_hexdigit() || matches!(c, b'?' | b'.'))
                {
                    return Err("Enter hexadecimal byte pairs. Use ?? for one unknown byte.".into());
                }
                let mut pattern = String::new();
                for pair in pairs.as_bytes().chunks_exact(2) {
                    match (pair[0].is_ascii_hexdigit(), pair[1].is_ascii_hexdigit()) {
                        (true, true) => {
                            pattern.push_str(&format!("\\x{}{}", pair[0] as char, pair[1] as char))
                        }
                        (false, false) => pattern.push('.'),
                        (true, false) => {
                            let c = pair[0] as char;
                            pattern.push_str(&format!("[\\x{c}0-\\x{c}f]"))
                        }
                        (false, true) => {
                            pattern.push('[');
                            for h in 0..16 {
                                pattern.push_str(&format!("\\x{h:x}{}", pair[1] as char))
                            }
                            pattern.push(']')
                        }
                    }
                }
                let signature = regex::bytes::RegexBuilder::new(&pattern)
                    .unicode(false)
                    .dot_matches_new_line(true)
                    .size_limit(1024 * 1024)
                    .build()
                    .map_err(|e| e.to_string())?;
                for m in signature.find_iter(bytes) {
                    if !hits.add(m.start(), m.len()) {
                        break;
                    }
                }
            }
            HexFind::Value => {
                let n = hex_parse(&self.pattern, false)
                    .ok_or("Enter an unsigned number or 0x-prefixed hex value.")?;
                let w = self.width;
                if !matches!(w, 1 | 2 | 4 | 8) || w < 8 && n >= 1u64 << (w * 8) {
                    return Err("Value does not fit the selected width.".into());
                }
                let mut value = n.to_le_bytes();
                if self.be {
                    value[..w].reverse()
                }
                for at in memchr::memmem::find_iter(bytes, &value[..w]) {
                    if !hits.add(at, w) {
                        break;
                    }
                }
            }
        }
        hits.rows.sort_unstable();
        hits.rows.dedup();
        Ok(hits)
    }
}
#[derive(Default)]
struct HexActions {
    use_hex: bool,
    jump_address: bool,
    select_size: String,
    find: HexFindSpec,
    hits: HexHits,
    search: Option<Pending<HexHits>>,
    search_error: Option<String>,
    bookmarks: Vec<(u64, u64, String)>,
    bookmark: String,
    signature: String,
    converter: String,
}
impl HexTools {
    fn jump_dialog(&mut self, report: &Report, address: bool) {
        self.actions.jump_address = address;
        let off = self.range().0;
        let at = if address && !self.flat {
            hex_address(report, off).unwrap_or(off)
        } else {
            off
        };
        self.actions.use_hex = !self.decimal;
        self.go_to = if self.actions.use_hex {
            format!("{at:016x}")
        } else {
            at.to_string()
        };
        self.focus_go = true;
        self.popup = Some(HexPopup::GoTo);
        self.error = None;
    }
    fn selected_span(&mut self, off: u64, size: u64, len: u64) {
        if off >= len {
            return;
        }
        self.set(off, size, len);
        let cols = if self.grid.columns == 0 {
            16
        } else {
            self.grid.columns
        };
        self.grid.navigate(off, cols);
        self.grid.dx = 0.;
    }
    fn dump(&mut self, r: &Report) {
        let (lo, hi) = self.range();
        let write = || -> Result<(), String> {
            let len = hi - lo + 1;
            if len > r.flags.max_bytes {
                return Err("Selection exceeds the configured read limit.".into());
            }
            let Some(mut out) = choose_new(r, "selection", "bin")? else {
                return Ok(());
            };
            use std::io::{Seek, SeekFrom};
            let mut input = r.stamp.checked_file(&r.path)?;
            input.seek(SeekFrom::Start(lo)).map_err(|e| e.to_string())?;
            let n = std::io::copy(&mut input.take(len), &mut out).map_err(|e| e.to_string())?;
            if n != len || model::Stamp::from_path(&r.path)? != r.stamp {
                return Err("The file changed. The new export may be incomplete.".into());
            }
            out.flush().map_err(|e| e.to_string())
        };
        self.error = write().err()
    }
    fn find_dialog(&mut self, kind: HexFind) {
        if self.actions.find.kind != kind {
            self.actions.find = HexFindSpec {
                kind,
                ..Default::default()
            };
            self.actions.hits = HexHits::default();
            self.actions.search = None;
        }
        self.actions.search_error = None;
        self.popup = Some(HexPopup::Find);
        self.focus_go = true
    }
    fn next_hit(&mut self, len: u64) {
        let at = self.range().0;
        let hits = &self.actions.hits.rows;
        if let Some(&(offset, size)) = hits
            .iter()
            .find(|(off, _)| *off > at)
            .or_else(|| hits.first())
        {
            self.selected_span(offset, size, len)
        } else {
            self.find_dialog(self.actions.find.kind)
        }
    }
    fn find_ui(&mut self, ui: &mut Ui, report: &Report) -> bool {
        if let Some(result) = self
            .actions
            .search
            .as_ref()
            .and_then(|job| job.poll(ui.ctx()))
        {
            self.actions.search = None;
            match result {
                Ok(h) => self.actions.hits = h,
                Err(e) => self.actions.search_error = Some(e),
            }
        }
        let busy = self.actions.search.is_some();
        let mut run = false;
        ui.add_enabled_ui(!busy, |ui| {
            let spec = &mut self.actions.find;
            let response = if spec.kind == HexFind::Multi {
                ui.add(
                    egui::TextEdit::multiline(&mut spec.pattern)
                        .desired_rows(4)
                        .desired_width(f32::INFINITY)
                        .hint_text("One literal string per line")
                        .char_limit(4096),
                )
            } else {
                ui.add(
                    egui::TextEdit::singleline(&mut spec.pattern)
                        .desired_width(f32::INFINITY)
                        .char_limit(4096)
                        .hint_text(match spec.kind {
                            HexFind::Value => "Decimal or 0x hex integer",
                            HexFind::Signature => "Example: 00 01 ?? 03",
                            _ => "Text",
                        }),
                )
            };
            if self.focus_go {
                response.request_focus();
                self.focus_go = false
            }
            run |= spec.kind != HexFind::Multi
                && response.lost_focus()
                && ui.input(|i| i.key_pressed(Key::Enter));
            ui.horizontal(|ui| {
                match spec.kind {
                    HexFind::Value => {
                        for w in [1, 2, 4, 8] {
                            ui.selectable_value(&mut spec.width, w, format!("{} bit", w * 8));
                        }
                        ui.checkbox(&mut spec.be, "Big endian");
                    }
                    HexFind::String | HexFind::Multi => {
                        ui.checkbox(&mut spec.case, "Case sensitive");
                        ui.checkbox(&mut spec.wide, "UTF-16 LE");
                    }
                    HexFind::Signature => {
                        ui.label("Hexadecimal pairs; ?? matches one byte.");
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (r, _) = ui.allocate_exact_size(vec2(66., 23.), Sense::hover());
                    run |= widgets::icon_button(ui, r, "Search", "Find", true).clicked();
                });
            });
        });
        if run && !busy {
            let spec = self.actions.find.clone();
            self.actions.search_error = None;
            self.actions.hits = HexHits::default();
            match Pending::start(ui.ctx(), report, move |data| spec.find(data)) {
                Ok(job) => self.actions.search = Some(job),
                Err(e) => self.actions.search_error = Some(e),
            }
        }
        if self.actions.search.is_some() {
            ui.spinner();
            return false;
        }
        if let Some(e) = &self.actions.search_error {
            ui.colored_label(Color32::DARK_RED, e);
        }
        let mut selected = None;
        let hits = &self.actions.hits;
        ui.label(format!(
            "{}{} matches",
            hits.rows.len(),
            if hits.truncated { "+" } else { "" }
        ));
        row(
            ui,
            &[("Offset", 170.), ("Size", 110.), ("Location", 0.)],
            true,
            false,
        );
        ScrollArea::vertical().id_salt("hex-found").show_rows(
            ui,
            20.,
            hits.rows.len(),
            |ui, range| {
                ui.spacing_mut().item_spacing.y = 0.;
                for &(at, n) in &hits.rows[range] {
                    let loc = self.number(if self.flat {
                        at
                    } else {
                        hex_address(report, at).unwrap_or(at)
                    });
                    if row(
                        ui,
                        &[(&self.number(at), 170.), (&n.to_string(), 110.), (&loc, 0.)],
                        false,
                        false,
                    )
                    .clicked()
                    {
                        selected = Some((at, n))
                    }
                }
            },
        );
        if let Some((at, n)) = selected {
            self.selected_span(at, n, report.stamp.len);
            return true;
        }
        false
    }
    fn select_range(&mut self) {
        self.actions.use_hex = !self.decimal;
        let (lo, hi) = self.range();
        self.go_to = self.number(lo);
        self.actions.select_size = self.number(hi - lo + 1);
        self.popup = Some(HexPopup::Range);
        self.focus_go = true;
    }
    fn bookmark_ui(&mut self, ui: &mut Ui, report: &Report) -> bool {
        let mut selected = None;
        let mut remove = None;
        let (lo, hi) = self.range();
        let caption = self.number(lo);
        ui.horizontal(|ui| {
            ui.label(&caption);
            ui.add(
                egui::TextEdit::singleline(&mut self.actions.bookmark)
                    .char_limit(256)
                    .desired_width(250.)
                    .hint_text("Bookmark name"),
            );
            let (r, _) = ui.allocate_exact_size(vec2(61., 23.), Sense::hover());
            if widgets::icon_button(ui, r, "Add", "Add", self.actions.bookmarks.len() < 512)
                .clicked()
            {
                let name = std::mem::take(&mut self.actions.bookmark);
                self.actions.bookmarks.push((
                    lo,
                    hi - lo + 1,
                    if name.trim().is_empty() {
                        caption
                    } else {
                        name
                    },
                ))
            }
        });
        ui.label("Bookmarks for the current inspection.");
        ScrollArea::vertical()
            .id_salt("hex-bookmarks")
            .show(ui, |ui| {
                for (id, (at, n, name)) in self.actions.bookmarks.iter().enumerate() {
                    ui.horizontal(|ui| {
                        if ui.small_button("×").on_hover_text("Remove").clicked() {
                            remove = Some(id)
                        }
                        if ui
                            .selectable_label(
                                *at == lo,
                                format!("{}  {} bytes   {name}", self.number(*at), n),
                            )
                            .clicked()
                        {
                            selected = Some((*at, *n))
                        }
                    });
                }
            });
        if let Some(index) = remove {
            self.actions.bookmarks.remove(index);
        }
        if let Some((at, n)) = selected {
            self.selected_span(at, n, report.stamp.len);
            return true;
        }
        false
    }
    fn view_signature(&mut self, report: &Report) {
        let (lo, hi) = self.range();
        if hi - lo >= 65536 {
            self.error = Some("Select at most 64 KiB for the signature preview.".into());
            return;
        }
        match self.selected_bytes(report, 65536) {
            Ok(bytes) => {
                self.actions.signature = bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                self.popup = Some(HexPopup::Signature)
            }
            Err(e) => self.error = Some(e),
        }
    }
    fn convert(&mut self, report: &Report) {
        match self.selected_bytes(report, 8) {
            Ok(bytes) => {
                self.actions.converter =
                    bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
                self.popup = Some(HexPopup::Convertor)
            }
            Err(e) => self.error = Some(e),
        }
    }
    fn convert_ui(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label("Hex bytes");
            ui.add(
                egui::TextEdit::singleline(&mut self.actions.converter)
                    .desired_width(210.)
                    .char_limit(23),
            );
            ui.checkbox(&mut self.big_endian, "Big endian");
        });
        let Ok(bytes) = model::find_bytes(&self.actions.converter, true) else {
            ui.label("Enter 1 to 8 bytes as hexadecimal pairs.");
            return;
        };
        if bytes.is_empty() || bytes.len() > 8 {
            ui.label("Enter 1 to 8 bytes as hexadecimal pairs.");
            return;
        }
        let mut buf = [0; 8];
        buf[..bytes.len()].copy_from_slice(&bytes);
        if self.big_endian {
            buf[..bytes.len()].reverse()
        }
        let n = u64::from_le_bytes(buf);
        let width = bytes.len() * 8;
        let signed = ((n << (64 - width)) as i64) >> (64 - width);
        for (name, value) in [
            ("Hex", format!("{n:0w$x}", w = width / 4)),
            ("Unsigned", n.to_string()),
            ("Signed", signed.to_string()),
            ("Octal", format!("{n:o}")),
            ("Binary", format!("{n:0width$b}")),
            ("Text", String::from_utf8_lossy(&bytes).into_owned()),
        ] {
            ui.horizontal(|ui| {
                ui.add_sized([74., 23.], egui::Label::new(name));
                field(ui, &value, ui.available_width(), false)
            });
        }
    }
}

fn hex_address_offset(report: &Report, address: u64) -> Option<u64> {
    for section in items(&report.value["format"]["sections"]) {
        let Some(start) = section["address"].as_u64() else {
            continue;
        };
        if let Some(delta) = address.checked_sub(start)
            && delta < section["size"].as_u64().unwrap_or_default()
        {
            return section["offset"]
                .as_u64()?
                .checked_add(delta)
                .filter(|n| *n < report.stamp.len);
        }
    }
    let base = report.value["pe_metadata"]["image_base"]
        .as_u64()
        .unwrap_or(0);
    let at = address.checked_sub(base)?;
    if at < report.stamp.len && hex_address(report, at).unwrap_or(at) == address {
        Some(at)
    } else {
        None
    }
}

impl HexTools {
    fn target(&self, report: &Report) -> Option<(u64, u64)> {
        let at = hex_parse(&self.go_to, self.actions.use_hex)?;
        let is_range = self.popup == Some(HexPopup::Range);
        let at = if self.actions.jump_address && !is_range && !self.flat {
            hex_address_offset(report, at)?
        } else {
            at
        };
        let size = if is_range {
            hex_parse(&self.actions.select_size, self.actions.use_hex)?
        } else {
            1
        };
        if at >= report.stamp.len
            || at > i64::MAX as u64
            || size == 0
            || at.checked_add(size)? > report.stamp.len
        {
            None
        } else {
            Some((at, size))
        }
    }
    fn goto_ui(&mut self, ui: &mut Ui, report: &Report) {
        let range = self.popup == Some(HexPopup::Range);
        let addr = self.actions.jump_address && !range;
        ui.spacing_mut().item_spacing = vec2(6., 6.);
        ui.horizontal(|ui| {
            ui.add_sized(
                [if addr { 53. } else { 41. }, 23.],
                egui::Label::new(if addr { "Address:" } else { "Offset:" }),
            );
            let mut out = egui::TextEdit::singleline(&mut self.go_to)
                .font(egui::TextStyle::Monospace)
                .char_limit(32)
                .horizontal_align(egui::Align::Center)
                .desired_width(f32::INFINITY)
                .show(ui);
            if self.focus_go {
                out.response.request_focus();
                let range = egui::text::CCursorRange::two(
                    egui::text::CCursor::new(0),
                    egui::text::CCursor::new(self.go_to.chars().count()),
                );
                out.state.cursor.set_char_range(Some(range));
                out.state.store(ui.ctx(), out.response.id);
                self.focus_go = false;
            }
        });
        if range {
            ui.horizontal(|ui| {
                ui.add_sized([41., 23.], egui::Label::new("Size:"));
                ui.add(
                    egui::TextEdit::singleline(&mut self.actions.select_size)
                        .char_limit(32)
                        .desired_width(f32::INFINITY),
                );
            });
        }
        let was = self.actions.use_hex;
        if ui
            .checkbox(&mut self.actions.use_hex, "Use hexadecimal")
            .changed()
        {
            for field in [&mut self.go_to, &mut self.actions.select_size] {
                if let Some(n) = hex_parse(field, was) {
                    *field = if was {
                        n.to_string()
                    } else {
                        format!("{n:016x}")
                    }
                }
            }
        }
        ui.add_space(3.);
        ui.label(if addr{"Enter a virtual address backed by mapped data."}else{"Enter a valid file offset backed by mapped data. The maximum supported value is 0x7FFFFFFFFFFFFFFF."});
        ui.add_space(5.);
        if let Some((at, n)) = self.target(report) {
            if range {
                ui.label(format!("Select {n} bytes at 0x{at:x}."));
            } else {
                ui.label(format!("Ready to go to 0x{at:x}."));
            }
        } else {
            ui.colored_label(Color32::DARK_RED, "Position is outside the input.");
        }
    }
    fn open_menu(
        &mut self,
        ui: &mut Ui,
        report: &Report,
        page: &HexPage,
        n: usize,
        choice: &mut Option<Dialog>,
    ) {
        ui.set_min_width(202.);
        ui.spacing_mut().interact_size.y = 22.;
        ui.spacing_mut().item_spacing.y = 0.;
        let (lo, hi) = self.range();
        let item = |ui: &mut Ui, label: &str, shortcut: &str| {
            let clicked = disasm::viewer_item(ui, label, shortcut, true);
            if clicked {
                ui.close_menu()
            }
            clicked
        };
        if item(ui, "Inspector", "") {
            self.popup = Some(HexPopup::Inspector)
        }
        if item(ui, "Convertor", "") {
            self.convert(report)
        }
        ui.separator();
        disasm::viewer_group(ui, "Go to", |ui| {
            ui.set_min_width(120.);
            if item(ui, "Offset", "G") {
                self.jump_dialog(report, false)
            }
            if item(ui, "Address", "") {
                self.jump_dialog(report, true)
            }
            disasm::viewer_group(ui, "Selection", |ui| {
                if item(ui, "Start", "") {
                    self.grid.navigate(lo, n)
                }
                if item(ui, "End", "") {
                    self.grid.navigate(hi, n)
                }
            });
        });
        if item(ui, "Multisearch", "") {
            self.find_dialog(HexFind::Multi)
        }
        if item(ui, "Dump to file", "Ctrl+D") {
            self.dump(report)
        }
        if item(ui, "Signature", "") {
            self.view_signature(report)
        }
        disasm::viewer_group(ui, "Find", |ui| {
            ui.set_min_width(130.);
            if item(ui, "String", "") {
                self.find_dialog(HexFind::String)
            }
            if item(ui, "Signature", "") {
                self.find_dialog(HexFind::Signature)
            }
            if item(ui, "Value", "") {
                self.find_dialog(HexFind::Value)
            }
            if item(ui, "Next", "F3") {
                self.next_hit(report.stamp.len)
            }
        });
        disasm::viewer_group(ui, "Select", |ui| {
            if item(ui, "All", "Ctrl+A") {
                self.anchor = 0;
                self.caret = report.stamp.len - 1;
            }
            if item(ui, "Range…", "") {
                self.select_range()
            }
        });
        disasm::viewer_group(ui, "Copy", |ui| {
            ui.set_min_width(145.);
            if item(ui, "Offset", "") {
                ui.ctx().copy_text(self.number(lo))
            }
            if item(ui, "Address", "") {
                ui.ctx().copy_text(self.number(if self.flat {
                    lo
                } else {
                    hex_address(report, lo).unwrap_or(lo)
                }))
            }
            if item(ui, "Data", "Ctrl+C") {
                self.copy(ui.ctx(), report, false)
            }
            if item(ui, "Text", "") {
                self.copy(ui.ctx(), report, true)
            }
            if item(ui, "Row", "") {
                let at = lo / n as u64 * n as u64;
                if let Some(chunk) = hex_row_bytes(
                    page,
                    self.buffer.as_ref(),
                    at,
                    (report.stamp.len - at).min(n as u64) as usize,
                ) {
                    ui.ctx().copy_text(model::row_text(at, chunk))
                } else {
                    self.error = Some("The selected row is loading.".into())
                }
            }
        });
        if item(ui, "Strings", "") {
            self.popup = Some(HexPopup::Strings)
        }
        if item(ui, "Visualization", "") {
            *choice = Some(Dialog::Tab(Tab::Histogram))
        }
        disasm::viewer_group(ui, "Bookmarks", |ui| {
            if item(ui, "New", "") {
                if self.actions.bookmarks.len() < 512 {
                    self.actions
                        .bookmarks
                        .push((lo, hi - lo + 1, self.number(lo)));
                    self.popup = Some(HexPopup::Bookmarks);
                } else {
                    self.error = Some("This inspection already has 512 bookmarks.".into())
                }
            }
            if item(ui, "List", "") {
                self.popup = Some(HexPopup::Bookmarks)
            }
        });
        disasm::viewer_group(ui, "Follow in", |ui| {
            if item(ui, "Disasm", "") {
                disasm::request_offset(ui.ctx(), report, lo);
                *choice = Some(Dialog::Tab(Tab::Disassembly))
            }
            if item(ui, "Memory map", "") {
                *choice = Some(Dialog::MemoryMap)
            }
            if item(ui, "Hex", "") {
                self.selected_span(lo, hi - lo + 1, report.stamp.len)
            }
        });
    }
}
#[cfg(any(debug_assertions, feature = "gui-capture"))]
impl OriginalDialogs {
    pub(crate) fn hex_capture_state(&self) -> (bool, usize) {
        let h = &self.hex_tools;
        let version = (h.caret as usize).wrapping_mul(65537)
            ^ (h.anchor as usize).wrapping_mul(257)
            ^ ((h.grid.first as usize) << 2)
            ^ ((h.grid.phase as usize) << 7)
            ^ ((h.grid.metric as usize) << 14)
            ^ ((h.grid.encoding as usize) << 16)
            ^ ((h.grid.header_popup as usize) << 22)
            ^ ((h.grid.relative.is_some() as usize) << 23)
            ^ (h.grid.dx as usize)
            ^ ((h.grid.mode as usize) << 18)
            ^ ((h.decimal as usize) << 24)
            ^ ((h.popup.is_some() as usize) << 25)
            ^ ((h.address as usize) << 26)
            ^ ((h.grid.columns as usize) << 27);
        (!h.ready || h.pending.is_some(), version)
    }
}
