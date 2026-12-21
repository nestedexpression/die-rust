// The displayed number is the address radix, not the number of columns.
// A centered, checked read cache backs a virtual list of every file row.
include!("original_hex_grid.rs");
include!("original_hex_actions.rs");
include!("original_hex_tests.rs");
const HEX_BUFFER: u64 = 128 * 1024;
const COPY_LIMIT: u64 = 4 * 1024 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HexPopup {
    Inspector,
    Strings,
    GoTo,
    Range,
    Convertor,
    Find,
    Signature,
    Bookmarks,
}

impl HexPopup {
    fn modal_title(self) -> Option<&'static str> {
        match self {
            Self::Inspector => Some("Inspector"),
            Self::Strings => Some("Strings"),
            _ => None,
        }
    }
}

impl OriginalDialogs {
    pub(crate) fn hex_modal_title(&self) -> Option<&'static str> {
        self.hex_tools.popup.and_then(HexPopup::modal_title)
    }

    /// The disabled format window may receive a queued Escape or close
    /// request. It must not also close the live Hex inspector underneath.
    pub(crate) fn dismiss_hex_modal(&mut self) -> bool {
        if self.hex_modal_title().is_none() {
            return false;
        }
        self.hex_tools.popup = None;
        true
    }
}

// Qt centers two similarly decorated windows by their integer client
// midpoints. The viewport builder wants an OUTER origin, not a client one.
fn hex_modal_position(frame: Rect, client: egui::Vec2, child: egui::Vec2) -> egui::Pos2 {
    frame.min + (client * 0.5).floor() - (child * 0.5).floor()
}

struct HexBytes {
    start: u64,
    bytes: Vec<u8>,
}
impl HexBytes {
    fn load(path: &Path, stamp: model::Stamp, offset: u64, limit: u64) -> Result<Self, String> {
        use std::io::{Seek, SeekFrom};
        let count = stamp
            .len
            .checked_sub(offset)
            .ok_or("Offset outside the file")?
            .min(limit);
        let mut f = stamp.checked_file(path)?;
        f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
        let mut bytes = vec![0; count as usize];
        f.read_exact(&mut bytes).map_err(|e| e.to_string())?;
        if model::Stamp::from_path(path)? != stamp {
            return Err("File changed. Rescan before reading its bytes.".into());
        }
        Ok(Self {
            start: offset,
            bytes,
        })
    }
    fn contains(&self, lo: u64, hi: u64) -> bool {
        self.start <= lo && hi <= self.start + self.bytes.len() as u64
    }
    fn get(&self, at: u64, count: usize) -> Option<&[u8]> {
        let i = usize::try_from(at.checked_sub(self.start)?).ok()?;
        self.bytes.get(i..i.checked_add(count)?)
    }
}
#[derive(Default)]
struct HexTools {
    actions: HexActions,
    grid: HexViewport,
    grid_colons: bool,
    flat: bool,
    wide_location: bool,
    decimal: bool,
    anchor: u64,
    caret: u64,
    next: Option<(u64, u64)>,
    ready: bool,
    buffer: Option<HexBytes>,
    pending: Option<Pending<HexBytes>>,
    popup: Option<HexPopup>,
    big_endian: bool,
    go_to: String,
    focus_go: bool,
    error: Option<String>,
    address: bool,
    inspected: Option<((u64, u64), Vec<u8>)>,
}
impl HexTools {
    fn range(&self) -> (u64, u64) {
        (self.caret.min(self.anchor), self.caret.max(self.anchor))
    }
    fn set(&mut self, offset: u64, size: u64, len: u64) {
        self.anchor = offset.min(len.saturating_sub(1));
        self.caret = self
            .anchor
            .saturating_add(size.saturating_sub(1))
            .min(len.saturating_sub(1));
        self.ready = true;
    }
    fn enter(&mut self, off: u64, len: u64) {
        let size = self
            .next
            .take()
            .filter(|(at, _)| *at == off)
            .map_or(1, |(_, n)| n);
        self.set(off, size, len);
    }
    fn number(&self, n: u64) -> String {
        if self.decimal {
            n.to_string()
        } else {
            let width = if n <= 255 {
                2
            } else if n <= 65535 {
                4
            } else if n <= u32::MAX as u64 {
                8
            } else {
                16
            };
            format!("0x{n:0width$x}")
        }
    }
    fn offset(&self, n: u64, colons: bool) -> String {
        let wide = self.wide_location || n > u32::MAX as u64;
        match (self.decimal, colons, wide) {
            (true, _, true) => format!("{n:016}"),
            (true, _, false) => format!("{n:08}"),
            (false, true, true) => format!("{:08x}:{:08x}", n >> 32, n & 0xffff_ffff),
            (false, true, false) => format!("{:04x}:{:04x}", n >> 16, n & 65535),
            (false, false, true) => format!("{n:016x}"),
            (false, false, false) => format!("{n:08x}"),
        }
    }
    fn summary(&self) -> String {
        let (lo, hi) = self.range();
        let len = hi - lo + 1;
        format!(
            "Selection: {} - {} | Size: {} ({len} {})",
            self.number(lo),
            self.number(hi),
            self.number(len),
            if len == 1 { "byte" } else { "bytes" }
        )
    }
    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(result) = self.pending.as_ref().and_then(|job| job.poll(ctx)) {
            self.pending = None;
            match result {
                Ok(buf) => self.buffer = Some(buf),
                Err(e) => self.error = Some(e),
            }
        }
    }
    fn request(&mut self, ctx: &egui::Context, report: &Report, page: &HexPage, lo: u64, hi: u64) {
        if self.pending.is_some()
            || self.error.is_some()
            || self.buffer.as_ref().is_some_and(|b| b.contains(lo, hi))
            || (page.start <= lo && hi <= page.start + page.bytes.len() as u64)
        {
            return;
        }
        let path = report.path.clone();
        let stamp = report.stamp;
        let offset = lo
            .saturating_sub(HEX_BUFFER / 4)
            .min(stamp.len.saturating_sub(HEX_BUFFER));
        let wake = ctx.clone();
        let id = ctx.viewport_id();
        let (tx, rx) = mpsc::channel();
        match std::thread::Builder::new()
            .name("hex-window".into())
            .spawn(move || {
                let _ = tx.send(HexBytes::load(&path, stamp, offset, HEX_BUFFER));
                wake.request_repaint_of(id);
            }) {
            Ok(_) => self.pending = Some(Pending(rx)),
            Err(e) => self.error = Some(e.to_string()),
        }
    }
    fn selected_bytes(&self, report: &Report, max: u64) -> Result<Vec<u8>, String> {
        let (lo, hi) = self.range();
        let len = (hi - lo + 1).min(max);
        HexBytes::load(&report.path, report.stamp, lo, len).map(|p| p.bytes)
    }
    fn copy(&mut self, ctx: &egui::Context, report: &Report, text: bool) {
        let (lo, hi) = self.range();
        if hi - lo >= COPY_LIMIT {
            self.error = Some("Copy is limited to 4 MiB. Select a smaller range.".into());
            return;
        }
        match self.selected_bytes(report, COPY_LIMIT) {
            Ok(bytes) => {
                let mut out = String::new();
                if text {
                    out = String::from_utf8_lossy(&bytes).into_owned();
                } else {
                    use std::fmt::Write as _;
                    out.reserve(bytes.len() * 3);
                    for (n, b) in bytes.iter().enumerate() {
                        if n > 0 {
                            out.push(' ');
                        }
                        let _ = write!(out, "{b:02x}");
                    }
                }
                ctx.copy_text(out);
            }
            Err(e) => self.error = Some(e),
        }
    }
    fn keys(&mut self, ui: &mut Ui, r: &Report, cols: u64, viewport: f32) -> bool {
        if self.popup.is_some() || !ui.is_enabled() {
            return false;
        }
        if ui.ctx().wants_keyboard_input() || ui.memory(|m| m.any_popup_open()) {
            return false;
        }
        if ui.input_mut(|i| {
            i.consume_key(Modifiers::COMMAND, Key::G) || i.consume_key(Modifiers::NONE, Key::G)
        }) {
            self.jump_dialog(r, false);
            return false;
        }
        if ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::D)) {
            self.dump(r);
            return false;
        }
        if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F3)) {
            self.next_hit(r.stamp.len);
            return true;
        }
        let last = r.stamp.len.saturating_sub(1);
        if ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::A)) {
            self.anchor = 0;
            self.caret = last;
            return false;
        }
        if ui.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy))) {
            self.copy(ui.ctx(), r, false);
        }
        let page_rows = (viewport / 16.).floor().max(1.) as u64;
        let next = ui.input(|i| {
            let p = self.caret;
            let at = if i.key_pressed(Key::ArrowLeft) {
                p.saturating_sub(1)
            } else if i.key_pressed(Key::ArrowRight) {
                p.saturating_add(1)
            } else if i.key_pressed(Key::ArrowUp) {
                p.saturating_sub(cols)
            } else if i.key_pressed(Key::ArrowDown) {
                p.saturating_add(cols)
            } else if i.key_pressed(Key::PageUp) {
                p.saturating_sub(cols * page_rows)
            } else if i.key_pressed(Key::PageDown) {
                p.saturating_add(cols * page_rows)
            } else if i.key_pressed(Key::Home) {
                if i.modifiers.command {
                    0
                } else {
                    p / cols * cols
                }
            } else if i.key_pressed(Key::End) {
                if i.modifiers.command {
                    last
                } else {
                    p / cols * cols + cols - 1
                }
            } else {
                return None;
            };
            Some((at.min(last), i.modifiers.shift))
        });
        if let Some((at, extend)) = next {
            self.caret = at;
            if !extend {
                self.anchor = at;
            }
            return true;
        }
        false
    }
}
fn hex_row_bytes<'a>(
    page: &'a HexPage,
    buffer: Option<&'a HexBytes>,
    at: u64,
    n: usize,
) -> Option<&'a [u8]> {
    if let Some(b) = buffer.and_then(|b| b.get(at, n)) {
        return Some(b);
    }
    let i = usize::try_from(at.checked_sub(page.start)?).ok()?;
    page.bytes.get(i..i.checked_add(n)?)
}
fn hex_address(report: &Report, off: u64) -> Option<u64> {
    for section in items(&report.value["format"]["sections"]) {
        let Some(start) = section["offset"].as_u64() else {
            continue;
        };
        if let Some(delta) = off.checked_sub(start)
            && delta < section["size"].as_u64().unwrap_or_default()
        {
            return section["address"].as_u64()?.checked_add(delta);
        }
    }
    report.value["pe_metadata"]["image_base"]
        .as_u64()?
        .checked_add(off)
}

fn inspector_rows(b: &[u8], be: bool) -> Vec<(&'static str, String)> {
    let Some(&v) = b.first() else {
        return vec![];
    };
    let mut rows = vec![
        ("BYTE", format!("{v:02x}")),
        ("uint8", v.to_string()),
        ("int8", (v as i8).to_string()),
        ("ANSI", HexEncoding::Ansi.symbol(b, 0).to_string()),
        ("Binary", format!("{v:08b}")),
    ];
    if let Some(pair) = b.first_chunk::<2>() {
        let n = if be {
            u16::from_be_bytes(*pair)
        } else {
            u16::from_le_bytes(*pair)
        };
        rows.extend([
            ("WORD", format!("{n:04x}")),
            ("uint16", n.to_string()),
            ("int16", (n as i16).to_string()),
            (
                "Unicode",
                char::from_u32(u32::from(n))
                    .filter(|c| !c.is_control())
                    .unwrap_or('.')
                    .to_string(),
            ),
        ]);
    }
    if let Some(word) = b.first_chunk::<4>() {
        let n = if be {
            u32::from_be_bytes(*word)
        } else {
            u32::from_le_bytes(*word)
        };
        rows.extend([
            ("DWORD", format!("{n:08x}")),
            ("uint32", n.to_string()),
            ("int32", (n as i32).to_string()),
            ("float", f32::from_bits(n).to_string()),
        ]);
    }
    if let Some(word) = b.first_chunk::<8>() {
        let n = if be {
            u64::from_be_bytes(*word)
        } else {
            u64::from_le_bytes(*word)
        };
        rows.extend([
            ("QWORD", format!("{n:016x}")),
            ("uint64", n.to_string()),
            ("int64", (n as i64).to_string()),
            ("double", f64::from_bits(n).to_string()),
        ]);
    }
    rows
}
impl HexTools {
    fn inspect(&mut self, ui: &mut Ui, report: &Report) {
        let (lo, hi) = self.range();
        let size = hi - lo + 1;
        let width = (ui.available_width() - 104.) * 0.5;
        ui.spacing_mut().item_spacing = vec2(6., 5.);
        ui.horizontal(|ui| {
            ui.add_sized([60., 23.], egui::Label::new("Endianness:"));
            select_combo(
                ui,
                "inspector-endian",
                if self.big_endian { "BE" } else { "LE" },
                width,
                |ui| {
                    ui.selectable_value(&mut self.big_endian, false, "LE");
                    ui.selectable_value(&mut self.big_endian, true, "BE");
                },
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mut readonly = true;
                ui.checkbox(&mut readonly, "Read-only")
                    .on_hover_text("This inspector cannot modify the input.");
            });
        });
        ui.horizontal(|ui| {
            ui.add_sized([60., 23.], egui::Label::new("Offset:"));
            field(ui, &format!("{lo:08x}"), width, true);
            ui.label("Size:");
            field(ui, &format!("{size:08x}"), ui.available_width(), true);
        });
        let mut table = ui.available_rect_before_wrap();
        table.max.y -= 17.;
        let key = (lo, hi);
        if self.inspected.as_ref().map(|(k, _)| *k) != Some(key) {
            match self.selected_bytes(report, 16) {
                Ok(bytes) => self.inspected = Some((key, bytes)),
                Err(e) => {
                    ui.colored_label(Color32::DARK_RED, e);
                    return;
                }
            }
        }
        let rows = inspector_rows(&self.inspected.as_ref().unwrap().1, self.big_endian);
        body(ui, table, "inspector-data", |ui| {
            let label = if size == 1 { 37. } else { 80. };
            let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 18.), Sense::hover());
            for (head, rect) in [
                ("Name", Rect::from_min_size(r.min, vec2(label, r.height()))),
                (
                    "Value",
                    Rect::from_min_max(pos2(r.left() + label, r.top()), r.max),
                ),
            ] {
                ui.painter().rect(
                    rect,
                    0.,
                    Color32::from_gray(244),
                    Stroke::new(1_f32, widgets::EDGE),
                    egui::StrokeKind::Inside,
                );
                widgets::text(
                    ui.painter(),
                    rect.center(),
                    Align2::CENTER_CENTER,
                    head,
                    FontId::proportional(12.),
                    widgets::TEXT,
                    Color32::from_gray(244),
                );
            }
            ScrollArea::vertical().show(ui, |ui| {
                for (key, value) in rows {
                    let (r, _) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 23.), Sense::hover());
                    let left = Rect::from_min_size(r.min, vec2(label, r.height()));
                    ui.painter().rect(
                        left,
                        0.,
                        Color32::from_gray(248),
                        Stroke::new(1_f32, Color32::from_gray(220)),
                        egui::StrokeKind::Inside,
                    );
                    widgets::text(
                        ui.painter(),
                        left.left_center() + vec2(2., 0.),
                        Align2::LEFT_CENTER,
                        key,
                        FontId::proportional(12.),
                        widgets::TEXT,
                        Color32::from_gray(248),
                    );
                    widgets::field(
                        ui,
                        Rect::from_min_max(left.right_top(), r.max),
                        &value,
                        !matches!(key, "ANSI" | "Unicode"),
                    );
                }
            });
        });
        ui.advance_cursor_after_rect(table);
        ui.label(format!(
            "Showing {size} bytes at offset 0x{lo:x}. Read-only mode is active."
        ));
    }
    fn popup(
        &mut self,
        ctx: &egui::Context,
        report: &Report,
        icons: &Icons,
        strings: &mut strings::Strings,
        #[cfg(any(debug_assertions, feature = "gui-capture"))]
        capture: &mut crate::app::native::Capture,
    ) -> Option<Action> {
        let kind = self.popup?;
        let (title, size) = match kind {
            HexPopup::Strings => ("Strings", vec2(830., 599.)),
            HexPopup::Inspector => ("Inspector", vec2(640., 540.)),
            HexPopup::GoTo => (
                if self.actions.jump_address {
                    "Go to Address"
                } else {
                    "Go to Offset"
                },
                vec2(440., 178.),
            ),
            HexPopup::Range => ("Select", vec2(440., 212.)),
            HexPopup::Convertor => ("Convertor", vec2(620., 265.)),
            HexPopup::Find => (self.actions.find.kind.title(), vec2(630., 430.)),
            HexPopup::Signature => ("Signature", vec2(600., 305.)),
            HexPopup::Bookmarks => ("Bookmarks", vec2(540., 360.)),
        };
        let id = egui::ViewportId::from_hash_of(("hex-child", title));
        let mut viewport = egui::ViewportBuilder::default()
            .with_title(title)
            .with_app_id("BinaryFacet")
            .with_inner_size(size)
            .with_min_inner_size(size.min(vec2(385., 215.)))
            .with_taskbar(false)
            .with_clamp_size_to_monitor_size(true)
            .with_minimize_button(false)
            .with_drag_and_drop(false);
        let modal = kind.modal_title().is_some();
        if modal {
            viewport = viewport.with_active(true);
        }
        let (outer, inner, screen) = ctx.input(|i| {
            let v = i.viewport();
            (v.outer_rect, v.inner_rect, v.monitor_size)
        });
        if let Some(frame) = outer {
            let mut position = frame.center() - size * 0.5;
            if modal && let Some(client) = inner {
                position = hex_modal_position(frame, client.size(), size);
                if let Some(display) = screen.filter(|s| {
                    frame.min.x >= 0.
                        && frame.min.y >= 0.
                        && frame.center().x < s.x
                        && frame.center().y < s.y
                }) {
                    let available =
                        (display - size - (frame.size() - client.size())).max(egui::Vec2::ZERO);
                    position = position.clamp(egui::Pos2::ZERO, available.to_pos2());
                }
            }
            viewport = viewport.with_position(position);
        }
        let mut close = false;
        let mut result = None;
        ctx.show_viewport_immediate(id, viewport, |child, class| {
            if class != egui::ViewportClass::Embedded
                && (child.input(|i| i.viewport().close_requested())
                    || (!crate::app::native::menus_take_escape(child)
                        && child.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape))))
            {
                close = true;
                return;
            }
            let mut open = true;
            dialog_shell(child, title, size, &mut open, |ui| {
                let mut area = ui.available_rect_before_wrap();
                let mut footer = area;
                footer.min.y = footer.max.y - 23.;
                area.max.y = footer.min.y - 6.;
                widgets::inside(ui, area, "hex-tools-sub", |ui| match kind {
                    HexPopup::Strings => {
                        result = strings.draw(ui, report, icons);
                        close |= result.is_some();
                    }
                    HexPopup::Inspector => self.inspect(ui, report),
                    HexPopup::GoTo | HexPopup::Range => self.goto_ui(ui, report),
                    HexPopup::Convertor => self.convert_ui(ui),
                    HexPopup::Find => close |= self.find_ui(ui, report),
                    HexPopup::Bookmarks => close |= self.bookmark_ui(ui, report),
                    HexPopup::Signature => {
                        ui.horizontal(|ui| {
                            ui.label("Exact hexadecimal bytes of the read-only selection");
                            if tool(ui, icons, "Copy", "Copy", 66., true) {
                                ui.ctx().copy_text(self.actions.signature.clone())
                            }
                            if tool(ui, icons, "Search", "Find", 66., true) {
                                self.find_dialog(HexFind::Signature);
                                self.actions.find.pattern = self.actions.signature.clone();
                            }
                        });
                        ScrollArea::vertical().show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&self.actions.signature).monospace(),
                                )
                                .selectable(true)
                                .wrap(),
                            );
                        });
                    }
                });
                widgets::inside(ui, footer, "hex-tools-footer", |ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let jumping = matches!(kind, HexPopup::GoTo | HexPopup::Range);
                        close |= tool(
                            ui,
                            icons,
                            "",
                            if jumping { "Cancel" } else { "Close" },
                            80.,
                            true,
                        );
                        if jumping {
                            let target = self.target(report);
                            if (tool(
                                ui,
                                icons,
                                if kind == HexPopup::Range {
                                    "Select"
                                } else {
                                    "Goto"
                                },
                                if kind == HexPopup::Range {
                                    "Select"
                                } else {
                                    "Go to"
                                },
                                80.,
                                target.is_some(),
                            ) || ui.input(|i| i.key_pressed(Key::Enter)))
                                && let Some((at, n)) = target
                            {
                                self.selected_span(at, n, report.stamp.len);
                                self.error = None;
                                close = true;
                            }
                        }
                    });
                });
            });
            close |= !open;
            #[cfg(any(debug_assertions, feature = "gui-capture"))]
            if modal && !close && class != egui::ViewportClass::Embedded {
                let (busy, stage) = if kind == HexPopup::Strings {
                    strings.capture_state()
                } else {
                    (false, u64::from(self.big_endian))
                };
                let pixels = child.screen_rect().size() * child.pixels_per_point();
                capture.tick(
                    child,
                    busy,
                    &format!(
                        "hex-modal-{title}-{stage}-{}x{}",
                        pixels.x.round() as u32,
                        pixels.y.round() as u32
                    ),
                );
            }
        });
        if close {
            self.popup = None;
            ctx.request_repaint_of(egui::ViewportId::ROOT);
            ctx.request_repaint();
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus)
        }
        result
    }
}

impl OriginalDialogs {
    fn hex_panel(
        &mut self,
        ui: &mut Ui,
        report: &Report,
        icons: &Icons,
        view: &mut Views,
        busy: bool,
        choice: &mut Option<Dialog>,
    ) -> Option<Action> {
        let len = report.stamp.len;
        if len == 0 {
            ui.label("Empty file.");
            return None;
        }
        let Some(page) = view.hex.as_ref() else {
            if busy {
                ui.spinner();
                return None;
            }
            return Some(Action::OpenHex(0));
        };
        let state = &mut self.hex_tools;
        state.poll(ui.ctx());
        let jump = view.scroll_hex || !state.ready;
        if jump {
            state.enter(page.selected, len);
            view.scroll_hex = false;
        }
        let n = if self.hex_width == 0 {
            16
        } else {
            self.hex_width.clamp(4, 64)
        };
        let font = self
            .hex_font
            .clone()
            .unwrap_or_else(|| FontId::monospace(13.));
        let n = if state.grid.columns > 0 {
            state.grid.columns
        } else {
            n
        };
        ui.spacing_mut().item_spacing = vec2(6., 6.);
        state.grid_colons = self.hex_colons;
        ui.horizontal(|ui| {
            let (place, _) = ui.allocate_exact_size(vec2(120., 23.), Sense::hover());
            disasm::viewer_combo(
                ui,
                place,
                "hex-type",
                "Type",
                if self.hex_binary {
                    "Binary"
                } else {
                    &report.raw_label
                },
                |ui| {
                    ui.selectable_value(&mut self.hex_binary, false, &report.raw_label);
                    if report.raw_label != "Binary" {
                        ui.selectable_value(&mut self.hex_binary, true, "Binary");
                    }
                },
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if tool(
                    ui,
                    icons,
                    "String",
                    "Strings",
                    70.,
                    state.popup != Some(HexPopup::Strings),
                ) {
                    state.popup = Some(HexPopup::Strings);
                }
                if tool(
                    ui,
                    icons,
                    "Data",
                    "Inspector",
                    83.,
                    state.popup != Some(HexPopup::Inspector),
                ) {
                    state.popup = Some(HexPopup::Inspector);
                }
            });
        });
        ui.horizontal(|ui| {
            let (place, _) = ui.allocate_exact_size(vec2(42., 23.), Sense::hover());
            disasm::viewer_combo(
                ui,
                place,
                "hex-radix",
                "Base",
                if state.decimal { "10" } else { "16" },
                |ui| {
                    ui.selectable_value(&mut state.decimal, true, "10");
                    ui.selectable_value(&mut state.decimal, false, "16");
                },
            );
            if state.pending.is_some() {
                ui.spinner();
            }
        });

        show_error(ui, &mut state.error);
        let mut panel = ui.available_rect_before_wrap();
        panel.max.y -= 27.;
        if panel.height() < 60. || panel.width() < 115. {
            return None;
        }
        state.flat = self.hex_binary || report.raw_label == "Binary";
        state.wide_location = len > u32::MAX as u64
            || (state.address
                && !state.flat
                && report.value["format"]["bitness"].as_u64() == Some(64));
        let mut g = HexLayout::new(ui, panel, font, n, state.grid.mode);
        if state.wide_location {
            g.label += 64.;
            g.scroll_width =
                (g.label + g.data_width + g.symbol * n as f32 + 20. - g.header.width()).max(0.);
            if g.scroll_width > 0. && g.hbar.height() == 0. {
                g.hbar.min.y -= 14.;
                g.vbar.max.y -= 14.;
                g.data.max.y -= 14.;
                g.map.max.y -= 14.;
                g.rows = (g.data.height() / g.row_h).floor().max(1.) as u64;
            }
        }
        let before = state.caret;
        let scroll_to = state.keys(ui, report, n as u64, g.data.height());
        let seek = if jump {
            Some(page.selected)
        } else if scroll_to {
            Some(state.caret)
        } else {
            None
        };
        let (response, _) = state.grid_surface(ui, report, page, &g, 0..len, seek);
        response.context_menu(|ui| state.open_menu(ui, report, page, n, choice));
        if jump || scroll_to || before != state.caret {
            view.offset = format!("0x{:x}", state.caret)
        }
        let status =
            Rect::from_min_size(panel.left_bottom() + vec2(0., 6.), vec2(panel.width(), 21.));
        ui.painter().rect_filled(status, 0, Color32::WHITE);
        widgets::text(
            ui.painter(),
            status.left_center() + vec2(2., 0.),
            Align2::LEFT_CENTER,
            &state.summary(),
            FontId::proportional(12.),
            widgets::TEXT,
            Color32::WHITE,
        );
        None
    }
}
