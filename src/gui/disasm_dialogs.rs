//! Native address/offset and Find dialogs. Search is performed on a worker
//! against the checked input, not a stringified page of disassembly.
use super::*;
const CLIP_LIMIT: u64 = 4 * 1024 * 1024;
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub(super) enum SearchKind {
    #[default]
    String,
    Signature,
    Value,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Popup {
    Address,
    Offset,
    Find,
    Signature,
}
#[derive(Clone, Debug)]
pub(super) struct Pattern {
    data: Vec<u8>,
    mask: Vec<u8>,
    fold: bool,
}
impl Pattern {
    pub(super) fn parse(
        kind: SearchKind,
        s: &str,
        wide: bool,
        case: bool,
        width: usize,
        be: bool,
    ) -> Result<Self, String> {
        let mut mask = Vec::new();
        let data = match kind {
            SearchKind::String => {
                if wide {
                    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
                } else {
                    s.as_bytes().to_vec()
                }
            }
            SearchKind::Value => {
                let text = s.trim();
                let result = if let Some(hex) =
                    text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
                {
                    u64::from_str_radix(hex, 16)
                } else {
                    text.parse::<u64>()
                };
                let n = result.map_err(
                    |_| "Enter a decimal value or a hexadecimal value starting with 0x.",
                )?;
                if !matches!(width, 1 | 2 | 4 | 8) || width < 8 && n >= (1u64 << (width * 8)) {
                    return Err("Value does not fit the selected type.".into());
                }
                let mut out = n.to_le_bytes()[..width].to_vec();
                if be {
                    out.reverse();
                }
                out
            }
            SearchKind::Signature => {
                let text: Vec<_> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
                if !text.len().is_multiple_of(2) {
                    return Err("Enter complete hexadecimal byte pairs.".into());
                }
                let mut bytes = Vec::with_capacity(text.len() / 2);
                for pair in text.chunks_exact(2) {
                    let (mut v, mut m) = (0u8, 0u8);
                    for &c in pair {
                        v <<= 4;
                        m <<= 4;
                        if c != b'?' && c != b'.' {
                            v |= (c as char)
                                .to_digit(16)
                                .ok_or("Use hexadecimal bytes, .. or ??.")?
                                as u8;
                            m |= 15;
                        }
                    }
                    bytes.push(v);
                    mask.push(m);
                }
                if !mask.is_empty() && mask.iter().all(|&b| b == 0) {
                    return Err("Enter at least one known digit.".into());
                }
                bytes
            }
        };
        if data.is_empty() || data.len() > 4096 {
            return Err("Enter between 1 and 4096 search bytes.".into());
        }
        if mask.iter().all(|&n| n == 255) {
            mask.clear();
        }
        Ok(Self {
            data,
            mask,
            fold: kind == SearchKind::String && !case,
        })
    }
    fn matches(&self, window: &[u8]) -> bool {
        if self.fold {
            return window.eq_ignore_ascii_case(&self.data);
        }
        if self.mask.is_empty() {
            return window == self.data;
        }
        window
            .iter()
            .zip(&self.data)
            .zip(&self.mask)
            .all(|((&b, &p), &m)| b & m == p)
    }
    pub(super) fn find<R: Read + Seek>(
        &self,
        mut f: R,
        start: u64,
        limit: u64,
        settings: model::WorkerSettings,
    ) -> Result<Option<u64>, String> {
        if self.data.len() as u64 > limit.saturating_sub(start) {
            return Ok(None);
        }
        if self.mask.is_empty() && !self.fold {
            return settings
                .find(f, &self.data, start, limit)
                .map_err(|e| e.to_string());
        }
        let width = self.data.len();
        let chunk = settings.read.clamp(8192, 512 * 1024);
        let mut buf = vec![0; chunk + width - 1];
        let mut pos = start;
        let mut carry = 0;
        f.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
        let anchor = self.mask.iter().position(|&m| m == 255);
        while pos < limit {
            let n = (limit - pos).min(chunk as u64) as usize;
            f.read_exact(&mut buf[carry..carry + n])
                .map_err(|e| e.to_string())?;
            let filled = carry + n;
            let block = &buf[..filled];
            if filled >= width {
                let count = filled - width + 1;
                let found = if let Some(i) = anchor {
                    memchr::memchr_iter(self.data[i], &block[i..i + count])
                        .find(|&at| self.matches(&block[at..at + width]))
                } else if self.fold {
                    memchr::memchr2_iter(
                        self.data[0].to_ascii_lowercase(),
                        self.data[0].to_ascii_uppercase(),
                        &block[..count],
                    )
                    .find(|&at| self.matches(&block[at..at + width]))
                } else {
                    block.windows(width).position(|w| self.matches(w))
                };
                if let Some(at) = found {
                    return Ok(Some(pos - carry as u64 + at as u64));
                }
            }
            carry = (width - 1).min(filled);
            buf.copy_within(filled - carry..filled, 0);
            pos += n as u64;
        }
        Ok(None)
    }
}
type SearchReply = Arc<Mutex<Receiver<Result<Option<u64>, String>>>>;
#[derive(Clone, Default)]
pub(super) struct DialogState {
    pub popup: Option<Popup>,
    focus: bool,
    hex: bool,
    address: String,
    pub kind: SearchKind,
    term: String,
    wide: bool,
    match_case: bool,
    width: usize,
    big: bool,
    from_start: bool,
    last: Option<Pattern>,
    found: Option<u64>,
    worker: Option<SearchReply>,
    preview: String,
}
impl DialogState {
    pub fn busy(&self) -> bool {
        self.worker.is_some()
    }
}
fn go_number(s: &str, hex: bool) -> Option<u64> {
    let s = s.trim().replace(':', "");
    let explicit = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"));
    u64::from_str_radix(
        explicit.unwrap_or(&s),
        if hex || explicit.is_some() { 16 } else { 10 },
    )
    .ok()
}
fn button(ui: &mut Ui, r: Rect, name: &str, enabled: bool) -> bool {
    match viewer_icon(name) {
        Some(icon) => widgets::icon_button(ui, r, icon, name, enabled),
        None => widgets::button(ui, r, name, enabled),
    }
    .clicked()
}
fn edit(ui: &mut Ui, r: Rect, value: &mut String, focus: &mut bool, center: bool) {
    widgets::inside(ui, r, "asm-edit", |ui| {
        let mut result = egui::TextEdit::singleline(value)
            .desired_width(r.width())
            .char_limit(12288)
            .horizontal_align(if center {
                egui::Align::Center
            } else {
                egui::Align::Min
            })
            .vertical_align(egui::Align::Center)
            .min_size(r.size())
            .font(egui::TextStyle::Monospace)
            .show(ui);
        if *focus {
            result.response.request_focus();
            let a = egui::text::CCursor::new(0);
            let b = egui::text::CCursor::new(value.chars().count());
            result
                .state
                .cursor
                .set_char_range(Some(egui::text::CCursorRange::two(a, b)));
            result.state.store(ui.ctx(), result.response.id);
            *focus = false;
        }
    });
}
impl Page {
    fn show_go(&mut self, addr: bool) {
        let at = self.pos.selection().0;
        let n = if addr {
            self.map.address(at).unwrap_or_default()
        } else {
            at
        };
        self.tools.address = format!("{n:016x}");
        self.tools.hex = true;
        self.tools.focus = true;
        self.tools.popup = Some(if addr { Popup::Address } else { Popup::Offset });
    }
    fn go_body(&mut self, ui: &mut Ui, addr: bool, close: &mut bool) {
        let base = ui.available_rect_before_wrap();
        let x = base.left();
        let y = base.top();
        let w = base.width();
        let tx = x + 11.;
        // The single-line editor may consume Enter while handing off focus.
        // Observe it before the editor so the default button still submits.
        let by_enter = ui.input(|i| i.key_pressed(Key::Enter));
        ui.painter().text(
            pos2(tx, y + 22.),
            Align2::LEFT_CENTER,
            if addr { "Virtual address:" } else { "Offset:" },
            FontId::proportional(12.),
            widgets::TEXT,
        );
        edit(
            ui,
            rect(x + 98., y + 11., w - 109., 24.),
            &mut self.tools.address,
            &mut self.tools.focus,
            true,
        );
        let value = go_number(&self.tools.address, self.tools.hex);
        let toggled = widgets::inside(ui, rect(tx, y + 45., 200., 19.), "asm-hex", |ui| {
            ui.checkbox(&mut self.tools.hex, "Use hexadecimal")
                .changed()
        });
        if toggled && let Some(n) = value {
            self.tools.address = if self.tools.hex {
                format!("{n:016x}")
            } else {
                n.to_string()
            };
        }
        let target = value.and_then(|n| {
            if addr {
                self.map.offset(n)
            } else {
                (n < self.map.len).then_some(n)
            }
        });
        let tip = if addr {
            "Enter an address backed by mapped data.".into()
        } else {
            format!(
                "Enter a file offset between 0 and 0x{:x}.",
                self.map.len.saturating_sub(1)
            )
        };
        let msg = match (value, target) {
            (Some(n), Some(_)) => format!("Ready to go to 0x{n:x}."),
            (Some(_), None) => "Location is outside the mapped data.".into(),
            _ => "Enter a valid number.".into(),
        };
        for (dy, text, ok) in [(81., tip, true), (104., msg, target.is_some())] {
            ui.painter().text(
                pos2(tx, y + dy),
                Align2::LEFT_CENTER,
                text,
                FontId::proportional(12.),
                if ok { widgets::TEXT } else { Color32::DARK_RED },
            );
        }
        let bottom = base.bottom() - 32.;
        let go = button(
            ui,
            rect(base.right() - 177., bottom, 80., 21.),
            "Go to",
            target.is_some(),
        ) || by_enter;
        *close |= button(
            ui,
            rect(base.right() - 91., bottom, 80., 21.),
            "Cancel",
            true,
        );
        if go && let Some(n) = target {
            self.jump(n, 1);
            *close = true;
        }
    }
    fn open_find(&mut self, kind: SearchKind) {
        self.tools.popup = Some(Popup::Find);
        self.tools.kind = kind;
        self.tools.focus = true;
        if self.tools.width == 0 {
            self.tools.width = 4;
        }
    }
    fn find_body(
        &mut self,
        ui: &mut Ui,
        ctx: &egui::Context,
        r: &Report,
        prefs: &Preferences,
        close: &mut bool,
    ) {
        let base = ui.available_rect_before_wrap();
        let x = base.left() + 11.;
        let y = base.top() + 11.;
        let width = base.width() - 22.;
        let by_enter = ui.input(|i| i.key_pressed(Key::Enter));
        widgets::inside(ui, rect(x, y, width, 23.), "asm-search-mode", |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tools.kind, SearchKind::String, "String");
                ui.selectable_value(&mut self.tools.kind, SearchKind::Signature, "Signature");
                ui.selectable_value(&mut self.tools.kind, SearchKind::Value, "Value");
            });
        });
        edit(
            ui,
            rect(x, y + 30., width, 24.),
            &mut self.tools.term,
            &mut self.tools.focus,
            false,
        );
        widgets::inside(ui, rect(x, y + 60., width, 31.), "asm-search-flags", |ui| {
            ui.horizontal(|ui| match self.tools.kind {
                SearchKind::String => {
                    ui.checkbox(&mut self.tools.wide, "Unicode");
                    ui.checkbox(&mut self.tools.match_case, "Match case");
                }
                SearchKind::Value => {
                    egui::ComboBox::from_id_salt("asm-number")
                        .selected_text(format!("uint{}", self.tools.width * 8))
                        .show_ui(ui, |ui| {
                            for n in [1, 2, 4, 8] {
                                ui.selectable_value(
                                    &mut self.tools.width,
                                    n,
                                    format!("uint{}", n * 8),
                                );
                            }
                        });
                    ui.checkbox(&mut self.tools.big, "Big endian");
                }
                SearchKind::Signature => {
                    ui.label("Hexadecimal pairs. Use .. for any byte.");
                }
            });
        });
        widgets::inside(ui, rect(x, y + 88., width, 22.), "asm-from-start", |ui| {
            ui.checkbox(&mut self.tools.from_start, "From the beginning")
        });
        let pat = Pattern::parse(
            self.tools.kind,
            &self.tools.term,
            self.tools.wide,
            self.tools.match_case,
            self.tools.width,
            self.tools.big,
        );
        if let Err(message) = &pat
            && !self.tools.term.is_empty()
        {
            ui.painter().text(
                pos2(x, y + 122.),
                Align2::LEFT_CENTER,
                message,
                FontId::proportional(12.),
                Color32::DARK_RED,
            );
        }
        let ok = button(
            ui,
            rect(base.right() - 177., base.bottom() - 34., 80., 23.),
            "Find",
            pat.is_ok(),
        ) || by_enter;
        *close |= button(
            ui,
            rect(base.right() - 91., base.bottom() - 34., 80., 23.),
            "Cancel",
            true,
        );
        if ok && let Ok(pattern) = pat {
            let start = if self.tools.from_start {
                0
            } else {
                self.pos.selection().0
            };
            self.start_find(ctx, r, prefs, pattern, start);
            *close = true;
        }
    }
    fn start_find(
        &mut self,
        ctx: &egui::Context,
        r: &Report,
        prefs: &Preferences,
        pattern: Pattern,
        start: u64,
    ) {
        if self.tools.busy() {
            return;
        }
        self.error = None;
        self.tools.last = Some(pattern.clone());
        self.tools.found = None;
        let path = r.path.clone();
        let stamp = r.stamp;
        let settings = prefs.worker_settings();
        let wake = ctx.clone();
        let viewport = ctx.viewport_id();
        let (tx, rx) = mpsc::channel();
        let job = std::thread::Builder::new()
            .name("disasm-find".into())
            .spawn(move || {
                let result = (|| {
                    let file = stamp.checked_file(&path)?;
                    let found = pattern.find(file, start, stamp.len, settings)?;
                    if model::Stamp::from_path(&path)? != stamp {
                        return Err("File changed. Rescan before finding bytes.".into());
                    }
                    Ok(found)
                })();
                let _ = tx.send(result);
                wake.request_repaint_of(viewport);
                wake.request_repaint_of(egui::ViewportId::ROOT);
            });
        match job {
            Ok(_) => self.tools.worker = Some(Arc::new(Mutex::new(rx))),
            Err(e) => self.error = Some(e.to_string()),
        }
    }
    pub(super) fn poll_search(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.tools.worker else {
            return;
        };
        let result = rx
            .lock()
            .map_err(|_| TryRecvError::Disconnected)
            .and_then(|r| r.try_recv());
        if let Err(TryRecvError::Empty) = result {
            ctx.request_repaint_after(Duration::from_millis(100));
            return;
        }
        self.tools.worker = None;
        match result {
            Ok(Ok(Some(at))) => {
                let n = self.tools.last.as_ref().map_or(1, |p| p.data.len()) as u64;
                self.jump(at, n);
                self.tools.found = Some(at);
            }
            Ok(Ok(None)) => self.error = Some("Nothing found.".into()),
            Ok(Err(e)) => self.error = Some(e),
            Err(_) => self.error = Some("Search stopped before it could finish.".into()),
        }
    }
    fn find_next(&mut self, ctx: &egui::Context, r: &Report, prefs: &Preferences) {
        let Some(pattern) = self.tools.last.clone() else {
            self.open_find(SearchKind::String);
            return;
        };
        let at = self
            .tools
            .found
            .unwrap_or(self.pos.selection().0)
            .saturating_add(1);
        self.start_find(ctx, r, prefs, pattern, at);
    }
    fn exact_bytes(&self, r: &Report) -> Result<String, String> {
        let (off, n) = self.selection();
        if n > CLIP_LIMIT {
            return Err("Select at most 4 MiB to copy as hexadecimal text.".into());
        }
        let bytes = checked_bytes(r, off, n as usize)?;
        let mut out = String::with_capacity(bytes.len() * 2);
        use std::fmt::Write as _;
        for b in bytes {
            let _ = write!(out, "{b:02x}");
        }
        Ok(out)
    }
    fn signature(&mut self, r: &Report) {
        let (_, n) = self.selection();
        if n > 65536 {
            self.error = Some("Select at most 65536 bytes for the signature preview.".into());
            return;
        }
        match self.exact_bytes(r) {
            Ok(text) => {
                self.tools.preview = text;
                self.tools.popup = Some(Popup::Signature);
            }
            Err(e) => self.error = Some(e),
        }
    }
    fn dump(&mut self, r: &Report) -> Result<(), String> {
        let (off, n) = self.selection();
        let Some(path) = rfd::FileDialog::new()
            .set_title("Dump to file")
            .add_filter("Binary data", &["bin"])
            .set_file_name(format!("{}.0x{off:x}.bin", r.title()))
            .save_file()
        else {
            return Ok(());
        };
        if !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("bin"))
        {
            return Err("Choose a new .bin file.".into());
        }
        let mut input = r.stamp.checked_file(&r.path)?;
        input
            .seek(SeekFrom::Start(off))
            .map_err(|e| e.to_string())?;
        let mut dest = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .map_err(|e| e.to_string())?;
        let copied = std::io::copy(&mut input.take(n), &mut dest).map_err(|e| e.to_string())?;
        dest.flush().map_err(|e| e.to_string())?;
        if copied != n || model::Stamp::from_path(&r.path)? != r.stamp {
            return Err("File changed during export. The new dump may be incomplete.".into());
        }
        Ok(())
    }

    fn copy_address(&mut self, ctx: &egui::Context) {
        let at = self.pos.selection().0;
        if let Some(addr) = self.map.address(at) {
            ctx.copy_text(format!("0x{addr:x}"));
        } else {
            self.error = Some("The selected bytes have no virtual address.".into());
        }
    }
    pub(super) fn key(&mut self, ui: &mut Ui, r: &Report, prefs: &Preferences) -> Option<Action> {
        if self.tools.popup.is_some() {
            return None;
        }
        let cmd = |m, k| ui.input_mut(|i| i.consume_key(m, k));
        let shift = ui.input(|i| i.modifiers.shift);
        let last = self.map.len.saturating_sub(1);
        if cmd(Modifiers::COMMAND, Key::F) {
            self.open_find(SearchKind::String);
        } else if cmd(Modifiers::NONE, Key::F3) {
            self.find_next(ui.ctx(), r, prefs);
        } else if cmd(Modifiers::SHIFT, Key::G) || cmd(Modifiers::NONE, Key::S) {
            self.signature(r);
        } else if cmd(Modifiers::COMMAND, Key::G) || cmd(Modifiers::NONE, Key::G) {
            self.show_go(true);
        } else if cmd(Modifiers::NONE, Key::E) {
            self.jump(self.map.entry, 1);
        } else if cmd(Modifiers::COMMAND, Key::D) {
            self.error = self.dump(r).err();
        } else if cmd(Modifiers::COMMAND, Key::A) {
            self.pos.anchor = 0;
            self.pos.caret = last;
            self.anchor_row = Some((0, 0));
        } else if ui.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy))) {
            self.copy_address(ui.ctx());
        } else if cmd(Modifiers::ALT, Key::ArrowLeft) {
            self.visit(false);
        } else if cmd(Modifiers::ALT, Key::ArrowRight) {
            self.visit(true);
        } else if ui.input(|i| i.key_pressed(Key::Home)) {
            self.jump(0, 1);
        } else if ui.input(|i| i.key_pressed(Key::End)) {
            self.scroll(r, prefs, last);
            self.select(self.pos.first, last, shift);
        } else if cmd(Modifiers::NONE, Key::PageDown) {
            self.scroll(r, prefs, self.pos.first.saturating_add(10));
        } else if cmd(Modifiers::NONE, Key::PageUp) {
            self.scroll(r, prefs, self.pos.first.saturating_sub(10));
        } else if ui.input(|i| i.key_pressed(Key::ArrowDown)) {
            self.step(r, prefs, true, shift);
        } else if ui.input(|i| i.key_pressed(Key::ArrowUp)) {
            self.step(r, prefs, false, shift);
        } else if cmd(Modifiers::NONE, Key::ArrowLeft) {
            self.horizontal = (self.horizontal - 20.).max(0.);
        } else if cmd(Modifiers::NONE, Key::ArrowRight) {
            self.horizontal += 20.;
        } else if cmd(Modifiers::NONE, Key::Enter)
            && let Some(n) = self
                .records
                .iter()
                .find(|row| self.pos.overlaps(row))
                .and_then(|row| row.target)
        {
            self.go_to_target(n);
        }
        None
    }
    pub(super) fn menu(
        &mut self,
        ui: &mut Ui,
        r: &Report,
        row: &Row,
        prefs: &Preferences,
    ) -> Option<Action> {
        let mut action = None;
        ui.set_min_width(188.);
        ui.spacing_mut().interact_size.y = 22.;
        ui.spacing_mut().item_spacing.y = 0.;
        viewer_group(ui, "Go to", |ui| {
            if viewer_item(ui, "Virtual address", "G", true) {
                self.show_go(true);
                ui.close_menu();
            }
            if viewer_item(ui, "Offset", "", true) {
                self.show_go(false);
                ui.close_menu();
            }
            if viewer_item(ui, "Entry point", "E", true) {
                self.jump(self.map.entry, 1);
                ui.close_menu();
            }
            if let Some(n) = row.target
                && ui.button(format!("0x{n:x}")).clicked()
            {
                self.go_to_target(n);
                ui.close_menu();
            }
            if !self.map.segments.is_empty() {
                viewer_group(ui, "Regions", |ui| {
                    let map = self.map.clone();
                    egui::ScrollArea::vertical()
                        .max_height(280.)
                        .show(ui, |ui| {
                            for s in &map.segments {
                                if ui.button(&s.name).clicked() {
                                    self.jump(s.start, 1);
                                    ui.close_menu();
                                }
                            }
                        });
                });
            }
        });
        viewer_group(ui, "Copy", |ui| {
            if viewer_item(ui, "Address", "Ctrl+C", row.addr.is_some()) {
                self.copy_address(ui.ctx());
                ui.close_menu();
            }
            if viewer_item(ui, "Offset", "", true) {
                ui.ctx()
                    .copy_text(format!("0x{:x}", self.pos.selection().0));
                ui.close_menu();
            }
            if viewer_item(ui, "Data", "", true) {
                match self.exact_bytes(r) {
                    Ok(s) => ui.ctx().copy_text(s),
                    Err(e) => self.error = Some(e),
                }
                ui.close_menu();
            }
            if viewer_item(ui, "Opcode", "", true) {
                ui.ctx().copy_text(row.code.clone());
                ui.close_menu();
            }
        });
        viewer_group(ui, "Find", |ui| {
            for (name, shortcut, k) in [
                ("String", "Ctrl+F", SearchKind::String),
                ("Signature", "", SearchKind::Signature),
                ("Value", "", SearchKind::Value),
            ] {
                if viewer_item(ui, name, shortcut, true) {
                    self.open_find(k);
                    ui.close_menu();
                }
            }
            if viewer_item(ui, "Next", "F3", self.tools.last.is_some()) {
                self.find_next(ui.ctx(), r, prefs);
                ui.close_menu();
            }
        });
        if viewer_item(ui, "Dump to file", "Ctrl+D", true) {
            self.error = self.dump(r).err();
            ui.close_menu();
        }
        if viewer_item(ui, "Signature", "Shift+G", true) {
            self.signature(r);
            ui.close_menu();
        }
        viewer_group(ui, "Hex", |ui| {
            if viewer_item(ui, "Signature", "S", true) {
                self.signature(r);
                ui.close_menu();
            }
            if viewer_item(ui, "Select all", "Ctrl+A", true) {
                self.pos.anchor = 0;
                self.pos.caret = self.map.len.saturating_sub(1);
                ui.close_menu();
            }
        });
        viewer_group(ui, "Follow in", |ui| {
            if viewer_item(ui, "Hex", "", true) {
                action = Some(Action::OpenHex(self.pos.selection().0));
                ui.close_menu();
            }
        });
        action
    }
    pub(super) fn popup(&mut self, ctx: &egui::Context, r: &Report, prefs: &Preferences) {
        let Some(kind) = self.tools.popup else {
            return;
        };
        let (title, size) = match kind {
            Popup::Address => ("Go to Virtual Address", vec2(440., 152.)),
            Popup::Offset => ("Go to Offset", vec2(440., 152.)),
            Popup::Find => ("Find", vec2(454., 188.)),
            Popup::Signature => ("Hex signature", vec2(525., 217.)),
        };
        let id = egui::ViewportId::from_hash_of(("assembly-pop", title));
        let mut builder = egui::ViewportBuilder::default()
            .with_title(title)
            .with_app_id("BinaryFacet")
            .with_inner_size(size)
            .with_drag_and_drop(false)
            .with_taskbar(false)
            .with_resizable(false)
            .with_active(true)
            .with_minimize_button(false)
            .with_maximize_button(false)
            .with_clamp_size_to_monitor_size(true);
        if let Some(frame) = ctx.input(|i| i.viewport().outer_rect) {
            builder = builder.with_position(frame.center() - size * 0.5);
        }
        let mut close = false;
        ctx.show_viewport_immediate(id, builder, |child, class| {
            if child.input(|i| {
                i.key_pressed(Key::Escape)
                    || class != egui::ViewportClass::Embedded && i.viewport().close_requested()
            }) {
                close = true;
                return;
            }
            let mut draw = |ui: &mut Ui| match kind {
                Popup::Address | Popup::Offset => {
                    self.go_body(ui, kind == Popup::Address, &mut close)
                }
                Popup::Find => self.find_body(ui, ctx, r, prefs, &mut close),
                Popup::Signature => {
                    let a = ui.available_rect_before_wrap().shrink(11.);
                    widgets::inside(ui, a, "asm-readonly-signature", |ui| {
                        ui.label("Selected bytes:");
                        egui::ScrollArea::vertical()
                            .max_height(118.)
                            .show(ui, |ui| {
                                ui.add(
                                    egui::TextEdit::multiline(&mut self.tools.preview.as_str())
                                        .font(egui::TextStyle::Monospace)
                                        .desired_width(a.width() - 18.)
                                        .desired_rows(5),
                                );
                            });
                        if button(
                            ui,
                            rect(a.right() - 166., a.bottom() - 23., 80., 23.),
                            "Copy",
                            true,
                        ) {
                            ui.ctx().copy_text(self.tools.preview.clone());
                        }
                        close |= button(
                            ui,
                            rect(a.right() - 80., a.bottom() - 23., 80., 23.),
                            "Close",
                            true,
                        );
                    });
                }
            };
            if class == egui::ViewportClass::Embedded {
                egui::Modal::new(egui::Id::new(title)).show(child, |ui| {
                    ui.set_min_size(size);
                    ui.set_max_size(size);
                    draw(ui);
                });
            } else {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().fill(widgets::WINDOW))
                    .show(child, draw);
            }
        });
        if close {
            self.tools.popup = None;
            ctx.request_repaint();
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
    }
}
