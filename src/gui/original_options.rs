// Deliberate draft/commit boundary: Esc, Cancel, and title-bar close do not
// mutate either the scanner options or the current user's file associations.
// Geometry follows the measured 509 x 722, 96-dpi Windows Fusion window.
const OPTION_PAGES: [&str; 10] = [
    "Appearance",
    "File",
    "Fonts",
    "Features",
    "Scan",
    "Signatures",
    "Hex",
    "Disasm",
    "Online tools",
    "Info",
];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OptionModal {
    Restore,
    Fonts(usize, preferences::Face),
    Colors(bool),
    Windows,
}
struct OptionsDraft {
    page: usize,
    flags: Flags,
    engine: Engine,
    top: bool,
    history: bool,
    last_dir: bool,
    scan_open: bool,
    format: bool,
    hide: bool,
    sort: bool,
    highlight: bool,
    custom: Option<PathBuf>,
    use_custom: bool,
    prefs: preferences::Preferences,
    shell: integration::Settings,
    previous: integration::Settings,
    modal: Option<OptionModal>,
    error: Option<String>,
    splitter: f32,
}
impl OptionsDraft {
    fn new(c: &Classic, options: &Flags, shell: integration::Settings) -> Self {
        Self {
            page: 1,
            flags: options.clone(),
            engine: c.engine,
            top: c.stay_on_top,
            history: c.remember_recent,
            last_dir: c.save_last_directory,
            scan_open: c.scan_after_open,
            format: c.format_results,
            hide: c.hide_unknown,
            sort: c.sort_results,
            highlight: c.highlight,
            custom: c.custom_path.clone(),
            use_custom: options.custom_db.is_some() || c.custom_path.is_none(),
            prefs: c.preferences.clone(),
            shell,
            previous: shell,
            modal: None,
            error: None,
            splitter: 170.,
        }
    }
    fn restore(&mut self) {
        let page = self.page;
        let splitter = self.splitter;
        let mut classic = Classic::default();
        let mut flags = Flags::default();
        profile::Profile::default().apply(&mut classic, &mut flags);
        // Restore application preferences only. Windows integration remains
        // untouched unless explicitly toggled and confirmed by the operator.
        *self = Self::new(&classic, &flags, self.previous);
        self.page = page;
        self.splitter = splitter;
    }
    fn apply(mut self, c: &mut Classic, options: &mut Flags, ctx: &egui::Context) -> bool {
        let changed = c.engine != self.engine
            || (self.engine == Engine::Yara && options.yara_dir != self.flags.yara_dir);
        c.stay_on_top = self.top;
        c.remember_recent = self.history;
        c.save_last_directory = self.last_dir;
        if !self.history {
            c.recent.clear();
        }
        if !self.last_dir {
            c.last_directory = None;
        }
        c.scan_after_open = self.scan_open;
        c.format_results = self.format;
        c.hide_unknown = self.hide;
        c.sort_results = self.sort;
        c.highlight = self.highlight;
        c.custom_path = self.custom;
        self.prefs.sanitize();
        if self.prefs.fonts != c.preferences.fonts {
            self.prefs.configure(ctx);
        }
        c.preferences = self.prefs;
        c.tree = tree::Tree::default();
        self.flags.custom_db = if self.use_custom {
            c.custom_path.clone()
        } else {
            None
        };
        self.flags.nfd_sort = self.sort;
        c.engine = self.engine;
        c.engine.apply(&mut self.flags);
        *options = self.flags;
        changed
    }
    fn scan_settings(&mut self, ui: &mut Ui, icons: &Icons, layout: OptionsLayout) {
        let r = layout;
        r.check(ui, 0., 0., "Scan after open", &mut self.scan_open);
        r.group(ui, 26., 156., "Flags");
        let s = &mut self.flags.signature_options;
        r.check(ui, 4., 49., "Recursive scan", &mut s.recursive);
        r.check(ui, 112., 49., "Aggressive scan", &mut s.aggressive);
        r.check(ui, 4., 76., "Deep scan", &mut s.deep);
        r.check(ui, 112., 76., "Verbose", &mut s.verbose);
        r.check(ui, 4., 103., "Heuristic scan", &mut s.heuristic);
        r.check(ui, 112., 103., "All types", &mut self.flags.all_types);
        r.check(ui, 4., 130., "Resources", &mut s.resources);
        r.check(ui, 112., 130., "Archives", &mut s.archives);
        r.check(ui, 4., 157., "Overlay", &mut s.overlay);
        r.check(ui, 0., 188., "Format result", &mut self.format);
        r.check(ui, 0., 215., "Profiling", &mut self.prefs.profiling);
        r.check(ui, 0., 242., "Hide unknown", &mut self.hide);
        r.check(ui, 0., 269., "Sort", &mut self.sort);
        r.check(ui, 0., 296., "Use cache", &mut self.prefs.cache);
        r.check(ui, 0., 321., "Highlight", &mut self.highlight);
        if r.colors(ui, icons, 342., self.highlight) {
            self.modal = Some(OptionModal::Colors(false));
        }
        let field = r.group(ui, 381., 50., "Scan");
        widgets::combo(ui, field, "scan-engine", self.engine.label(), |ui| {
            for value in [Engine::Automatic, Engine::Die, Engine::Nfd, Engine::Yara] {
                ui.selectable_value(&mut self.engine, value, value.label());
            }
        });
        let db = r.group(ui, 438., 77., "Database");
        let defaults = Flags::default();
        let default = defaults.db_dir;
        let default_custom = default.parent().unwrap_or(Path::new(".")).join("db_custom");
        r.picker(
            ui,
            icons,
            db,
            "Database",
            &mut self.flags.db_dir,
            &default,
            "$data/db",
            false,
        );
        if r.update(ui, icons, 488., &mut self.prefs.db_update_url, "Check") {
            self.check_url(ui, &self.prefs.db_update_url.clone());
        }
        let custom_box = r.at(0., 540., r.w, 32.);
        widgets::border(ui, custom_box);
        r.check(ui, 1., 519., "Custom database", &mut self.use_custom);
        let mut custom = self
            .custom
            .clone()
            .unwrap_or_else(|| default_custom.clone());
        let shown = custom_box.shrink(4.);
        if r.picker(
            ui,
            icons,
            shown,
            "Custom database",
            &mut custom,
            &default_custom,
            "$data/db_custom",
            !self.use_custom,
        ) || (self.use_custom && custom.is_dir())
        {
            self.custom = Some(custom);
        }
        let yara = r.group(ui, 577., 79., "YARA");
        r.picker(
            ui,
            icons,
            yara,
            "YARA rules",
            &mut self.flags.yara_dir,
            &defaults.yara_dir,
            if cfg!(strata_local_yara) {
                "$data/yara_rules"
            } else {
                "Format rules (default)"
            },
            false,
        );
        if r.update(ui, icons, 629., &mut self.prefs.yara_update_url, "Check") {
            self.check_url(ui, &self.prefs.yara_update_url.clone());
        }
    }
    fn check_url(&mut self, ui: &Ui, url: &str) {
        // Never start a fetch simply by selecting this tab. The URL is
        // editable and opened only by the explicit Check / Update action.
        match reqwest::Url::parse(url) {
            Ok(parsed)
                if parsed.scheme() == "https"
                    && parsed.host_str().is_some()
                    && parsed.username().is_empty()
                    && parsed.password().is_none() =>
            {
                ui.ctx()
                    .open_url(egui::OpenUrl::new_tab(parsed.to_string()))
            }
            _ => self.error = Some("Enter a valid HTTPS release URL without credentials.".into()),
        }
    }
    fn pane(&mut self, ui: &mut Ui, icons: &Icons, r: OptionsLayout) {
        use preferences::{FILE_SIZES, READ_SIZES, ROLES};
        match self.page {
            0 => {
                r.check(ui, 0., 0., "Stay on top", &mut self.top);
                r.check(ui, 0., 27., "Single application", &mut self.prefs.single);
                for (y, key, value) in [(55., "Style", "Fusion"), (116., "QSS", "Default")] {
                    let inner = r.group(ui, y, if key == "Style" { 54. } else { 50. }, key);
                    widgets::combo(
                        ui,
                        Rect::from_min_size(inner.min, vec2(inner.width(), 23.)),
                        key,
                        value,
                        |ui| {
                            let _ = ui.selectable_label(true, value);
                        },
                    );
                }
                let inner = r.group(ui, 173., 50., "Language");
                let current = self.prefs.language.clone();
                widgets::combo(ui, inner, "option-language", &current, |ui| {
                    for name in ["System", "English"] {
                        ui.selectable_value(&mut self.prefs.language, name.to_owned(), name);
                    }
                });
            }
            1 => {
                for (index, (label, state)) in [
                    ("Save last directory", &mut self.last_dir),
                    ("Save backup", &mut self.prefs.save_backup),
                    ("Save history", &mut self.history),
                ]
                .into_iter()
                .enumerate()
                {
                    r.check(ui, 0., 9. + 27. * index as f32, label, state);
                }
                #[cfg(windows)]
                {
                    let allowed = self.shell.available;
                    ui.add_enabled_ui(allowed, |ui| {
                        r.check(ui, 0., 90., "Add to context menu", &mut self.shell.menu);
                        r.check(
                            ui,
                            0.,
                            117.,
                            "Set system environment variable",
                            &mut self.shell.path,
                        );
                    });
                    if !allowed {
                        ui.painter().text(
                            r.at(0., 148., r.w, 24.).left_center(),
                            Align2::LEFT_CENTER,
                            "Windows preferences unavailable.",
                            widgets::controls(ui),
                            widgets::DISABLED,
                        );
                    }
                }
            }
            2 => {
                for (i, title) in ROLES.iter().enumerate() {
                    let inner = r.group(ui, 1. + 57. * i as f32, 50., title);
                    let face = self.prefs.fonts[i];
                    let field = Rect::from_min_size(inner.min, vec2(inner.width() - 29., 23.));
                    r.readonly(ui, field, &face.qt());
                    if icons
                        .button(
                            ui,
                            Rect::from_min_size(
                                inner.min + vec2(inner.width() - 23., 0.),
                                vec2(23., 23.),
                            ),
                            "",
                            "...",
                            true,
                        )
                        .on_hover_text(*title)
                        .clicked()
                    {
                        self.modal = Some(OptionModal::Fonts(i, face));
                    }
                }
            }
            3 => {
                let g = OptionsLayout {
                    x: r.x + 9.,
                    y: r.y + 10.,
                    w: r.w - 18.,
                };
                g.size_combo(
                    ui,
                    0.,
                    "Read buffer size",
                    &mut self.prefs.read_buffer,
                    &READ_SIZES,
                );
                g.size_combo(
                    ui,
                    57.,
                    "File buffer size",
                    &mut self.prefs.file_buffer,
                    &FILE_SIZES,
                );
                g.check(ui, 0., 113., "SSE2", &mut self.prefs.sse2);
                g.check(ui, 0., 140., "AVX2", &mut self.prefs.avx2);
            }
            4 => self.scan_settings(ui, icons, r),
            5 => {
                let db = Flags::default().db_dir;
                let bundled = db.parent().unwrap_or(Path::new(".")).join("signatures");
                let mut path = self
                    .prefs
                    .signature_dir
                    .clone()
                    .unwrap_or_else(|| bundled.clone());
                let inner = r.group(ui, 1., 50., "Search signatures");
                if r.picker(
                    ui,
                    icons,
                    inner,
                    "Search signatures",
                    &mut path,
                    &bundled,
                    "$data/signatures",
                    false,
                ) {
                    self.prefs.signature_dir = (path != bundled).then_some(path);
                }
            }
            6 => {
                r.check(
                    ui,
                    0.,
                    0.,
                    "Show colons in addresses",
                    &mut self.prefs.hex_colons,
                );
            }
            7 => {
                let inner = r.group(ui, 10., 50., "Syntax");
                let selected = self.prefs.disasm_syntax.clone();
                widgets::combo(ui, inner, "disasm-syntax", &selected, |ui| {
                    for name in ["Default", "Intel", "AT&T"] {
                        ui.selectable_value(&mut self.prefs.disasm_syntax, name.to_owned(), name);
                    }
                });
                r.check(ui, 0., 66., "Uppercase", &mut self.prefs.disasm_uppercase);
                r.check(
                    ui,
                    0.,
                    93.,
                    "Show colons in addresses",
                    &mut self.prefs.disasm_colons,
                );
                r.check(ui, 0., 118., "Highlight", &mut self.prefs.disasm_highlight);
                if r.colors(ui, icons, 139., self.prefs.disasm_highlight) {
                    self.modal = Some(OptionModal::Colors(true));
                }
            }
            8 => {
                let inner = r.group(ui, 1., 50., "VirusTotal API key");
                let field = Rect::from_min_size(inner.min, vec2(inner.width() - 86., 23.));
                ui.put(
                    field,
                    egui::TextEdit::singleline(&mut self.prefs.vt_api_key)
                        .password(true)
                        .char_limit(128)
                        .desired_width(field.width())
                        .vertical_align(egui::Align::Center),
                )
                .on_hover_text("Session only. Keys are not written to the settings file.");
                if icons
                    .button(
                        ui,
                        Rect::from_min_size(
                            inner.min + vec2(inner.width() - 80., 0.),
                            vec2(80., 23.),
                        ),
                        "",
                        "Get",
                        true,
                    )
                    .clicked()
                {
                    self.check_url(ui, "https://www.virustotal.com/gui/my-apikey");
                }
            }
            _ => {
                let db = Flags::default().db_dir;
                let bundled = db.parent().unwrap_or(Path::new(".")).join("info");
                let mut path = self
                    .prefs
                    .info_dir
                    .clone()
                    .unwrap_or_else(|| bundled.clone());
                let inner = r.group(ui, 1., 46., "Info");
                if r.picker(
                    ui,
                    icons,
                    inner,
                    "Info database",
                    &mut path,
                    &bundled,
                    "$data/info",
                    false,
                ) {
                    self.prefs.info_dir = (path != bundled).then_some(path);
                }
                r.group(ui, 54., 46., "Info database update URL");
                if r.update(ui, icons, 75., &mut self.prefs.info_update_url, "Update") {
                    self.check_url(ui, &self.prefs.info_update_url.clone());
                }
            }
        }
    }
    fn draw(&mut self, ui: &mut Ui, icons: &Icons) -> Option<bool> {
        let available = ui.available_rect_before_wrap();
        let mut panels = available;
        panels.max.y -= 29.;
        self.splitter = self.splitter.clamp(105., (panels.width() - 212.).max(105.));
        let mut list = panels;
        list.max.x = list.left() + self.splitter;
        let mut detail = panels;
        detail.min.x = list.right() + 4.;
        let mut reply = None;
        let modal = self.modal.is_some() || self.error.is_some();
        let mut scope = ui.new_child(
            egui::UiBuilder::new()
                .id_salt("option-form")
                .max_rect(available),
        );
        if modal {
            scope.disable();
        }
        let handle = Rect::from_min_max(list.right_top(), detail.left_bottom());
        let drag = scope
            .interact(handle, scope.id().with("options-splitter"), Sense::drag())
            .on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
        if drag.dragged() {
            self.splitter += drag.drag_delta().x;
        }
        for y in -2..=2 {
            scope.painter().circle_filled(
                handle.center() + vec2(0., 2. * y as f32),
                0.5,
                Color32::from_gray(174),
            );
        }
        let mut clicked = None;
        body(&mut scope, list, "options-left", |ui| {
            if !modal && ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp)) {
                self.page = self.page.saturating_sub(1);
            }
            if !modal && ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown)) {
                self.page = (self.page + 1).min(OPTION_PAGES.len() - 1);
            }
            for (i, &label) in OPTION_PAGES.iter().enumerate() {
                let (r, response) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 15.), Sense::click());
                if response.clicked() {
                    clicked = Some(i);
                }
                if self.page == i || response.hovered() {
                    ui.painter().rect_filled(
                        r,
                        0,
                        if self.page == i {
                            widgets::HIGHLIGHT
                        } else {
                            widgets::WINDOW
                        },
                    );
                }
                ui.painter().text(
                    r.left_center() + vec2(3., 0.),
                    Align2::LEFT_CENTER,
                    label,
                    widgets::controls(ui),
                    if self.page == i {
                        Color32::WHITE
                    } else {
                        widgets::TEXT
                    },
                );
            }
        });
        if let Some(page) = clicked {
            self.page = page;
        }
        widgets::inside(&mut scope, detail, "options-detail", |ui| {
            ScrollArea::vertical()
                .id_salt(("option", self.page))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let h = match self.page {
                        0 => 224.,
                        1 => 158.,
                        2 => 336.,
                        3 => 180.,
                        4 => 658.,
                        7 => 174.,
                        9 => 102.,
                        _ => 54.,
                    };
                    let layout = OptionsLayout {
                        x: ui.cursor().min.x,
                        y: ui.cursor().min.y,
                        w: ui.available_width(),
                    };
                    ui.set_min_height(h);
                    self.pane(ui, icons, layout);
                });
        });
        let actions = Rect::from_min_size(
            available.left_bottom() - vec2(0., 23.),
            vec2(available.width(), 23.),
        );
        let defaults = Rect::from_min_size(actions.min, vec2(102., 23.));
        if icons
            .button(&mut scope, defaults, "", "Restore Defaults...", true)
            .clicked()
        {
            self.modal = Some(OptionModal::Restore);
        }
        let cancel = Rect::from_min_size(actions.right_top() - vec2(80., 0.), vec2(80., 23.));
        let ok = cancel.translate(vec2(-86., 0.));
        if icons
            .button(&mut scope, cancel, "", "Cancel", true)
            .clicked()
        {
            reply = Some(false);
        }
        let accept = icons.button(&mut scope, ok, "", "OK", true);
        scope.painter().rect_stroke(
            ok,
            3,
            Stroke::new(1.0_f32, widgets::HIGHLIGHT),
            egui::StrokeKind::Inside,
        );
        if accept.clicked()
            || (!modal
                && !ui.memory(|m| m.any_popup_open())
                && ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter)))
        {
            if self.shell != self.previous {
                self.modal = Some(OptionModal::Windows);
            } else {
                reply = Some(true);
            }
        }
        if let Some(kind) = self.modal {
            let mut closed = false;
            let name = match kind {
                OptionModal::Restore => "Restore Defaults",
                OptionModal::Fonts(..) => "Font",
                OptionModal::Colors(_) => "Colors",
                OptionModal::Windows => "Windows integration",
            };
            egui::Window::new(name).id(ui.id().with("options-modal")).collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER,vec2(0.,0.)).show(ui.ctx(),|ui|{
                ui.set_max_width(375.);
                match kind {
                    OptionModal::Restore=>{
                        ui.label("Restore the default settings?");
                        ui.horizontal(|ui|{
                            if ui.button("Yes").clicked(){self.restore();closed=true;}
                            if ui.button("No").clicked(){closed=true;}
                        });
                    }
                    OptionModal::Fonts(index,mut face)=>{
                        ui.label(preferences::ROLES[index]);
                        ui.horizontal(|ui|{
                            egui::ComboBox::from_id_salt("font").selected_text(preferences::FACE_NAMES[face.family]).show_ui(ui,|ui|{
                                for (i,name) in preferences::FACE_NAMES.iter().enumerate(){ui.selectable_value(&mut face.family,i,*name);}
                            });
                            ui.add(egui::DragValue::new(&mut face.points).range(6..=24).suffix(" pt"));
                        });
                        self.modal=Some(OptionModal::Fonts(index,face));
                        ui.horizontal(|ui|{
                            if ui.button("OK").clicked(){self.prefs.fonts[index]=face;closed=true;}
                            if ui.button("Cancel").clicked(){closed=true;}
                        });
                    }
                    OptionModal::Colors(disasm)=>{
                        let colors=if disasm{&mut self.prefs.disasm_colors}else{&mut self.prefs.scan_colors};
                        let keys:&[&str]=if disasm{&["Opcode","Regs","Numbers","call","ret","push","pop","nop","jmp","cond_jmp","int3"]}else{
                            &["operation system","virtual machine","platform","dos extender","language","compiler","linker","library","tool","protection","protector","packer","crypter","obfuscator","format","archive","sfx","installer","debug data","author","certificate","game engine","virus","trojan","malware","other"]
                        };
                        ScrollArea::vertical().max_height(380.).show(ui,|ui|{
                            egui::Grid::new("opt-colors").show(ui,|ui|{
                                for &key in keys{
                                    ui.label(key);
                                    let base=if disasm{match key {"Regs"=>[150,0,0],"Numbers"=>[0,120,0],"cond_jmp"=>[30,140,30],_=>disasm::group(key).1}}else{tree::default_color(key)};
                                    let mut rgb=colors.get(key).copied().unwrap_or(base);
                                    if ui.color_edit_button_srgb(&mut rgb).changed(){colors.insert(key.into(),rgb);}
                                    if ui.small_button("Reset").clicked(){colors.remove(key);}
                                    ui.end_row();
                                }
                            });
                        });
                        if ui.button("OK").clicked(){closed=true;}
                    }
                    OptionModal::Windows=>{
                        ui.label("Apply these changes to your Windows account?");
                        if self.shell.menu!=self.previous.menu{
                            ui.label(if self.shell.menu {"Add BinaryFacet to the file context menu."}else{"Remove this installation's file context-menu entry."});
                        }
                        if self.shell.path!=self.previous.path{
                            ui.label(if self.shell.path {"Append this application directory to your user PATH. This can affect command lookup in newly opened terminals."}else{"Remove this application directory from your user PATH."});
                        }
                        if let Ok(path)=std::env::current_exe(){ ui.label(path.display().to_string()); }
                        ui.horizontal(|ui|{
                            if ui.button("Apply").clicked(){
                                match integration::apply(self.previous,self.shell){
                                    Ok(())=>reply=Some(true),
                                    Err(e)=>{self.error=Some(e);self.previous=integration::read();},
                                }
                                closed=true;
                            }
                            if ui.button("Cancel").clicked(){closed=true;}
                        });
                    }
                }
            });
            if closed {
                self.modal = None;
            }
        }
        if let Some(msg) = self.error.clone() {
            egui::Window::new("Error")
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, vec2(0., 0.))
                .show(ui.ctx(), |ui| {
                    ui.set_max_width(380.);
                    ui.label(msg);
                    if ui.button("OK").clicked() {
                        self.error = None;
                    }
                });
        }
        ui.advance_cursor_after_rect(available);
        reply
    }
}
#[derive(Clone, Copy)]
struct OptionsLayout {
    x: f32,
    y: f32,
    w: f32,
}
impl OptionsLayout {
    fn at(self, x: f32, y: f32, width: f32, height: f32) -> Rect {
        widgets::rect(self.x + x, self.y + y, width, height)
    }
    fn group(self, ui: &Ui, y: f32, height: f32, name: &str) -> Rect {
        widgets::group(ui, self.at(0., y, self.w, height), name)
    }
    fn check(self, ui: &mut Ui, x: f32, y: f32, label: &str, checked: &mut bool) {
        let enabled = ui.is_enabled();
        let font = widgets::controls(ui);
        let width = (ui
            .painter()
            .layout_no_wrap(label.to_string(), font.clone(), widgets::TEXT)
            .size()
            .x
            + 21.)
            .min(self.w - x);
        let hit = self.at(x, y, width, 21.);
        let resp = ui.interact(
            hit,
            ui.make_persistent_id(("options-check", label)),
            Sense::click(),
        );
        if enabled && resp.clicked() {
            *checked = !*checked;
        }
        resp.widget_info(|| {
            egui::WidgetInfo::selected(egui::WidgetType::Checkbox, enabled, *checked, label)
        });
        let border = if resp.hovered() || resp.has_focus() {
            widgets::HIGHLIGHT
        } else {
            Color32::from_gray(185)
        };
        let mark = self.at(x, y + 4., 14., 14.);
        let p = ui.painter();
        p.rect(
            mark,
            1,
            if enabled {
                Color32::WHITE
            } else {
                widgets::WINDOW
            },
            Stroke::new(1.0_f32, border),
            egui::StrokeKind::Inside,
        );
        let ink = if enabled {
            widgets::TEXT
        } else {
            widgets::DISABLED
        };
        if *checked {
            p.add(egui::Shape::line(
                vec![
                    mark.min + vec2(3.5, 6.),
                    mark.min + vec2(6., 10.),
                    mark.min + vec2(10.5, 3.),
                ],
                Stroke::new(1.75_f32, ink),
            ));
        }
        p.text(
            hit.left_center() + vec2(19., 0.),
            Align2::LEFT_CENTER,
            label,
            font,
            ink,
        );
    }
    fn readonly(self, ui: &mut Ui, r: Rect, text: &str) {
        let response = ui
            .interact(
                r,
                ui.make_persistent_id(("options-value", r.min.x.to_bits(), r.min.y.to_bits())),
                Sense::click(),
            )
            .on_hover_text(text);
        if response.double_clicked() {
            ui.ctx().copy_text(text.to_owned());
        }
        let p = ui.painter();
        p.rect(
            r,
            2,
            Color32::WHITE,
            Stroke::new(1.0_f32, Color32::from_gray(171)),
            egui::StrokeKind::Inside,
        );
        let font = widgets::controls(ui);
        let width = p
            .layout_no_wrap(text.into(), font.clone(), widgets::TEXT)
            .size()
            .x;
        let x = (r.left() + 3.).min(r.right() - 3. - width);
        p.with_clip_rect(r.shrink(1.).intersect(ui.clip_rect()))
            .text(
                pos2(x, r.center().y - 0.5),
                Align2::LEFT_CENTER,
                text,
                font,
                widgets::TEXT,
            );
    }
    fn yara_choices(ui: &mut Ui, current: &mut PathBuf, supplied: &Path, legacy: &Path) -> bool {
        for (dir, label, tip) in [
            (
                supplied,
                if cfg!(strata_local_yara) {
                    "Supplied rules (default)"
                } else {
                    "Format rules (default)"
                },
                if cfg!(strata_local_yara) {
                    "Use the supplied source database."
                } else {
                    "Identify common file formats. Choose ... to use your own local YARA rules folder."
                },
            ),
            (
                legacy,
                "4.1.0 release rules (legacy)",
                "The original beta database has compiler errors. Only completed rules are evaluated.",
            ),
        ] {
            // A public build has no legacy pack unless one was manually
            // installed. Never offer an unavailable profile as a default.
            if dir == legacy && !dir.is_dir() {
                continue;
            }
            if ui
                .selectable_label(current == dir, label)
                .on_hover_text(tip)
                .clicked()
            {
                *current = dir.to_owned();
                ui.close_menu();
                return true;
            }
        }
        false
    }
    fn picker(
        self,
        ui: &mut Ui,
        icons: &Icons,
        inner: Rect,
        name: &str,
        path: &mut PathBuf,
        bundled: &Path,
        alias: &str,
        disabled: bool,
    ) -> bool {
        let mut changed = false;
        let field = Rect::from_min_size(inner.min, vec2((inner.width() - 29.).max(10.), 23.));
        let button = Rect::from_min_size(inner.right_top() - vec2(23., 0.), vec2(23., 23.));
        let legacy = (name == "YARA rules").then(binaryfacet::bundled_yara_dialog_dir);
        if let Some(legacy) = &legacy {
            let shown = if *path == bundled {
                alias.to_owned()
            } else if path == legacy {
                "4.1.0 release rules (legacy)".to_owned()
            } else {
                let name = path.file_name().unwrap_or(path.as_os_str());
                format!("Custom: {}", name.to_string_lossy())
            };
            changed = widgets::combo(ui, field, "yara-profile", &shown, |ui| {
                Self::yara_choices(ui, path, bundled, legacy)
            })
            .unwrap_or(false);
        } else {
            let shown = if *path == bundled {
                alias.to_owned()
            } else {
                path.display().to_string()
            };
            self.readonly(ui, field, &shown);
        }
        let resp = icons
            .button(ui, button, "", "...", !disabled)
            .on_hover_text(format!(
                "{name}: {}\nRight-click for bundled paths.",
                path.display()
            ));
        if !disabled && resp.clicked() {
            let chooser = rfd::FileDialog::new().set_title(name).set_directory(&*path);
            if let Some(dir) = chooser.pick_folder() {
                *path = dir;
                changed = true;
            }
        }
        if !disabled {
            resp.context_menu(|ui| {
                if let Some(legacy) = &legacy {
                    changed |= Self::yara_choices(ui, path, bundled, legacy);
                } else if ui.button(alias).clicked() {
                    *path = bundled.to_path_buf();
                    changed = true;
                    ui.close_menu();
                }
            });
        }
        changed
    }
    fn update(self, ui: &mut Ui, icons: &Icons, y: f32, url: &mut String, label: &str) -> bool {
        let row = self.at(5., y, self.w - 10., 23.);
        let edit = Rect::from_min_size(row.min, vec2(row.width() - 86., 23.));
        let id = ui.make_persistent_id(("edit-url", y.to_bits()));
        let resp = ui.put(
            edit,
            egui::TextEdit::singleline(url)
                .id(id)
                .char_limit(2048)
                .desired_width(edit.width())
                .vertical_align(egui::Align::Center),
        );
        if !resp.has_focus() {
            let p = ui.painter();
            p.rect(
                edit,
                2,
                Color32::WHITE,
                Stroke::new(1.0_f32, Color32::from_gray(171)),
                egui::StrokeKind::Inside,
            );
            let font = widgets::controls(ui);
            let width = p
                .layout_no_wrap(url.clone(), font.clone(), widgets::TEXT)
                .size()
                .x;
            let x = (edit.left() + 3.).min(edit.right() - 3. - width);
            p.with_clip_rect(edit.shrink(1.).intersect(ui.clip_rect()))
                .text(
                    pos2(x, edit.center().y - 0.5),
                    Align2::LEFT_CENTER,
                    url.as_str(),
                    font,
                    widgets::TEXT,
                );
        }
        icons
            .button(
                ui,
                Rect::from_min_size(row.right_top() - vec2(80., 0.), vec2(80., 23.)),
                "",
                label,
                true,
            )
            .clicked()
    }
    fn colors(self, ui: &mut Ui, icons: &Icons, y: f32, enabled: bool) -> bool {
        widgets::border(ui, self.at(1., y, self.w - 1., 32.));
        icons
            .button(ui, self.at(5., y + 4., 80., 23.), "", "Colors", enabled)
            .clicked()
    }
    fn size_combo(self, ui: &mut Ui, y: f32, label: &str, value: &mut usize, sizes: &[usize]) {
        let inner = self.group(ui, y, 50., label);
        let display = |n: usize| {
            if n == 0 {
                String::new()
            } else if n >= 1 << 30 {
                format!("{} GiB", n >> 30)
            } else if n >= 1 << 20 {
                format!("{} MiB", n >> 20)
            } else {
                format!("{} KiB", n >> 10)
            }
        };
        widgets::combo(ui, inner, label, &display(*value), |ui| {
            for &n in sizes {
                ui.selectable_value(value, n, display(n));
            }
        });
    }
}
impl OriginalDialogs {
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    pub(crate) fn options_capture_page(&self) -> usize {
        self.draft.as_ref().map_or(1, |d| d.page)
    }
    pub(crate) fn dismiss_option_modal(&mut self) -> bool {
        if let Some(draft) = self.draft.as_mut() {
            return draft.error.take().is_some() || draft.modal.take().is_some();
        }
        false
    }
    pub(crate) fn cancel_settings(&mut self) {
        self.draft = None;
    }
}
impl Inspector {
    pub(super) fn options_body(&mut self, ctx: &egui::Context) {
        let mut open = true;
        let mut response = None;
        let mut draft = self.classic.original.draft.take().unwrap_or_else(|| {
            OptionsDraft::new(&self.classic, &self.options, integration::read())
        });
        dialog_shell(ctx, "Options", vec2(509., 722.), &mut open, |ui| {
            response = draft.draw(ui, &self.icons);
        });
        self.settings = open && response.is_none();
        if self.settings {
            self.classic.original.draft = Some(draft);
        } else if response == Some(true) {
            let changed = draft.apply(&mut self.classic, &mut self.options, ctx);
            if changed {
                self.set_engine(ctx, self.classic.engine);
            }
        }
    }
}

#[cfg(test)]
mod preference_window_tests {
    use super::*;
    #[test]
    fn yara_profile_switch_rescans_only_when_active_and_ok_is_pressed() {
        let ctx = egui::Context::default();
        let mut c = Classic::default();
        let mut flags = Flags::default();
        profile::Profile::default().apply(&mut c, &mut flags);
        let supplied = flags.yara_dir.clone();
        let legacy = binaryfacet::bundled_yara_dialog_dir();
        for engine in [Engine::Automatic, Engine::Yara] {
            c.engine = engine;
            c.engine.apply(&mut flags);
            let mut select = OptionsDraft::new(&c, &flags, integration::Settings::default());
            select.flags.yara_dir = legacy.clone();
            assert_eq!(flags.yara_dir, supplied);
            assert_eq!(
                select.apply(&mut c, &mut flags, &ctx),
                engine == Engine::Yara
            );
            assert_eq!(flags.yara_dir, legacy);
            let mut reset = OptionsDraft::new(&c, &flags, integration::Settings::default());
            reset.restore();
            assert_eq!(reset.flags.yara_dir, supplied);
            assert_eq!(flags.yara_dir, legacy);
            reset.engine = engine;
            assert_eq!(
                reset.apply(&mut c, &mut flags, &ctx),
                engine == Engine::Yara
            );
            assert_eq!(flags.yara_dir, supplied);
        }
    }
    #[test]
    fn draft_never_changes_scan_or_shell_until_ok() {
        let ctx = egui::Context::default();
        let mut c = Classic::default();
        let mut f = Flags::default();
        profile::Profile::default().apply(&mut c, &mut f);
        let mut draft = OptionsDraft::new(&c, &f, integration::Settings::default());
        draft.history = false;
        draft.flags.signature_options.deep = false;
        draft.prefs.save_backup = false;
        assert!(c.remember_recent && f.signature_options.deep && c.preferences.save_backup);
        draft.restore();
        assert!(draft.history && draft.flags.signature_options.deep && draft.prefs.save_backup);
        draft.history = false;
        draft.prefs.save_backup = false;
        draft.prefs.hex_colons = false;
        draft.apply(&mut c, &mut f, &ctx);
        assert!(!c.remember_recent && !c.preferences.save_backup && !c.preferences.hex_colons);
    }
}
