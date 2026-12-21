//! Separate windows for desktop inspectors. The immediate viewport callback
//! shares the application model on the UI thread; headless tests use embedded
//! windows, never a second copy of the report.
use super::*;

/// FormatsWidget::showType dispatches only these native families to
/// dedicated clients. Other containers (including fat Mach-O, PDF and ZIP)
/// use the Binary inspector and its own initial .ui rectangle.
fn format_client(family: &str) -> (&'static str, egui::Vec2) {
    match family {
        "PE" => ("PE", vec2(1348., 485.)),
        "ELF" => ("ELF", vec2(1177., 443.)),
        "MSDOS" => ("MSDOS", vec2(1258., 429.)),
        "MACH" => ("MACH", vec2(1217., 426.)),
        "DEX" => ("DEX", vec2(1268., 440.)),
        "LE" | "LX" => ("LE", vec2(1217., 421.)),
        "NE" => ("NE", vec2(1314., 408.)),
        _ => ("Binary", vec2(815., 486.)),
    }
}

/// The Binary inspector keeps room for its fixed navigation column and
/// a 320-point body. Respect a smaller usable display if necessary.
fn minimum_client(title: &str, size: egui::Vec2) -> egui::Vec2 {
    let width = if title == "Binary" {
        239. + 320. + 11.
    } else {
        450.
    };
    size.min(vec2(width, 270.))
}

/// Parent and child use the same OS chrome. Center client-to-client while
/// supplying winit an outer-frame origin, not a second title-bar offset.
fn centered_child(frame: egui::Rect, client_size: egui::Vec2, child: egui::Vec2) -> egui::Pos2 {
    frame.min + ((client_size - child) * 0.5).round()
}

// egui 0.31 stores right-click menus separately from ordinary popups.
// Give the active viewport's menu the first Escape; a real native close
// request must still be handled even when a menu is visible.
pub(super) fn menus_take_escape(ctx: &egui::Context) -> bool {
    if !ctx.input(|i| i.key_pressed(Key::Escape)) {
        return false;
    }
    ctx.memory(|m| m.any_popup_open())
        || egui::menu::BarState::load(ctx, egui::Id::new("__egui::context_menu"))
            .as_ref()
            .is_some_and(|root| ctx.read_response(root.id).is_some())
}

impl Inspector {
    #[cfg(windows)]
    pub(super) fn adopt_nested_viewports(&mut self, ctx: &egui::Context) {
        let views = ctx.input(|raw| {
            raw.raw
                .viewports
                .iter()
                .filter_map(|(id, view)| {
                    if *id == egui::ViewportId::ROOT || view.close_requested() {
                        return None;
                    }
                    let title = view.title.as_ref()?.clone();
                    let parent = view
                        .parent
                        .filter(|p| *p != egui::ViewportId::ROOT)
                        .and_then(|p| raw.raw.viewports.get(&p))
                        .and_then(|parent| parent.title.clone());
                    let mut up = view.parent;
                    let mut depth = 1;
                    for _ in 0..12 {
                        if let Some(id) = up.filter(|p| *p != egui::ViewportId::ROOT) {
                            up = raw.raw.viewports.get(&id).and_then(|v| v.parent);
                            depth += 1;
                        } else {
                            break;
                        }
                    }
                    Some((depth, title, parent))
                })
                .collect::<Vec<_>>()
        });
        let mut views = views;
        views.sort_unstable_by_key(|v| v.0);
        for (_, title, parent) in views {
            self.native_modal_owner
                .adopt(&title, parent.as_deref(), false);
        }
    }

    pub(super) fn dismiss_child(&mut self, ctx: &egui::Context) {
        if self.classic.dialog == Some(Dialog::Tab(Tab::Hex))
            && self.classic.original.dismiss_hex_modal()
        {
            ctx.request_repaint_of(egui::ViewportId::ROOT);
            ctx.request_repaint();
            return;
        }
        if matches!(
            self.classic.dialog,
            Some(
                Dialog::Tab(Tab::Imports | Tab::Sections)
                    | Dialog::Metadata(
                        "Import_Info" | "Import" | "Sections" | "Debug" | "IMAGE_DIRECTORY_ENTRIES"
                    )
            )
        ) && self.classic.original.dismiss_import()
        {
            ctx.request_repaint();
            return;
        }
        if self.classic.dialog == Some(Dialog::Metadata("Search"))
            && self.classic.original.dismiss_binary_search()
        {
            ctx.request_repaint();
            return;
        }
        if self.settings && self.classic.original.dismiss_option_modal() {
            ctx.request_repaint();
            return;
        }
        if self.classic.dialog == Some(Dialog::Tab(Tab::Yara))
            && self.classic.original.dismiss_modal()
        {
            ctx.request_repaint();
            return;
        }
        if self.classic.dialog == Some(Dialog::Update) && self.updater.running() {
            self.updater.cancel();
            return;
        }
        if self.classic.dialog == Some(Dialog::Directory) {
            self.classic.batch.stop();
        } else if self.classic.dialog == Some(Dialog::Collection) {
            self.classic.collection.stop();
        } else if self.classic.dialog == Some(Dialog::Signatures) {
            self.classic.catalog.cancel_debug();
        }
        if self.classic.dialog.is_some_and(dialogs::is_format_dialog) {
            self.classic.original.reset_format_shell();
            self.classic.strings = Default::default();
        }
        self.classic.original.close_tools();
        self.classic.dialog = None;
        self.classic.original.cancel_settings();
        self.settings = false;
        ctx.request_repaint_of(egui::ViewportId::ROOT);
    }

    pub(super) fn secondary_window(&mut self, ctx: &egui::Context) {
        let settings = self.settings;
        let dialog = self.classic.dialog;
        if !settings && dialog.is_none() {
            return;
        }
        let binary_yara = !settings
            && dialog == Some(Dialog::Tab(Tab::Yara))
            && self.classic.original.format_has_history()
            && self.report.as_ref().is_some_and(|r| {
                format_client(r.value["format"]["format"].as_str().unwrap_or_default()).0
                    == "Binary"
            });
        if !binary_yara {
            self.classic.original.binary_yara_native_owner(false);
        }
        if !settings
            && !binary_yara
            && dialog == Some(Dialog::Tab(Tab::Yara))
            && self.yara_before_viewport(ctx)
        {
            #[cfg(windows)]
            self.native_modal_owner.adopt("Error", None, false);
            return;
        }
        let (title, size) = if settings {
            ("Options".to_owned(), vec2(509., 722.))
        } else if dialog == Some(Dialog::Details) {
            ("Information".to_owned(), vec2(520., 324.))
        } else {
            let dialog = dialog.unwrap();
            if dialogs::is_format_dialog(dialog) {
                let (title, size) = format_client(
                    self.report
                        .as_ref()
                        .and_then(|r| r.value["format"]["format"].as_str())
                        .unwrap_or_default(),
                );
                (title.to_owned(), size)
            } else {
                (
                    dialogs::title(dialog).to_owned(),
                    dialogs::preferred_size(dialog),
                )
            }
        };
        let id = egui::ViewportId::from_hash_of(("inspector-child", settings, &title));
        #[cfg(any(debug_assertions, feature = "gui-capture"))]
        let pe_import = title == "PE"
            && matches!(
                dialog,
                Some(Dialog::Tab(Tab::Imports) | Dialog::Metadata("Import_Info" | "Import"))
            );
        #[cfg(any(debug_assertions, feature = "gui-capture"))]
        let binary_signatures = title == "Binary" && dialog == Some(Dialog::Metadata("Signatures"));

        let (parent, inner, screen) = ctx.input(|i| {
            (
                i.viewport().outer_rect,
                i.viewport().inner_rect,
                i.viewport().monitor_size,
            )
        });
        let format = !settings && dialog.is_some_and(dialogs::is_format_dialog);
        let size = screen.map_or(size, |s| {
            size.min((s - vec2(50., 90.)).max(vec2(300., 200.)))
        });
        let minimum = minimum_client(&title, size);
        let mut builder = egui::ViewportBuilder::default()
            .with_title(title.clone())
            .with_app_id("BinaryFacet")
            .with_inner_size(size)
            .with_min_inner_size(minimum)
            .with_clamp_size_to_monitor_size(true)
            .with_taskbar(false)
            .with_active(true)
            .with_drag_and_drop(false)
            // Minimizing an individual modal leaves its disabled parent behind.
            // Windows can minimize/restore the whole application via its taskbar.
            .with_minimize_button(false)
            .with_maximize_button(
                format
                    || settings
                    || matches!(
                        dialog,
                        Some(Dialog::Directory | Dialog::Collection | Dialog::Signatures)
                    ),
            );
        if self.classic.stay_on_top {
            builder = builder.with_always_on_top();
        }
        if let Some(frame) = parent {
            let pos = centered_child(frame, inner.map_or(frame.size(), |r| r.size()), size);
            let position = if let Some(display) = screen.filter(|s| {
                frame.min.x >= 0.
                    && frame.min.y >= 0.
                    && frame.center().x < s.x
                    && frame.center().y < s.y
            }) {
                pos.max(egui::pos2(0., 0.)).min(egui::pos2(
                    (display.x - size.x - 15.).max(0.),
                    (display.y - size.y - 53.).max(0.),
                ))
            } else {
                pos
            };
            builder = builder.with_position(position);
        }
        ctx.show_viewport_immediate(id, builder, |child, class| {
            let native = class != egui::ViewportClass::Embedded;
            let working_yara = binary_yara && self.yara_before_viewport(child);
            if binary_yara {
                self.classic
                    .original
                    .binary_yara_native_owner(native && working_yara);
            }
            if working_yara && child.input(|i| i.viewport().close_requested()) {
                child.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            }
            if native
                && !working_yara
                && (child.input(|i| i.viewport().close_requested())
                    || (!menus_take_escape(child)
                        && child.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape))))
            {
                self.dismiss_child(child);
                if self.settings || self.classic.dialog.is_some() {
                    child.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                }
                return;
            }
            if settings {
                self.settings_window(child);
            } else if dialog == Some(Dialog::Details) {
                self.detection_info_window(child);
            } else if let Some(kind) = dialog {
                self.dialog_window(child, kind);
            }
            #[cfg(any(debug_assertions, feature = "gui-capture"))]
            if native
                && !working_yara
                && !self.classic.original.pe_aux_open()
                && !(dialog == Some(Dialog::Tab(Tab::Hex))
                    && self.classic.original.hex_modal_title().is_some())
            {
                // The active error viewport owns the capture while nested.
                let key = if settings {
                    format!("Options-{}", self.classic.original.options_capture_page())
                } else if dialog == Some(Dialog::Collection) {
                    format!("Collection-{}", self.classic.collection.revision())
                } else {
                    format!("{dialog:?}")
                };
                let pixels = child.screen_rect().size() * child.pixels_per_point();
                let key = format!(
                    "{key}-{}x{}",
                    pixels.x.round() as u32,
                    pixels.y.round() as u32
                );
                let (busy, stage) = if dialog == Some(Dialog::Tab(Tab::Strings)) {
                    let (busy, version) = self.classic.strings.capture_state();
                    (busy, version as usize)
                } else if dialog == Some(Dialog::Tab(Tab::Hex)) {
                    self.classic.original.hex_capture_state()
                } else if dialog == Some(Dialog::MemoryMap) {
                    self.classic.original.map_capture_state()
                } else if dialog == Some(Dialog::Tab(Tab::Histogram)) {
                    self.classic.original.visualization_capture_state()
                } else if dialog == Some(Dialog::Metadata("Search")) {
                    self.classic.original.search_capture_state()
                } else if let Some(Dialog::Tab(tab @ (Tab::Hashes | Tab::Entropy))) = dialog {
                    let (busy, stage) = self
                        .classic
                        .original
                        .region_capture(tab == Tab::Hashes, title == "Binary");
                    (busy, stage as usize)
                } else if dialog == Some(Dialog::Metadata("Extractor")) {
                    self.classic.original.extractor_capture_state()
                } else if pe_import {
                    self.classic.original.import_capture_state()
                } else if let Some(
                    engine @ (Dialog::Tab(Tab::Signatures) | Dialog::Metadata("NFD")),
                ) = dialog
                {
                    self.classic.original.engine_capture_state(engine)
                } else if binary_signatures {
                    self.classic.original.binary_signature_capture_state()
                } else if dialog == Some(Dialog::Tab(Tab::Yara)) {
                    self.classic.original.yara_capture_state()
                } else if dialog == Some(Dialog::Signatures) {
                    self.classic.catalog.capture_state()
                } else {
                    (false, 0)
                };
                // A nested native dialog can own the capture stage while its
                // parent is busy. Do not steal it or count transient loading
                // frames as a selected section's content.
                if !busy {
                    if dialog.is_some_and(dialogs::is_format_dialog)
                        && dialog != Some(Dialog::Tab(Tab::Yara))
                    {
                        let (ready, row, strings, loaded) =
                            self.classic.original.structure_capture_state();
                        if ready {
                            let shell = self.classic.original.shell_capture_state();
                            self.capture.tick(
                                child,
                                false,
                                &format!("{key}-{stage}-{row}-{strings}-{loaded}-{shell:?}"),
                            );
                        }
                    } else {
                        self.capture.tick(child, false, &format!("{key}-{stage}"));
                    }
                }
            }
            if native && self.error.is_some() {
                self.error_window(child);
            }
        });
        #[cfg(windows)]
        {
            if self.settings || self.classic.dialog.is_some() {
                self.native_modal_owner.adopt(&title, None, true);
                if !settings
                    && self.classic.dialog == Some(Dialog::Tab(Tab::Hex))
                    && let Some(child) = self.classic.original.hex_modal_title()
                {
                    self.native_modal_owner.adopt_hex_modal(&title, child);
                }
            }
            if binary_yara {
                self.native_modal_owner.adopt("Error", Some(&title), false);
            }
        }
        if dialog == Some(Dialog::Update) && self.classic.dialog.is_none() && self.updater.running()
        {
            self.updater.cancel();
            self.classic.dialog = Some(Dialog::Update);
            ctx.request_repaint();
        }
        if settings && !self.settings {
            if !self.classic.remember_recent {
                self.classic.recent.clear();
            }
            if !self.classic.save_last_directory {
                self.classic.last_directory = None;
            }
            self.save_session();
        }
        if !self.settings && self.classic.dialog.is_none() {
            if dialog == Some(Dialog::Update)
                && self.updater.take_installed()
                && self.report.is_some()
            {
                self.scan(ctx);
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            ctx.request_repaint();
        }
    }

    pub(super) fn track_window(&mut self, ctx: &egui::Context) {
        if self.smoke {
            return;
        }
        let (size, fullscreen, maximized) = ctx.input(|i| {
            (
                i.viewport().inner_rect.map(|r| r.size()),
                i.viewport().fullscreen.unwrap_or(false),
                i.viewport().maximized.unwrap_or(false),
            )
        });
        self.session.values.maximized = maximized && !fullscreen;
        if !maximized && !fullscreen {
            if let Some(s) =
                size.filter(|s| s.x >= profile::MIN_CLIENT[0] && s.y >= profile::MIN_CLIENT[1])
            {
                self.session.values.client = [s.x.round(), s.y.round()];
            }
        }
        if self.last_on_top != self.classic.stay_on_top {
            self.last_on_top = self.classic.stay_on_top;
            let level = if self.last_on_top {
                egui::WindowLevel::AlwaysOnTop
            } else {
                egui::WindowLevel::Normal
            };
            ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(level));
        }
    }
}

// Explicit debug-only capture of this application's own GPU framebuffer for
// isolated renderer comparisons. No desktop data or other windows are read.
#[cfg(any(debug_assertions, feature = "gui-capture"))]
#[derive(Default)]
pub(super) struct Capture {
    path: Option<PathBuf>,
    prefix: Option<PathBuf>,
    stage: String,
    sequence: u8,
    requested: Option<String>,
    settled: u8,
}
#[cfg(any(debug_assertions, feature = "gui-capture"))]
impl Capture {
    pub(super) fn configured() -> Self {
        let path = std::env::var_os("BINARYFACET_GUI_CAPTURE")
            .map(PathBuf::from)
            .filter(|p| {
                p.is_absolute()
                    && p.extension().is_some_and(|s| s.eq_ignore_ascii_case("png"))
                    && !p.to_string_lossy().starts_with("\\\\")
                    && !p.exists()
            });
        let requested = path
            .as_ref()
            .and_then(|_| std::env::var("BINARYFACET_GUI_DIALOG").ok());
        Self {
            prefix: path.clone(),
            path,
            requested,
            ..Self::default()
        }
    }
    pub(super) fn take_requested(&mut self) -> Option<String> {
        if self.path.is_none() && self.prefix.is_some() {
            self.requested.take()
        } else {
            None
        }
    }
    pub(super) fn advanced(&self) -> bool {
        self.path.is_some() && std::env::var("BINARYFACET_GUI_ADVANCED").as_deref() == Ok("1")
    }
    pub(super) fn tick(&mut self, ctx: &egui::Context, busy: bool, key: &str) {
        let Some(prefix) = self.prefix.as_ref() else {
            return;
        };
        let id = ctx.viewport_id();
        if self.stage.is_empty() && id == egui::ViewportId::ROOT {
            let path = prefix.with_file_name(format!(
                "{}-viewport.json",
                prefix.file_stem().unwrap_or_default().to_string_lossy()
            ));
            let (native, monitor, rect) = ctx.input(|i| {
                (
                    i.viewport().native_pixels_per_point,
                    i.viewport().monitor_size,
                    i.viewport().inner_rect,
                )
            });
            let region = rect.unwrap_or_else(|| ctx.screen_rect());
            let data = serde_json::json!({"native_pixels_per_point":native,"pixels_per_point":ctx.pixels_per_point(),"zoom_factor":ctx.zoom_factor(),"inner_size":[region.width(),region.height()],"monitor_size":monitor.map(|s|[s.x,s.y])});
            if let Ok(file) = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path)
            {
                let _ = serde_json::to_writer_pretty(file, &data);
            }
        }
        if key != self.stage {
            if !self.stage.is_empty() {
                let stem = prefix.file_stem().unwrap_or_default().to_string_lossy();
                if self.sequence >= 32 {
                    return;
                }
                let suffix = if id == egui::ViewportId::ROOT {
                    key.to_owned()
                } else {
                    self.sequence += 1;
                    format!("dialog-{}", self.sequence)
                };
                let path = prefix.with_file_name(format!("{stem}-{suffix}.png"));
                self.path = (!path.exists()).then_some(path);
            }
            self.stage = key.into();
            self.settled = 0;
        }
        use eframe::icon_data::IconDataExt;
        use std::io::Write;
        if self.path.is_none() || busy {
            return;
        }
        // eframe 0.31 drains screenshot requests for top-level windows but
        // not show_viewport_immediate. A final debug paint callback reads
        // only this viewport's GL color buffer, before its buffer swap.
        if id != egui::ViewportId::ROOT {
            if self.settled >= 3 {
                let path = self.path.take().unwrap();
                let layer =
                    egui::LayerId::new(egui::Order::Debug, egui::Id::new("own-framebuffer"));
                ctx.layer_painter(layer).add(egui::PaintCallback {
                    rect: ctx.screen_rect(),
                    callback: std::sync::Arc::new(eframe::egui_glow::CallbackFn::new(
                        move |info, painter| {
                            let [w, h] = info.screen_size_px;
                            if w == 0 || h == 0 || u64::from(w) * u64::from(h) > 32_000_000 {
                                return;
                            }
                            let image = painter.read_screen_rgba(info.screen_size_px);
                            let data = egui::IconData {
                                width: w,
                                height: h,
                                rgba: image
                                    .pixels
                                    .iter()
                                    .flat_map(|p| p.to_srgba_unmultiplied())
                                    .collect(),
                            };
                            if let Ok(bytes) = data.to_png_bytes() {
                                if let Ok(mut f) = std::fs::OpenOptions::new()
                                    .create_new(true)
                                    .write(true)
                                    .open(&path)
                                {
                                    let _ = f.write_all(&bytes);
                                }
                            }
                        },
                    )),
                });
            } else {
                self.settled += 1;
                ctx.request_repaint_after(Duration::from_millis(80));
                ctx.request_repaint_after_for(Duration::from_millis(80), egui::ViewportId::ROOT);
            }
            return;
        }
        if let Some(image) = ctx.input(|input| {
            input.events.iter().find_map(|event| match event {
                egui::Event::Screenshot {
                    viewport_id, image, ..
                } if *viewport_id == id => Some(image.clone()),
                _ => None,
            })
        }) {
            let path = self.path.take().unwrap();
            let data = egui::IconData {
                width: image.width() as u32,
                height: image.height() as u32,
                rgba: image
                    .pixels
                    .iter()
                    .flat_map(|p| p.to_srgba_unmultiplied())
                    .collect(),
            };
            if let Ok(bytes) = data.to_png_bytes() {
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(path)
                {
                    let _ = f.write_all(&bytes);
                }
            }
            return;
        }
        if self.settled == 2 || self.settled == 22 {
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
        }
        if self.settled < 45 {
            self.settled += 1;
            ctx.request_repaint_after(Duration::from_millis(45));
        }
    }
}

#[cfg(test)]
mod native_client_tests {
    use super::*;
    #[test]
    fn binary_dispatch_and_child_centering() {
        for family in ["Binary", "MACHOFAT", "ZIP", "Text", "PDF", "JavaClass", ""] {
            assert_eq!(format_client(family), ("Binary", vec2(815., 486.)));
        }
        let frame = egui::Rect::from_min_size(egui::pos2(592., 235.), vec2(958., 539.));
        assert_eq!(
            centered_child(frame, vec2(942., 500.), vec2(815., 486.)),
            egui::pos2(656., 242.)
        );
        assert_eq!(minimum_client("Binary", vec2(815., 486.)), vec2(570., 270.));
        assert_eq!(minimum_client("Binary", vec2(500., 250.)), vec2(500., 250.));
        assert_eq!(
            minimum_client("Options", vec2(509., 722.)),
            vec2(450., 270.)
        );
        assert_eq!(format_client("PE"), ("PE", vec2(1348., 485.)));
        assert_eq!(format_client("LX"), ("LE", vec2(1217., 421.)));
        assert_eq!(format_client("NE"), ("NE", vec2(1314., 408.)));
    }
}
