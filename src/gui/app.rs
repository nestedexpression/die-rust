//! Native modal shell. Layout follows guimainwindow.ui, formatswidget.ui and
//! die_widget.ui from the pinned 4.1.0 tree, not the command-line report.
use super::model::{self, Flags, HexPage, Report, items, string};
use super::views::{Action, Tab, Views};
use super::widgets::{self, Icons};
use eframe::egui::{self, Color32, Key, Modifiers, RichText, Ui, vec2};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

#[path = "advanced.rs"]
mod advanced;
#[path = "archive_export.rs"]
mod archive_export;
#[path = "batch.rs"]
mod batch;
#[path = "catalog.rs"]
mod catalog;
#[path = "classic.rs"]
mod classic;
#[path = "collection.rs"]
mod collection;
#[path = "dialogs.rs"]
mod dialogs;

/// The fast PE ribbon and the Import page share the same presence predicate.
pub(super) fn pe_import_present(data: &[u8]) -> bool {
    dialogs::original_dialogs::pe_import_model::Imports::present(data)
}

#[path = "disasm.rs"]
mod disasm;
#[path = "integration.rs"]
mod integration;
#[path = "native.rs"]
mod native;
#[path = "preferences.rs"]
mod preferences;
#[cfg(test)]
#[path = "preview.rs"]
pub(crate) mod preview;
#[path = "profile.rs"]
pub(crate) mod profile;
#[path = "remote.rs"]
mod remote;
#[path = "strings.rs"]
mod strings;
#[path = "tree.rs"]
mod tree;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
enum Engine {
    #[default]
    Automatic,
    Die,
    Nfd,
    Peid,
    Yara,
}
impl Engine {
    fn label(self) -> &'static str {
        match self {
            Self::Automatic => "Automatic",
            Self::Die => "Detect It Easy (DiE)",
            Self::Nfd => "Nauz File Detector (NFD)",
            Self::Peid => "PEiD",
            Self::Yara => "Yara rules",
        }
    }
    fn apply(self, options: &mut Flags) {
        options.yara = self == Self::Yara;
        options.yara_dialog = true;
        options.peid = self == Self::Peid;
        options.signatures = matches!(self, Self::Automatic | Self::Die);
        options.nfd = self == Self::Nfd;
        options.auto_engine = self == Self::Automatic;
        options.nested = matches!(self, Self::Automatic | Self::Die | Self::Nfd);
    }
    fn results(self) -> Tab {
        match self {
            Self::Peid => Tab::Peid,
            Self::Yara => Tab::Yara,
            _ => Tab::Signatures,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dialog {
    Tab(Tab),
    Info,
    About,
    Details,
    Shortcuts,
    Demangle,
    Update,
    Mime,
    Timing,
    Directory,
    Collection,
    ArchiveUnpack,
    ArchiveManifest,
    ArchiveAndroidManifest,
    Signatures,
    Metadata(&'static str),
    Structure(usize),
    Report,
    MemoryMap,
}

#[derive(Default)]
struct Classic {
    preferences: preferences::Preferences,
    advanced: bool,
    stay_on_top: bool,
    scan_after_open: bool,
    format_results: bool,
    highlight: bool,
    sort_results: bool,
    hide_unknown: bool,
    remember_recent: bool,
    save_last_directory: bool,
    last_directory: Option<PathBuf>,
    first_focus: bool,
    vt_confirmed: bool,
    hash_lookup: remote::HashLookup,
    original: dialogs::OriginalDialogs,
    tree: tree::Tree,
    fullscreen: bool,
    engine: Engine,
    dialog: Option<Dialog>,
    after_scan: Option<Dialog>,
    recent: Vec<PathBuf>,
    demangle_input: String,
    demangle_mode: usize,
    shortcut_filter: String,
    catalog: catalog::Catalog,
    batch: batch::Batch,
    collection: collection::Collection,
    strings: strings::Strings,
    custom_path: Option<PathBuf>,
    native_label: String,
    stopping: bool,
}
impl Classic {
    fn remember(&mut self, path: &std::path::Path) {
        let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
        let path = absolute.as_path();
        if self.save_last_directory {
            self.last_directory = path.parent().map(std::path::Path::to_owned);
        }
        if !self.remember_recent {
            self.recent.clear();
            return;
        }
        self.recent.retain(|p| {
            p != path
                && !p
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&path.to_string_lossy())
        });
        self.recent.insert(0, path.to_owned());
        self.recent.truncate(profile::MAX_RECENT);
    }
}
enum Output {
    Scanned(Box<Report>),
    Page(HexPage, bool),
}

struct Running {
    receiver: Receiver<Result<Output, String>>,
    label: &'static str,
    started: Instant,
    // The startup task may finish before the graphics backend exists. The
    // normal first-frame poll consumes it in that case, without blocking.
    wake: std::sync::Arc<std::sync::OnceLock<egui::Context>>,
}

impl Running {
    fn spawn(
        label: &'static str,
        task: impl FnOnce() -> Result<Output, String> + Send + 'static,
    ) -> Result<Self, String> {
        let started = Instant::now();
        let (sender, receiver) = mpsc::channel();
        let wake = std::sync::Arc::new(std::sync::OnceLock::<egui::Context>::new());
        let notify = wake.clone();
        std::thread::Builder::new()
            .name("binaryfacet-inspection".into())
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let output = task();
                let _ = sender.send(output);
                if let Some(ctx) = notify.get() {
                    ctx.request_repaint();
                }
            })
            .map_err(|e| format!("Could not start the analysis worker: {e}"))?;
        Ok(Self {
            receiver,
            label,
            started,
            wake,
        })
    }

    fn inspect(
        path: PathBuf,
        flags: &mut Flags,
        classic: &Classic,
        cache: &model::AnalysisCache,
        run_engines: bool,
    ) -> Result<Self, String> {
        if path.as_os_str().is_empty() {
            return Err("Choose a file or paste its path first.".into());
        }
        flags.cancel = Some(std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
            false,
        )));
        flags.nfd_sort = classic.sort_results;
        let mut options = flags.clone();
        if !run_engines {
            options.signatures = false;
            options.yara = false;
            options.peid = false;
            options.nfd = false;
            options.nested = false;
            options.auto_engine = false;
            options.all_types = false;
        }
        let settings = classic.preferences.worker_settings();
        if !settings.cache {
            cache.clear();
        }
        let cache = cache.clone();
        Self::spawn("Inspecting file", move || {
            Report::configured(path, options, settings, cache)
                .map(Box::new)
                .map(Output::Scanned)
        })
    }
}

/// Non-graphical startup state. Start the very same inspection as File > Open
/// while the platform initializes the window/renderer. No early placeholder
/// report: every action still waits for the full, checked result.
pub(crate) struct Startup {
    original: Option<PathBuf>,
    session: profile::Session,
    classic: Classic,
    options: Flags,
    metric_cache: model::AnalysisCache,
    pending: Option<Result<Running, String>>,
}

impl Startup {
    pub(crate) fn prepare(original: Option<PathBuf>, session: profile::Session) -> Self {
        let mut classic = Classic::default();
        let mut options = Flags {
            yara: false,
            disassembly_limit: 128,
            ..Default::default()
        };
        session.values.apply(&mut classic, &mut options);
        let metric_cache = model::AnalysisCache::default();
        let pending = original.as_ref().map(|path| {
            Running::inspect(
                path.clone(),
                &mut options,
                &classic,
                &metric_cache,
                classic.scan_after_open,
            )
        });
        Self {
            original,
            session,
            classic,
            options,
            metric_cache,
            pending,
        }
    }
}

pub struct Inspector {
    pub smoke: bool,
    path: String,
    // Preserve paths that do not round-trip through the editable UTF-8 field.
    original: Option<PathBuf>,
    options: Flags,
    job: Option<Running>,
    status: String,
    error: Option<String>,
    settings: bool,
    report: Option<Box<Report>>,
    view: Views,
    classic: Classic,
    icons: Icons,
    archive_export: archive_export::Export,
    metric_cache: model::AnalysisCache,
    session: profile::Session,
    updater: remote::Update,
    last_on_top: bool,
    #[cfg(windows)]
    native_modal_owner: strata_winui::DesktopModal,
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    capture: native::Capture,
}

impl Inspector {
    #[cfg(test)]
    pub fn new(ctx: &egui::Context, path: Option<PathBuf>) -> Self {
        Self::configured(
            ctx,
            Startup::prepare(path, profile::Session::default()),
            false,
        )
    }
    pub fn configured(ctx: &egui::Context, startup: Startup, smoke: bool) -> Self {
        let Startup {
            original,
            session,
            classic,
            options,
            metric_cache,
            pending,
        } = startup;
        widgets::configure(ctx);
        let mut this = Self {
            smoke,
            path: original
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            original,
            options,
            job: None,
            status: "Ready".into(),
            error: None,
            settings: false,
            report: None,
            view: Views::default(),
            classic,
            icons: Icons::new(ctx),
            archive_export: Default::default(),
            last_on_top: session.values.stay_on_top,
            #[cfg(windows)]
            native_modal_owner: Default::default(),
            session,
            metric_cache,
            updater: remote::Update::default(),
            #[cfg(any(debug_assertions, feature = "gui-capture"))]
            capture: if cfg!(test) || smoke {
                native::Capture::default()
            } else {
                native::Capture::configured()
            },
        };
        this.classic.preferences.configure(ctx);
        this.classic.first_focus = this.original.is_none();
        #[cfg(any(debug_assertions, feature = "gui-capture"))]
        if this.capture.advanced() {
            this.classic.advanced = true;
        }
        if let Some(job) = pending {
            this.accept(ctx, job);
        }
        this
    }

    fn fail(&mut self, msg: impl Into<String>) {
        self.error = Some(msg.into());
        self.status = "Action not completed".into();
    }

    fn launch(
        &mut self,
        ctx: &egui::Context,
        label: &'static str,
        task: impl FnOnce() -> Result<Output, String> + Send + 'static,
    ) {
        if self.job.is_some() {
            return;
        }
        self.accept(ctx, Running::spawn(label, task));
    }

    fn accept(&mut self, ctx: &egui::Context, result: Result<Running, String>) {
        match result {
            Ok(job) => {
                let _ = job.wake.set(ctx.clone());
                self.error = None;
                self.job = Some(job);
                // Covers completion racing the context handoff.
                ctx.request_repaint();
            }
            Err(e) => self.fail(e),
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some(job) = self.job.as_ref() else {
            return;
        };
        let result = match job.receiver.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(100));
                return;
            }
            Err(TryRecvError::Disconnected) => {
                Err("The analysis worker stopped before it could return a report.".to_string())
            }
        };
        self.job = None;
        if std::mem::take(&mut self.classic.stopping) {
            self.status = "Stopped".into();
            return;
        }
        match result {
            Err(e) => self.fail(e),
            Ok(Output::Scanned(report)) => {
                self.status = format!("Scan complete: {}", report.format());
                self.classic.remember(&report.path);
                if report.flags.force_file_type.is_none() {
                    self.classic.native_label = report.selector_label().to_owned();
                }
                self.classic.strings = strings::Strings::default();
                self.classic.original = dialogs::OriginalDialogs::default();
                self.classic.tree = tree::Tree::default();
                self.classic.vt_confirmed = false;
                self.classic.hash_lookup = Default::default();
                self.classic.catalog.reload_tags(&self.options, &report);
                self.view = Views::default();
                self.report = Some(report);
                if let Some(dialog) = self.classic.after_scan.take() {
                    self.show(dialog);
                }
            }
            Ok(Output::Page(page, found)) => {
                self.status = if found {
                    format!("Found at 0x{:X}", page.selected)
                } else {
                    format!("Viewing offset 0x{:X}", page.selected)
                };
                self.view.show_page(page, found);
                self.show(Dialog::Tab(Tab::Hex));
            }
        }
    }

    fn open(&mut self, ctx: &egui::Context, path: PathBuf) {
        if self.job.is_some() {
            self.fail("Finish the current operation before opening a new file.");
            return;
        }
        self.classic.dialog = None;
        self.classic.native_label.clear();
        self.options.force_file_type = None;
        self.path = path.to_string_lossy().into_owned();
        self.original = Some(path);
        self.inspect(ctx, self.classic.scan_after_open);
    }

    fn scan(&mut self, ctx: &egui::Context) {
        self.inspect(ctx, true);
    }
    fn inspect(&mut self, ctx: &egui::Context, run_engines: bool) {
        if self.job.is_some() {
            return;
        }
        let path = self
            .original
            .clone()
            .unwrap_or_else(|| PathBuf::from(self.path.trim().trim_matches('"')));
        if path.as_os_str().is_empty() {
            self.fail("Choose a file or paste its path first.");
            return;
        }
        self.classic.dialog = None;
        self.classic.stopping = false;
        self.report = None;
        self.view = Views::default();
        let job = Running::inspect(
            path,
            &mut self.options,
            &self.classic,
            &self.metric_cache,
            run_engines,
        );
        self.accept(ctx, job);
    }

    fn choose(&mut self, ctx: &egui::Context) {
        if self.job.is_none() {
            let mut dialog = rfd::FileDialog::new().set_title("Open file");
            if self.classic.save_last_directory {
                if let Some(dir) = &self.classic.last_directory {
                    dialog = dialog.set_directory(dir);
                }
            }
            if let Some(path) = dialog.pick_file() {
                self.open(ctx, path);
            }
        }
    }

    fn save(&mut self) {
        let Some(report) = &self.report else {
            return;
        };
        let dialog = rfd::FileDialog::new()
            .set_title("Save a new JSON report")
            .add_filter("JSON report", &["json"])
            .set_file_name(format!("{}.json", report.title()));
        if let Some(path) = dialog.save_file() {
            match report.save_new(&path) {
                Ok(()) => {
                    self.error = None;
                    self.status = format!("Report saved to {}", path.display());
                }
                Err(e) => self.fail(e),
            }
        }
    }

    fn action(&mut self, ctx: &egui::Context, action: Action) {
        if self.job.is_some() {
            return;
        }
        if let Action::Error(e) = action {
            self.fail(e);
            return;
        }
        let Some(report) = &self.report else {
            return;
        };
        let stamp = report.stamp;
        let path = report.path.clone();
        let settings = self.classic.preferences.worker_settings();
        self.launch(ctx, "Reading bytes", move || {
            let mut file = stamp.checked_file(&path)?;
            let (selected, found) = match action {
                Action::OpenHex(n) => (n, false),
                Action::Search { needle, start } => {
                    let off = settings
                        .find(&mut file, &needle, start, stamp.len)
                        .map_err(|e| e.to_string())?;
                    (
                        off.ok_or_else(|| {
                            if start == 0 {
                                "No match in this file.".to_string()
                            } else {
                                "No further matches. Reset to search from the beginning."
                                    .to_string()
                            }
                        })?,
                        true,
                    )
                }
                Action::Error(e) => return Err(e),
            };
            HexPage::read(file, stamp, selected).map(|p| Output::Page(p, found))
        });
    }

    fn set_engine(&mut self, ctx: &egui::Context, engine: Engine) {
        self.classic.engine = engine;
        engine.apply(&mut self.options);
        if self.report.is_some() {
            self.scan(ctx);
        }
    }

    fn show(&mut self, dialog: Dialog) {
        if let Dialog::Tab(tab) = dialog {
            self.view.set_tab(tab);
        }
        if dialog == Dialog::Collection
            && self.classic.collection.root.as_os_str().is_empty()
            && let Some(parent) = self.report.as_ref().and_then(|r| r.path.parent())
        {
            self.classic.collection.root = parent.to_path_buf();
        }
        if dialog == Dialog::Report {
            self.view.set_tab(Tab::Overview);
        }
        if dialog == Dialog::Signatures {
            self.classic
                .catalog
                .refresh(&self.options, self.report.as_deref());
        }
        if dialog == Dialog::Update {
            if !self.updater.running() {
                self.updater = remote::Update::default();
            }
        }
        self.classic.dialog = Some(dialog);
    }

    fn stop_scan(&mut self) {
        if self.job.is_some() {
            if let Some(token) = &self.options.cancel {
                token.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            self.classic.stopping = true;
            self.classic.after_scan = None;
        }
    }

    pub fn draw(&mut self, ctx: &egui::Context) {
        self.poll(ctx);
        self.poll_forwarded(ctx);
        self.classic.batch.poll(ctx);
        self.classic.collection.poll(ctx);
        self.track_window(ctx);
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
            if self.error.is_some() {
                self.error = None;
            } else if self.settings || self.classic.dialog.is_some() {
                self.dismiss_child(ctx);
            } else {
                self.stop_scan();
            }
        }
        let modal = self.settings || self.classic.dialog.is_some() || self.error.is_some();
        if modal && !self.smoke && ctx.input(|i| i.viewport().close_requested()) {
            // Modal children own cancellation. Do not lose an active options
            // draft or a signature editor by closing the disabled main frame.
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
        if !modal {
            if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::O)) {
                self.choose(ctx);
            }
            if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::Q)) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F11)) {
                self.classic.fullscreen = !self.classic.fullscreen;
                ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(self.classic.fullscreen));
            }
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F5)) {
                self.scan(ctx);
            }
            if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::S)) {
                self.save();
            }
            if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::F)) && self.report.is_some()
            {
                self.show(Dialog::Metadata("Search"));
            }
            let drop = ctx.input(|i| i.raw.dropped_files.first().and_then(|f| f.path.clone()));
            if let Some(path) = drop {
                if path.is_dir() {
                    self.classic.batch.root = path;
                    self.show(Dialog::Directory);
                } else {
                    self.open(ctx, path);
                }
            }
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(widgets::WINDOW).inner_margin(9))
            .show(ctx, |ui| {
                if modal {
                    ui.disable();
                }
                self.classic_window(ctx, ui);
            });
        self.secondary_window(ctx);
        if !self.settings && self.classic.dialog.is_none() {
            self.error_window(ctx);
        }
        #[cfg(any(debug_assertions, feature = "gui-capture"))]
        if !self.settings && self.classic.dialog.is_none() {
            let key =
                ctx.data_mut(|d| d.remove_temp::<String>(egui::Id::new("root-popup-capture")));
            self.capture.tick(
                ctx,
                self.job.is_some(),
                key.as_deref().unwrap_or(if self.classic.advanced {
                    "advanced"
                } else {
                    "main"
                }),
            );
            if let Some(command) = self.capture.take_requested() {
                match command.as_str() {
                    "options" => self.settings = true,
                    "shortcuts" => self.show(Dialog::Shortcuts),
                    "about" => self.show(Dialog::About),
                    "demangle" => self.show(Dialog::Demangle),
                    "advanced" => self.classic.advanced = true,
                    _ if self.report.is_some() => {
                        let dialog = match command.as_str() {
                            "yara" => Dialog::Tab(Tab::Yara),
                            "hex" => Dialog::Tab(Tab::Hex),
                            "hash" => Dialog::Tab(Tab::Hashes),
                            "entropy" => Dialog::Tab(Tab::Entropy),
                            "strings" => Dialog::Tab(Tab::Strings),
                            "info" => Dialog::Info,
                            "log" => Dialog::Tab(Tab::Diagnostics),
                            "signatures" => Dialog::Signatures,
                            "directory" => Dialog::Directory,
                            "collection" => Dialog::Collection,
                            "search" => Dialog::Metadata("Search"),
                            "disasm" => Dialog::Tab(Tab::Disassembly),
                            "map" => Dialog::MemoryMap,
                            "nfd" => Dialog::Metadata("NFD"),
                            "details" => Dialog::Report,
                            _ => return,
                        };
                        self.show(dialog);
                    }
                    _ => {}
                }
                ctx.request_repaint();
            }
        }
    }

    fn error_window(&mut self, ctx: &egui::Context) {
        if self.error.is_some() {
            let mut close = false;
            egui::Window::new("Error")
                .collapsible(false)
                .resizable(false)
                .default_width(420.)
                .anchor(egui::Align2::CENTER_CENTER, vec2(0., 0.))
                .show(ctx, |ui| {
                    ui.add(egui::Label::new(self.error.as_deref().unwrap_or_default()).wrap());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        close = ui.add_sized([75., 23.], egui::Button::new("OK")).clicked();
                    });
                });
            if close {
                self.error = None;
            }
        }
    }
}

impl eframe::App for Inspector {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.classic.batch.stop();
        self.classic.collection.stop();
        self.classic.catalog.cancel_debug();
        self.updater.cancel();
        if let Some(cancel) = &self.options.cancel {
            cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.save_session();
    }
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        #[cfg(windows)]
        {
            use raw_window_handle::HasWindowHandle as _;
            self.native_modal_owner.begin(_frame.window_handle().ok());
        }
        self.draw(ctx);
        #[cfg(windows)]
        {
            let blocked = !self.smoke
                && !ctx.embed_viewports()
                && (self.settings || self.classic.dialog.is_some());
            if blocked {
                self.adopt_nested_viewports(ctx);
                // Windows can hide/restore an owned HWND without generating a
                // winit repaint on the disabled owner. A slow wake while a
                // modal exists keeps recovery reachable without busy polling.
                ctx.request_repaint_after(Duration::from_millis(650));
            }
            self.native_modal_owner.finish(blocked);
        }
        if self.smoke {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::views::Tab;
    use super::*;
    use serde_json::json;

    fn frame(inspector: &mut Inspector, ctx: &egui::Context, width: f32) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(width, 720.),
            )),
            ..Default::default()
        };
        let result = ctx.run(input, |ctx| inspector.draw(ctx));
        assert!(!result.shapes.is_empty());
    }

    fn finish_open(app: &mut Inspector, ctx: &egui::Context) {
        let until = Instant::now() + Duration::from_secs(30);
        while app.job.is_some() && Instant::now() < until {
            app.poll(ctx);
            std::thread::yield_now();
        }
        assert!(app.job.is_none(), "startup worker did not finish");
    }

    #[test]
    fn startup_handoff_same_options_bytes_report_and_rescan_as_open() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("benign.bin");
        let bytes = (0u8..=255).cycle().take(16384).collect::<Vec<_>>();
        std::fs::write(&file, &bytes).unwrap();
        let mut session = profile::Session::default();
        session.values.scan_after_open = false;
        session.values.advanced = true;
        session.values.sort_results = false;
        session.values.preferences.cache = true;
        let prepared = Startup::prepare(Some(file.clone()), session);
        let pending = prepared.pending.as_ref().unwrap().as_ref().unwrap();
        assert!(pending.wake.get().is_none());
        assert!(prepared.options.signatures && prepared.options.auto_engine);
        assert!(prepared.options.cancel.is_some());
        // The worker is live without an eframe context. A completed result
        // queued before the graphics backend exists must not be discarded.
        let ctx = egui::Context::default();
        let mut app = Inspector::configured(&ctx, prepared, false);
        assert!(app.job.as_ref().unwrap().wake.get().is_some());
        assert_eq!(app.original.as_ref(), Some(&file));
        assert!(app.classic.advanced && !app.classic.first_focus);
        finish_open(&mut app, &ctx);
        let first = app.report.take().expect("startup report");
        assert!(!first.flags.signatures && !first.flags.auto_engine && !first.flags.nfd_sort);
        assert!(first.value["analysis"]["hashes"]["sha256"].is_string());
        assert_eq!(
            first.value,
            serde_json::to_value(binaryfacet::scan_file(&file, &first.flags).unwrap()).unwrap()
        );
        let cancel = first.flags.cancel.as_ref().unwrap().clone();
        app.open(&ctx, file.clone());
        finish_open(&mut app, &ctx);
        let second = app.report.as_ref().expect("rescan");
        assert_eq!(first.value, second.value);
        assert!(!std::sync::Arc::ptr_eq(
            &cancel,
            second.flags.cancel.as_ref().unwrap()
        ));
        assert_eq!(app.classic.recent, vec![file.clone()]);
        assert_eq!(std::fs::read(&file).unwrap(), bytes);
    }

    #[test]
    fn startup_without_file_spawns_nothing_and_error_is_not_a_report() {
        let session = profile::Session::default();
        let empty = Startup::prepare(None, session);
        assert!(empty.pending.is_none() && empty.options.cancel.is_none());
        let ctx = egui::Context::default();
        let smoke = Inspector::configured(&ctx, empty, true);
        assert!(smoke.job.is_none() && smoke.report.is_none() && smoke.original.is_none());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("no-such-fixture.bin");
        let mut app = Inspector::new(&ctx, Some(path));
        finish_open(&mut app, &ctx);
        assert!(app.error.is_some() && app.report.is_none());
        assert!(app.classic.recent.is_empty());
    }

    #[test]
    fn background_worker_and_non_destructive_export() {
        let ctx = egui::Context::default();
        let mut app = Inspector::new(&ctx, None);
        app.options.yara = false;
        app.options.signatures = false;
        app.options.peid = false;
        app.options.auto_engine = false;
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        app.open(&ctx, root.join("Cargo.toml"));
        let wait = |app: &mut Inspector| {
            let deadline = Instant::now() + Duration::from_secs(30);
            while app.job.is_some() && Instant::now() < deadline {
                app.poll(&ctx);
                std::thread::yield_now();
            }
            assert!(
                app.job.is_none(),
                "Timed out waiting for the background reader."
            );
            assert!(app.error.is_none(), "{:?}", app.error);
        };
        wait(&mut app);
        app.action(
            &ctx,
            Action::Search {
                needle: b"[package]".to_vec(),
                start: 0,
            },
        );
        wait(&mut app);
        assert_eq!(app.view.tab, Tab::Hex);
        assert!(
            app.view
                .hex
                .as_ref()
                .unwrap()
                .bytes
                .starts_with(b"[package]")
        );
        let report = app.report.as_ref().unwrap();
        let file = root.join("target").join(format!(
            "gui-export-test-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        report.save_new(&file).unwrap();
        let written = std::fs::read(&file).unwrap();
        assert!(
            report.save_new(&file).is_err(),
            "an existing file should be preserved"
        );
        assert_eq!(written, std::fs::read(&file).unwrap());
        std::fs::remove_file(&file).unwrap();
        let restored: serde_json::Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(restored["size"], report.stamp.len);
        assert_eq!(
            restored["analysis"]["hashes"],
            report.value["analysis"]["hashes"]
        );
    }

    #[test]
    fn headless_render_and_real_inspection() {
        let ctx = egui::Context::default();
        let mut app = Inspector::new(&ctx, None);
        frame(&mut app, &ctx, 760.);
        let flags = Flags {
            yara: false,
            signatures: false,
            peid: false,
            analysis: true,
            ..Default::default()
        };
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let mut report = Report::from_file(path.clone(), flags).unwrap();
        assert!(report.value["analysis"]["hashes"]["sha256"].is_string());
        assert_eq!(report.value["size"], report.stamp.len);
        let f = report.stamp.checked_file(&path).unwrap();
        app.view
            .show_page(HexPage::read(f, report.stamp, 0).unwrap(), false);
        report.flags.yara = true;
        report.flags.signatures = true;
        report.flags.peid = true;
        report.flags.disassembly_limit = 128;
        report.value["disassembly"] =
            json!([{"address":4096,"offset":0,"bytes":"90","text":"nop","invalid":false}]);
        report.value["signatures"] =
            json!([{"name":"Sample","kind":"File","options":"","version":"1"}]);
        report.value["yara"] =
            json!([{"id":"Text","namespace":"test.yar","tags":["text"],"patterns":[{"offset":2}]}]);
        report.value["warnings"] = json!(["Synthetic warning"]);
        report.value["content_hint"] = json!("Text");
        report.value["pe_metadata"] = json!({"image_base":4096,"subsystem_name":"Console","imports":[{"library":"sample","symbols":[]}],"exports":[]});
        report.value["archive"] = json!({"format":"ZIP","declared_entries":1,"entries":[{"name":"hello.txt","method":"store","compressed_size":2,"uncompressed_size":2}]});
        report.value["signature_diagnostics"] =
            json!({"attempted":2,"succeeded":1,"failures":[{"rule":"test","error":"test"}]});
        app.report = Some(Box::new(report));
        for w in [760., 1136.] {
            for tab in [
                Tab::Overview,
                Tab::Signatures,
                Tab::Yara,
                Tab::Peid,
                Tab::Sections,
                Tab::Imports,
                Tab::Disassembly,
                Tab::Archive,
                Tab::Strings,
                Tab::Hex,
                Tab::Entropy,
                Tab::Histogram,
                Tab::Hashes,
                Tab::Diagnostics,
                Tab::Json,
            ] {
                app.show(Dialog::Tab(tab));
                frame(&mut app, &ctx, w);
            }
            app.classic.dialog = None;
            app.settings = true;
            frame(&mut app, &ctx, w);
            app.settings = false;
        }
    }
}
