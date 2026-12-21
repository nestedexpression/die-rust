//! Native NFD Collection, distinct from the ordinary Directory scan.
use super::Flags;
#[path = "collection/core.rs"]
mod core;
#[path = "collection/members.rs"]
mod members;
#[path = "collection/storage.rs"]
mod storage;
#[path = "collection/template.rs"]
mod template;
#[cfg(test)]
#[path = "collection/tests.rs"]
mod tests;

use self::core::{Action, Line, Settings, Summary};
use super::{
    preferences::{FILE_SIZES, READ_SIZES},
    widgets,
};
use eframe::egui::{self, Rect, Ui, vec2};
use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, TryRecvError},
};

enum Progress {
    Row(Line),
    Done(Box<Summary>),
}

#[derive(Default, PartialEq, Eq)]
enum Page {
    #[default]
    Form,
    Help,
    Running,
    Review,
    Results,
}

#[derive(Default)]
pub(super) struct Collection {
    pub(super) root: PathBuf,
    settings: Settings,
    page: Page,
    cancel: Arc<AtomicBool>,
    progress: Option<Receiver<Progress>>,
    rows: VecDeque<Line>,
    shown: usize,
    summary: Option<Summary>,
    checked: bool,
    committing: bool,
    failure: String,
}
impl Drop for Collection {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Collection {
    #[cfg(any(debug_assertions, feature = "gui-capture"))]
    pub(super) fn revision(&self) -> u64 {
        let c = &self.settings;
        u64::from(c.catalog)
            | (u64::from(c.copy) << 1)
            | (u64::from(!c.all_files) << 2)
            | (u64::from(!c.all_types) << 3)
            | (u64::from(c.unknown) << 4)
            | (u64::from(c.log) << 5)
            | (u64::from(!c.subdirs) << 6)
            | (u64::from(self.page == Page::Help) << 7)
            | (u64::from(self.page == Page::Running) << 8)
            | (u64::from(self.page == Page::Review) << 9)
            | (u64::from(self.page == Page::Results) << 10)
    }

    pub(super) fn stop(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub(super) fn poll(&mut self, ctx: &egui::Context) {
        if self.page == Page::Review && self.cancel.load(Ordering::Relaxed) {
            self.keep();
        }
        let Some(rx) = &self.progress else { return };
        for _ in 0..128 {
            match rx.try_recv() {
                Ok(Progress::Row(row)) => {
                    if self.rows.len() >= 2000 {
                        self.rows.pop_front();
                    }
                    self.rows.push_back(row);
                    self.shown += 1;
                }
                Ok(Progress::Done(mut result)) => {
                    if self.cancel.load(Ordering::Relaxed) {
                        result.cancelled = true;
                        result.pending.clear();
                    }
                    self.page = if result.pending.is_empty() {
                        Page::Results
                    } else {
                        Page::Review
                    };
                    self.summary = Some(*result);
                    self.progress = None;
                    self.checked = false;
                    self.committing = false;
                    ctx.request_repaint();
                    return;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.progress = None;
                    self.page = Page::Results;
                    self.failure =
                        "Collection worker exited before completion. Check the result directory."
                            .into();
                    self.committing = false;
                    return;
                }
            }
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(60));
    }

    fn launch(
        &mut self,
        job: impl FnOnce(Arc<AtomicBool>, &mut dyn FnMut(Line)) -> Summary + Send + 'static,
    ) {
        let (sender, rx) = mpsc::sync_channel(64);
        self.cancel = Arc::new(AtomicBool::new(false));
        let stop = self.cancel.clone();
        let thread = std::thread::Builder::new()
            .name("nfd-collection".into())
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let summary = job(stop.clone(), &mut |line| {
                    if sender.send(Progress::Row(line)).is_err() {
                        stop.store(true, Ordering::Relaxed);
                    }
                });
                let _ = sender.send(Progress::Done(Box::new(summary)));
            });
        self.checked = false;
        self.failure.clear();
        match thread {
            Ok(_) => {
                self.progress = Some(rx);
                self.page = Page::Running;
            }
            Err(e) => {
                self.page = Page::Results;
                self.failure = e.to_string();
                self.committing = false;
            }
        }
    }

    fn start(&mut self, flags: &Flags) {
        if self.progress.is_some() || self.page != Page::Form {
            return;
        }
        self.rows.clear();
        self.shown = 0;
        self.summary = None;
        self.committing = false;
        let root = self.root.clone();
        let config = self.settings.clone();
        // Destructive intent is never carried over to a future scan.
        self.settings.action = Action::Keep;
        let opts = flags.clone();
        self.launch(move |stop, emit| core::run(root, config, opts, stop, emit));
    }

    fn keep(&mut self) {
        if let Some(summary) = &mut self.summary {
            summary.pending.clear();
        }
        self.checked = false;
        self.settings.action = Action::Keep;
        self.page = Page::Results;
    }

    fn confirm(&mut self) {
        if self.page != Page::Review
            || !self.checked
            || self.progress.is_some()
            || self.cancel.load(Ordering::Relaxed)
        {
            return;
        }
        let Some(summary) = self.summary.take() else {
            return;
        };
        if summary.pending.is_empty()
            || summary.errors != 0
            || summary.cancelled
            || summary.action == Action::Keep
        {
            self.summary = Some(summary);
            self.keep();
            return;
        }
        self.committing = true;
        self.launch(move |stop, emit| core::confirmed(summary, stop, emit));
    }

    fn review(&mut self, ui: &mut Ui) {
        let Some(summary) = &self.summary else {
            self.keep();
            return;
        };
        let first = summary.action == Action::First;
        let count = summary.pending.len();
        ui.heading(if first {
            "Move to first: review originals"
        } else {
            "Remove source: review originals"
        });
        ui.label(if first {
            "One verified copy per source was saved to its first matching destination."
        } else {
            "Copies were saved to every distinct matching destination."
        });
        ui.colored_label(egui::Color32::from_rgb(150,28,20),
            format!("The {count} original file(s) below will be permanently deleted, not sent to the Recycle Bin."));
        ui.label("The copies contain file bytes, not original file permissions or dates. Each file will be verified again.");
        ui.separator();
        egui::ScrollArea::both()
            .id_salt("review-collection")
            .max_height((ui.available_height() - 83.).max(60.))
            .show(ui, |ui| {
                for item in &summary.pending {
                    ui.strong(format!("Original: {}", item.source.path.display()));
                    for dst in &item.copies {
                        ui.label(format!("   Keep copy: {}", dst.path.display()));
                    }
                }
            });
        ui.separator();
        ui.checkbox(
            &mut self.checked,
            "I understand this permanently deletes the listed originals.",
        );
        ui.horizontal(|ui| {
            if ui.button("Keep originals").clicked() {
                self.keep();
            }
            if ui
                .add_enabled(
                    self.checked,
                    egui::Button::new(if first {
                        "Complete move and delete originals"
                    } else {
                        "Permanently delete originals"
                    }),
                )
                .clicked()
            {
                self.confirm();
            }
        });
    }

    fn results(&mut self, ui: &mut Ui) -> bool {
        let busy = self.progress.is_some();
        if busy {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(if self.cancel.load(Ordering::Relaxed) {
                    "Stopping…"
                } else if self.committing {
                    "Verifying copies and removing confirmed originals…"
                } else {
                    "Scanning with NFD…"
                });
                ui.label(format!("{} updates", self.shown));
            });
        } else if let Some(s) = &self.summary {
            let state = if s.cancelled {
                "Stopped"
            } else if s.errors != 0 {
                "Finished with errors"
            } else {
                "Finished"
            };
            ui.strong(format!(
                "{state}: {} scanned, {} records, {} copies, {} catalogs, {} errors",
                s.scanned, s.records, s.copies, s.catalogs, s.errors
            ));
            if s.copies + s.catalogs != 0 || self.settings.log {
                ui.label(format!("Result: {}", s.output.display()));
            }
            if s.action != Action::Keep {
                ui.label(format!(
                    "Originals removed: {}. Copies are never overwritten.",
                    s.removed
                ));
            }
        }
        if !self.failure.is_empty() {
            ui.colored_label(egui::Color32::DARK_RED, &self.failure);
        }
        if self.shown > self.rows.len() {
            ui.label("Showing the last 2,000 status lines.");
        }
        ui.separator();
        let height = (ui.available_height() - 43.).max(36.);
        egui::ScrollArea::both()
            .id_salt("collection-results")
            .stick_to_bottom(busy)
            .max_height(height)
            .show_rows(ui, 17., self.rows.len(), |ui, range| {
                for i in range {
                    let row = &self.rows[i];
                    let text = format!("{}   {}", row.file.display(), row.status);
                    ui.colored_label(
                        if row.error {
                            egui::Color32::DARK_RED
                        } else {
                            ui.visuals().text_color()
                        },
                        text,
                    );
                }
            });
        ui.separator();
        ui.horizontal(|ui| {
            if busy {
                if ui.button("Stop").clicked() {
                    self.stop();
                }
                return false;
            }
            if ui.button("Back").clicked() {
                self.page = Page::Form;
            }
            ui.button("Close").clicked()
        })
        .inner
    }

    pub(super) fn draw(&mut self, ui: &mut Ui, flags: &Flags) -> bool {
        self.poll(ui.ctx());
        match self.page {
            Page::Help => {
                ui.heading("Format");
                for (name, meaning) in template::KEYS {
                    ui.label(format!("{{{name}}} - {meaning}"));
                }
                ui.label(
                    "Use relative paths only. Files that already exist will never be overwritten.",
                );
                if ui.button("OK").clicked() {
                    self.page = Page::Form;
                }
                return false;
            }
            Page::Results | Page::Running => return self.results(ui),
            Page::Review => {
                self.review(ui);
                return false;
            }
            Page::Form => (),
        }
        let icons = widgets::Icons::new(ui.ctx());
        let at = ui.max_rect().min - vec2(11., 11.);
        let extra = (ui.max_rect().width() - 661.).max(0.);
        let r = |x, y, w, h| Rect::from_min_size(at + vec2(x, y), vec2(w, h));
        let cfg = &mut self.settings;
        path_field(ui, r(11., 11., 575. + extra, 23.), "Source", &mut self.root);
        if icons
            .button(ui, r(592. + extra, 11., 80., 23.), "", "...", true)
            .clicked()
            && let Some(p) = rfd::FileDialog::new().set_title("Directory").pick_folder()
        {
            self.root = p;
        }
        widgets::combo(ui, r(11., 40., 200., 23.), "flags", "Flags", |ui| {
            for (name, flag) in core::FLAGS.iter().zip(&mut cfg.flags) {
                ui.checkbox(flag, *name);
            }
        });
        check(
            ui,
            r(217., 42., 104., 20.),
            "Subdirectories",
            &mut cfg.subdirs,
            true,
        );
        check(ui, r(323., 42., 57., 20.), "Log", &mut cfg.log, true);
        let start = icons
            .button(ui, r(592. + extra, 40., 80., 23.), "", "Scan", true)
            .clicked();
        widgets::group(ui, r(11., 70., 661. + extra, 75.), "Features");
        widgets::group(ui, r(15., 92., 129., 50.), "Read buffer size");
        widgets::group(ui, r(150., 92., 130., 50.), "File buffer size");
        size_combo(
            ui,
            r(19., 114., 120., 23.),
            "read-buffer",
            &mut cfg.buffers.read,
            &READ_SIZES,
        );
        size_combo(
            ui,
            r(155., 114., 120., 23.),
            "file-buffer",
            &mut cfg.buffers.file,
            &FILE_SIZES,
        );
        let (sse, avx) = storage::Buffers::available();
        check(
            ui,
            r(286., 108., 54., 21.),
            "SSE2",
            &mut cfg.buffers.sse2,
            sse,
        )
        .on_hover_text("Use 16-byte blocks when verifying copies.");
        check(
            ui,
            r(341., 108., 62., 21.),
            "AVX2",
            &mut cfg.buffers.avx2,
            avx,
        )
        .on_hover_text("Use 32-byte blocks when verifying copies.");
        widgets::group(ui, r(11., 152., 661. + extra, 77.), "Filter");
        check(
            ui,
            r(14., 173., 94., 21.),
            "All file types",
            &mut cfg.all_files,
            true,
        );
        check(
            ui,
            r(14., 203., 94., 21.),
            "All types",
            &mut cfg.all_types,
            true,
        );
        multi(
            ui,
            r(109., 172., 200., 23.),
            "File types",
            core::FAMILIES,
            &mut cfg.files,
            !cfg.all_files,
        );
        multi(
            ui,
            r(109., 202., 200., 23.),
            "Types",
            core::KINDS,
            &mut cfg.kinds,
            !cfg.all_types,
        );
        check(
            ui,
            r(315., 203., 100., 21.),
            "Unknown",
            &mut cfg.unknown,
            !cfg.all_types,
        );
        widgets::group(ui, r(11., 236., 661. + extra, 46.), "Result");
        path_field(
            ui,
            r(15., 256., 568. + extra, 23.),
            "Destination",
            &mut cfg.result,
        )
        .on_hover_text(
            "A relative result folder is inside the source. Existing files are never overwritten.",
        );
        if icons
            .button(ui, r(589. + extra, 256., 80., 23.), "", "...", true)
            .clicked()
            && let Some(p) = rfd::FileDialog::new()
                .set_title("Result directory")
                .pick_folder()
        {
            cfg.result = p;
        }
        check(
            ui,
            r(12., 288., 100., 20.),
            "Catalog",
            &mut cfg.catalog,
            true,
        );
        widgets::border(ui, r(12., 306., 659. + extra, 29.));
        field(
            ui,
            r(15., 309., 630. + extra, 23.),
            "catalog-format",
            &mut cfg.catalog_format,
            cfg.catalog,
        );
        let help_cat = icons
            .button(ui, r(650. + extra, 309., 19., 23.), "", "?", cfg.catalog)
            .clicked();
        check(ui, r(12., 341., 100., 20.), "Copy", &mut cfg.copy, true);
        widgets::border(ui, r(12., 359., 659. + extra, 29.));
        field(
            ui,
            r(15., 362., 419. + extra, 23.),
            "copy-format",
            &mut cfg.copy_format,
            cfg.copy,
        );
        if !cfg.copy {
            cfg.action = Action::Keep;
        }
        let mutate = cfg.copy && cfg!(windows);
        let mut remove = cfg.action == Action::Remove;
        let mut first = cfg.action == Action::First;
        if check(
            ui,
            r(440. + extra, 364., 111., 21.),
            "Remove source",
            &mut remove,
            mutate,
        )
        .on_hover_text(
            "Copy all matching destinations. Review and confirm before deleting any original.",
        )
        .changed()
        {
            cfg.action = if remove { Action::Remove } else { Action::Keep };
        }
        if check(
            ui,
            r(552. + extra, 364., 98., 21.),
            "Move to first",
            &mut first,
            mutate,
        )
        .on_hover_text(
            "Copy to the first match only. Review and confirm before deleting any original.",
        )
        .changed()
        {
            cfg.action = if first { Action::First } else { Action::Keep };
        }
        let help_copy = icons
            .button(ui, r(650. + extra, 362., 19., 23.), "", "?", cfg.copy)
            .clicked();
        if help_cat || help_copy {
            self.page = Page::Help;
        }
        if start {
            self.start(flags);
        }
        if icons
            .button(ui, r(592. + extra, 394., 80., 23.), "", "Close", true)
            .clicked()
        {
            self.settings.action = Action::Keep;
            return true;
        }
        false
    }
}

fn path_field(ui: &mut Ui, rect: Rect, id: &str, value: &mut PathBuf) -> egui::Response {
    let mut text = value.to_string_lossy().to_string();
    let result = field(ui, rect, id, &mut text, true);
    if result.changed() {
        *value = text.into();
    }
    result
}
fn field(ui: &mut Ui, rect: Rect, id: &str, value: &mut String, enabled: bool) -> egui::Response {
    widgets::inside(ui, rect, id, |ui| {
        if !enabled {
            ui.disable();
        }
        ui.add_sized(
            rect.size(),
            egui::TextEdit::singleline(value)
                .desired_width(rect.width())
                .font(widgets::controls(ui)),
        )
    })
}
fn check(ui: &mut Ui, rect: Rect, name: &str, v: &mut bool, enabled: bool) -> egui::Response {
    widgets::inside(ui, rect, name, |ui| {
        if !enabled {
            ui.disable();
        }
        ui.spacing_mut().interact_size.y = 17.;
        ui.spacing_mut().icon_width = 14.;
        ui.spacing_mut().icon_spacing = 4.;
        ui.checkbox(v, name)
    })
}
fn multi(
    ui: &mut Ui,
    rect: Rect,
    id: &str,
    items: &[&'static str],
    set: &mut BTreeSet<&'static str>,
    enabled: bool,
) {
    widgets::inside(ui, rect, id, |ui| {
        if !enabled {
            ui.disable();
        }
        let text = if set.is_empty() {
            id.to_string()
        } else {
            set.iter().copied().collect::<Vec<_>>().join(", ")
        };
        widgets::combo(ui, rect, "flags", &text, |ui| {
            for &name in items {
                let mut selected = set.contains(name);
                if ui.checkbox(&mut selected, name).changed() {
                    if selected {
                        set.insert(name);
                    } else {
                        set.remove(name);
                    }
                }
            }
        });
    });
}

fn size_combo(ui: &mut Ui, rect: Rect, id: &str, value: &mut usize, sizes: &[usize]) {
    let label = |n: usize| {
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
    widgets::combo(ui, rect, id, &label(*value), |ui| {
        for &n in sizes {
            ui.selectable_value(value, n, label(n));
        }
    });
}
