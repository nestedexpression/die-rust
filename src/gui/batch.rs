//! Directory scans never follow links or open a scanned file as a program.
use super::*;
use std::io::Write;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Default)]
pub(super) struct Batch {
    pub root: PathBuf,
    recursive: bool,
    rows: Vec<(PathBuf, String)>,
    progress: Option<Receiver<(PathBuf, String)>>,
    cancel: Arc<AtomicBool>,
    status: String,
}
impl Drop for Batch {
    fn drop(&mut self) {
        self.stop();
    }
}
impl Batch {
    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
    pub fn poll(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.progress else {
            return;
        };
        for _ in 0..128 {
            match rx.try_recv() {
                Ok(row) => self.rows.push(row),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.progress = None;
                    self.status = if self.cancel.load(Ordering::Relaxed) {
                        "Stopped".into()
                    } else {
                        "Finished".into()
                    };
                    return;
                }
            }
        }
        ctx.request_repaint_after(Duration::from_millis(100));
    }
    fn start(&mut self, mut flags: Flags) {
        if !catalog::plain(&self.root, true) {
            self.status = "Choose a local directory, not a link.".into();
            return;
        }
        self.rows.clear();
        let root = self.root.clone();
        let recursive = self.recursive;
        let (sender, rx) = mpsc::sync_channel(64);
        self.cancel = Arc::new(AtomicBool::new(false));
        flags.cancel = Some(self.cancel.clone());
        flags.force_file_type = None;
        flags.disassembly_limit = 0;
        flags.analysis = false;
        let cancel = self.cancel.clone();
        let worker = std::thread::Builder::new()
            .name("directory-scan".into())
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let mut work = vec![(root, 0usize)];
                let mut visited = 0usize;
                while let Some((dir, depth)) = work.pop() {
                    if cancel.load(Ordering::Relaxed) {
                        return;
                    }
                    let entries = match std::fs::read_dir(&dir) {
                        Ok(it) => it,
                        Err(e) => {
                            let _ = sender.send((dir, e.to_string()));
                            continue;
                        }
                    };
                    for entry in entries.flatten() {
                        if cancel.load(Ordering::Relaxed) {
                            return;
                        }
                        let path = entry.path();
                        visited += 1;
                        if visited > 10000 {
                            let _ = sender
                                .send((dir, "Stopped at the 10,000-entry safety limit.".into()));
                            return;
                        }
                        if recursive && depth < 32 && catalog::plain(&path, true) {
                            work.push((path, depth + 1));
                            continue;
                        }
                        if !catalog::plain(&path, false) {
                            continue;
                        }
                        let text = match binaryfacet::scan_file(&path, &flags) {
                            Ok(report) => {
                                let mut names = vec![report.format.raw_label()];
                                names.extend(
                                    report
                                        .signatures
                                        .iter()
                                        .take(64)
                                        .map(|s| format!("{}: {}", s.kind, s.name)),
                                );
                                names.extend(report.yara.iter().take(64).map(|s| s.id.clone()));
                                names.extend(report.peid.iter().take(64).map(|s| s.name.clone()));
                                names.extend(report.warnings.iter().take(2).cloned());
                                names.join(" | ").chars().take(4096).collect()
                            }
                            Err(e) => e,
                        };
                        if sender.send((path, text)).is_err() {
                            return;
                        }
                    }
                }
            });
        match worker {
            Ok(_) => {
                self.progress = Some(rx);
                self.status = "Scanning".into();
            }
            Err(e) => self.status = e.to_string(),
        }
    }
    fn text(&self) -> String {
        self.rows
            .iter()
            .map(|(p, s)| format!("{}\t{}\n", p.display(), s.replace(['\r', '\n', '\t'], " ")))
            .collect()
    }
    pub fn draw(&mut self, ui: &mut Ui, flags: &mut Flags) -> Option<PathBuf> {
        let busy = self.progress.is_some();
        let mut open = None;
        ui.group(|ui| {
            ui.label("Directory");
            ui.horizontal(|ui| {
                let mut path = self.root.to_string_lossy().to_string();
                if ui
                    .add_enabled(
                        !busy,
                        egui::TextEdit::singleline(&mut path)
                            .desired_width((ui.available_width() - 175.).max(80.)),
                    )
                    .changed()
                {
                    self.root = PathBuf::from(path);
                }
                if ui.add_enabled(!busy, egui::Button::new("...")).clicked() {
                    if let Some(dir) = rfd::FileDialog::new().set_title("Directory").pick_folder() {
                        self.root = dir;
                    }
                }
                if ui.button(if busy { "Stop" } else { "Scan" }).clicked() {
                    if busy {
                        self.stop();
                    } else {
                        self.start(flags.clone());
                    }
                }
            });
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.recursive, "Subdirectories");
                    egui::ComboBox::from_id_salt("batch-flags")
                        .selected_text("Flags")
                        .width(150.)
                        .show_ui(ui, |ui| {
                            ui.checkbox(&mut flags.signature_options.deep, "Deep scan");
                            ui.checkbox(&mut flags.signature_options.heuristic, "Heuristic scan");
                            ui.checkbox(&mut flags.signature_options.verbose, "Verbose");
                        });
                });
            });
        });
        let h = (ui.available_height() - 34.).max(65.);
        egui::ScrollArea::vertical()
            .max_height(h)
            .auto_shrink([false, false])
            .show_rows(ui, 20., self.rows.len(), |ui, range| {
                for (p, s) in &self.rows[range] {
                    let t = format!("{}    {}", p.display(), s);
                    let r = ui
                        .add(
                            egui::Label::new(RichText::new(&t).monospace())
                                .truncate()
                                .sense(egui::Sense::click()),
                        )
                        .on_hover_text(&t);
                    if r.double_clicked() && !busy && catalog::plain(p, false) {
                        open = Some(p.clone());
                    }
                }
            });
        ui.horizontal(|ui| {
            if ui.add_enabled(!busy, egui::Button::new("Clear")).clicked() {
                self.rows.clear();
                self.status.clear();
            }
            if ui
                .add_enabled(!self.rows.is_empty(), egui::Button::new("Save"))
                .clicked()
            {
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name("scan.txt")
                    .add_filter("Text", &["txt"])
                    .save_file()
                {
                    let result = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(path)
                        .and_then(|mut f| f.write_all(self.text().as_bytes()));
                    self.status = match result {
                        Ok(()) => "Saved".into(),
                        Err(e) => e.to_string(),
                    };
                }
            }
            ui.label(format!("{}   {}", self.rows.len(), self.status));
        });
        open
    }
}
