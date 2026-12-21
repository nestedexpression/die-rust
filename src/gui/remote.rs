//! Explicit opt-in remote operations. Opening a dialog or scanning a file
//! does not contact a service, disclose a hash, or install a database.
use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use binaryfacet::updater::{self, Outcome};

#[derive(Default)]
pub(super) struct Update {
    rx: Option<Receiver<Outcome>>,
    stop: Arc<AtomicBool>,
    result: Option<Outcome>,
    error: Option<String>,
    confirmed: bool,
    checking: bool,
}
impl Drop for Update {
    fn drop(&mut self) {
        self.cancel();
    }
}
impl Update {
    pub fn running(&self) -> bool {
        self.rx.is_some()
    }
    pub fn cancel(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
    pub fn take_installed(&mut self) -> bool {
        self.result.take().is_some_and(|r| r.installed)
    }
    pub(super) fn start(&mut self, ctx: &egui::Context, database: PathBuf, check: bool) {
        if self.running() || (!check && !self.confirmed) {
            return;
        }
        self.confirmed = false;
        self.checking = check;
        self.result = None;
        self.error = None;
        let config = updater::Config {
            database,
            source: None,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.stop = cancel.clone();
        let wake = ctx.clone();
        let (sender, rx) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("database-update".into())
            .spawn(move || {
                let result = updater::run(&config, check, Some(&cancel));
                let _ = sender.send(result);
                wake.request_repaint_of(egui::ViewportId::ROOT);
            });
        match thread {
            Ok(_) => self.rx = Some(rx),
            Err(e) => self.error = Some(e.to_string()),
        }
    }
    fn poll(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.rx else {
            return;
        };
        match rx.try_recv() {
            Ok(outcome) => self.result = Some(outcome),
            Err(TryRecvError::Disconnected) => {
                self.error = Some("The update worker stopped before returning a result.".into())
            }
            Err(TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(100));
                return;
            }
        }
        self.rx = None;
    }
}

impl Inspector {
    pub(super) fn update_dialog_ui(&mut self, ctx: &egui::Context, ui: &mut Ui, close: &mut bool) {
        let update = &mut self.updater;
        update.poll(ctx);
        let db = &self.options.db_dir;
        ui.label("Main database");
        ui.add(
            egui::Label::new(db.display().to_string())
                .wrap()
                .selectable(true),
        );
        ui.separator();
        if update.running() {
            *close = false;
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(if update.stop.load(Ordering::Relaxed) {
                    "Cancelling..."
                } else if update.checking {
                    "Checking the signature database..."
                } else {
                    "Updating the signature database..."
                });
                if ui
                    .add_enabled(
                        !update.stop.load(Ordering::Relaxed),
                        egui::Button::new("Cancel"),
                    )
                    .clicked()
                {
                    update.cancel();
                }
            });
            return;
        }
        if let Some(error) = &update.error {
            ui.colored_label(Color32::DARK_RED, error);
        }
        if let Some(result) = &update.result {
            ui.add(egui::Label::new(&result.message).selectable(true).wrap());
            if let Some(name) = &result.release_name {
                ui.label(name);
            }
            if let Some(n) = result.archive_size {
                ui.label(format!("Archive: {}", model::size(n)));
            }
            if result.installed {
                ui.label(format!(
                    "{} signatures. Close to reload the database.",
                    result.signatures
                ));
                return;
            }
        }
        ui.label("Checks use the official Detect It Easy releases on GitHub. No inspected file or file hash is sent.");
        if ui.button("Check for updates").clicked() {
            update.start(ctx, db.clone(), true);
            return;
        }
        ui.checkbox(
            &mut update.confirmed,
            "Download and replace the selected local signature database",
        );
        if ui
            .add_enabled(update.confirmed, egui::Button::new("Update database"))
            .clicked()
        {
            update.start(ctx, db.clone(), false);
        }
    }
    pub(super) fn virus_total_ui(&mut self, ui: &mut Ui) {
        let Some(r) = &self.report else {
            ui.label("Open a file first.");
            return;
        };
        let Some(hash) = r.value["analysis"]["hashes"]["md5"]
            .as_str()
            .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        else {
            ui.label("Enable Analysis, then rescan to calculate the MD5 hash.");
            return;
        };
        ui.label("MD5");
        ui.horizontal(|ui| {
            ui.monospace(hash);
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(hash.to_owned());
            }
        });
        ui.separator();
        ui.label("Opening the report sends only this file's MD5 hash to VirusTotal in your web browser. It does not upload the file.");
        ui.checkbox(
            &mut self.classic.vt_confirmed,
            "Share this hash with VirusTotal",
        );
        self.classic.hash_lookup.draw(
            ui,
            &self.classic.preferences.vt_api_key,
            hash,
            &mut self.classic.vt_confirmed,
        );
        if ui
            .add_enabled(
                self.classic.vt_confirmed,
                egui::Button::new("Open report in browser"),
            )
            .clicked()
        {
            self.classic.vt_confirmed = false;
            ui.ctx().open_url(egui::OpenUrl::new_tab(format!(
                "https://www.virustotal.com/gui/file/{hash}"
            )));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn database_update_does_not_start_without_confirmation() {
        let mut u = Update::default();
        u.start(&egui::Context::default(), PathBuf::new(), false);
        assert!(!u.running());
        assert!(!u.take_installed());
    }
}

// Optional hash-only API mode. A key is carried only in the HTTPS header to
// the fixed service; redirects are disabled and error strings never echo it.
#[derive(Default)]
pub(super) struct HashLookup {
    pending: Option<Receiver<Result<String, String>>>,
    summary: Option<Result<String, String>>,
}
impl HashLookup {
    fn run(
        ctx: &egui::Context,
        key: &str,
        hash: &str,
    ) -> Result<Receiver<Result<String, String>>, String> {
        if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Expected a 64-digit VirusTotal API key.".into());
        }
        if hash.len() != 32 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid MD5 digest.".into());
        }
        let mut secret =
            reqwest::header::HeaderValue::from_str(key).map_err(|_| "Invalid API key.")?;
        secret.set_sensitive(true);
        let url = format!("https://www.virustotal.com/api/v3/files/{hash}");
        let (tx, rx) = mpsc::channel();
        let wake = ctx.clone();
        let id = ctx.viewport_id();
        std::thread::Builder::new()
            .name("hash-report".into())
            .spawn(move || {
                use std::io::Read;
                let response = (|| -> Result<String, String> {
                    let client = reqwest::blocking::Client::builder()
                        .https_only(true)
                        .redirect(reqwest::redirect::Policy::none())
                        .timeout(Duration::from_secs(18))
                        .build()
                        .map_err(|_| "Could not initialize the HTTPS connection.")?;
                    let result = client
                        .get(url)
                        .header("x-apikey", secret)
                        .send()
                        .map_err(|_| "Could not contact VirusTotal.")?;
                    if !result.status().is_success() {
                        return Err(format!(
                            "VirusTotal returned HTTP {}.",
                            result.status().as_u16()
                        ));
                    }
                    let value: Value = serde_json::from_reader(result.take(4 * 1024 * 1024))
                        .map_err(|_| "Unreadable or oversized VirusTotal response.")?;
                    let stats = value["data"]["attributes"]["last_analysis_stats"]
                        .as_object()
                        .ok_or("The service did not return an analysis summary.")?;
                    Ok(stats
                        .iter()
                        .filter_map(|(name, n)| n.as_u64().map(|n| format!("{name}: {n}")))
                        .collect::<Vec<_>>()
                        .join("\n"))
                })();
                let _ = tx.send(response);
                wake.request_repaint_of(id);
            })
            .map_err(|e| e.to_string())?;
        Ok(rx)
    }
    fn draw(&mut self, ui: &mut Ui, key: &str, hash: &str, confirmed: &mut bool) {
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(result) => {
                    self.summary = Some(result);
                    self.pending = None;
                }
                Err(TryRecvError::Disconnected) => {
                    self.summary = Some(Err("The lookup stopped.".into()));
                    self.pending = None;
                }
                Err(TryRecvError::Empty) => {
                    ui.spinner();
                    ui.ctx().request_repaint_after(Duration::from_millis(100));
                }
            }
        }
        if !key.is_empty()
            && ui
                .add_enabled(
                    *confirmed && self.pending.is_none(),
                    egui::Button::new("Look up hash using session API key"),
                )
                .clicked()
        {
            *confirmed = false;
            self.summary = None;
            match Self::run(ui.ctx(), key, hash) {
                Ok(rx) => self.pending = Some(rx),
                Err(e) => self.summary = Some(Err(e)),
            }
        }
        if let Some(result) = &self.summary {
            match result {
                Ok(stats) => {
                    ui.monospace(stats);
                }
                Err(e) => {
                    ui.colored_label(Color32::DARK_RED, e);
                }
            }
        }
    }
}
