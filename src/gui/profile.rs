//! Settings for the Rust build. Read only BinaryFacet's own profile, never
//! the Qt application's ini. Test/smoke invocations do not touch the profile.
use super::{Classic, Engine, Flags, Inspector};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub const INITIAL_CLIENT: [f32; 2] = [942., 500.];
pub const MIN_CLIENT: [f32; 2] = [720., 500.];
pub(super) const MAX_RECENT: usize = 25;
const LIMIT: u64 = 512 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub(crate) preferences: super::preferences::Preferences,
    pub client: [f32; 2],
    pub maximized: bool,
    pub advanced: bool,
    pub stay_on_top: bool,
    pub scan_after_open: bool,
    pub remember_recent: bool,
    pub save_last_directory: bool,
    pub highlight: bool,
    pub sort_results: bool,
    pub format_results: bool,
    pub hide_unknown: bool,
    pub recent: Vec<PathBuf>,
    pub last_directory: Option<PathBuf>,
    engine: Engine,
    analysis: bool,
    disassembly_limit: usize,
    max_bytes: u64,
    recursive: bool,
    overlay: bool,
    resources: bool,
    archives: bool,
    first_wrapper: bool,
    all_types: bool,
    aggressive: bool,
    deep: bool,
    heuristic: bool,
    verbose: bool,
    include_tags: Vec<String>,
    exclude_tags: Vec<String>,
    db: Option<PathBuf>,
    custom: Option<PathBuf>,
    use_custom: bool,
    yara: Option<PathBuf>,
    peid: Option<PathBuf>,
}
impl Default for Profile {
    fn default() -> Self {
        // Defaults from the 4.1.0 Windows portable distribution, not the
        // command line scanner's deliberately smaller, explicit flag set.
        Self {
            preferences: Default::default(),
            client: INITIAL_CLIENT,
            maximized: false,
            advanced: false,
            stay_on_top: false,
            scan_after_open: true,
            remember_recent: true,
            save_last_directory: true,
            highlight: true,
            sort_results: true,
            format_results: true,
            hide_unknown: false,
            recent: Vec::new(),
            last_directory: None,
            engine: Engine::Automatic,
            analysis: true,
            disassembly_limit: 128,
            max_bytes: binaryfacet::DEFAULT_LIMIT,
            recursive: true,
            overlay: false,
            resources: false,
            archives: false,
            first_wrapper: false,
            all_types: false,
            aggressive: false,
            deep: true,
            heuristic: true,
            verbose: true,
            include_tags: Vec::new(),
            exclude_tags: Vec::new(),
            db: None,
            custom: None,
            use_custom: true,
            yara: None,
            peid: None,
        }
    }
}
#[derive(Default)]
pub struct Session {
    pub values: Profile,
    filename: Option<PathBuf>,
    primary: Option<std::fs::File>,
}
pub(super) fn local_absolute(path: &Path) -> bool {
    if !path.is_absolute() || path.as_os_str().len() > 32768 {
        return false;
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if !matches!(path.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        {
            return false;
        }
    }
    true
}
fn directory() -> Option<PathBuf> {
    // A scratch location is useful for isolated layout tests and portable
    // installations. Do not let a relative working directory supply settings.
    if let Some(dir) = std::env::var_os("BINARYFACET_GUI_CONFIG") {
        let path = PathBuf::from(dir);
        return local_absolute(&path).then_some(path);
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_owned))
    {
        if dir.join("portable").is_file() {
            return Some(dir);
        }
    }
    #[cfg(windows)]
    let dir = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    #[cfg(not(windows))]
    let dir = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".config")))?;
    local_absolute(&dir).then(|| dir.join("BinaryFacet"))
}
fn sanitize_paths(paths: &mut Vec<PathBuf>) {
    let mut seen = std::collections::HashSet::new();
    paths.retain(|p| local_absolute(p) && seen.insert(p.to_string_lossy().to_lowercase()));
    paths.truncate(MAX_RECENT);
}
fn sanitize_tags(tags: &mut Vec<String>) {
    tags.retain(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control));
    tags.truncate(512);
}
impl Profile {
    fn sanitize(&mut self) {
        self.preferences.sanitize();
        if !self
            .client
            .iter()
            .all(|n| n.is_finite() && *n > 0. && *n <= 16384.)
        {
            self.client = INITIAL_CLIENT;
        }
        for (n, min) in self.client.iter_mut().zip(MIN_CLIENT) {
            *n = n.max(min);
        }
        self.max_bytes = self.max_bytes.clamp(1024 * 1024, 1024 * 1024 * 1024);
        self.disassembly_limit = self.disassembly_limit.min(2048);
        if !self.remember_recent {
            self.recent.clear();
        }
        if !self.save_last_directory {
            self.last_directory = None;
        }
        sanitize_paths(&mut self.recent);
        sanitize_tags(&mut self.include_tags);
        sanitize_tags(&mut self.exclude_tags);
        for path in [
            &mut self.db,
            &mut self.yara,
            &mut self.custom,
            &mut self.peid,
            &mut self.last_directory,
        ] {
            if path.as_deref().is_some_and(|p| !local_absolute(p)) {
                *path = None;
            }
        }
    }
    pub(super) fn apply(&self, c: &mut Classic, options: &mut Flags) {
        c.preferences.clone_from(&self.preferences);
        c.advanced = self.advanced;
        c.stay_on_top = self.stay_on_top;
        c.scan_after_open = self.scan_after_open;
        c.remember_recent = self.remember_recent;
        c.save_last_directory = self.save_last_directory;
        c.highlight = self.highlight;
        c.format_results = self.format_results;
        c.sort_results = self.sort_results;
        c.hide_unknown = self.hide_unknown;
        c.recent = self.recent.clone();
        c.last_directory = self.last_directory.clone();
        c.engine = self.engine;
        if let Some(db) = &self.db {
            options.db_dir = db.clone();
        }
        // Older profiles persisted null for the GUI default. Use the build's
        // default profile there, but never replace a configured path, even
        // when it is missing or points at the legacy beta rules with errors.
        options.yara_dir = self
            .yara
            .clone()
            .unwrap_or_else(|| Flags::default().yara_dir);
        options.all_types = self.all_types;
        options.nfd_sort = self.sort_results;
        if let Some(peid) = &self.peid {
            options.peid_db = peid.clone();
        }
        c.custom_path = self.custom.clone().or_else(|| {
            let db = options.db_dir.parent()?.join("db_custom");
            db.is_dir().then_some(db)
        });
        options.custom_db = if self.use_custom {
            c.custom_path.clone()
        } else {
            None
        };
        options.analysis = self.analysis;
        options.disassembly_limit = self.disassembly_limit;
        options.max_bytes = self.max_bytes;
        self.engine.apply(options);
        let sig = &mut options.signature_options;
        sig.recursive = self.recursive;
        sig.overlay = self.overlay;
        sig.resources = self.resources;
        sig.archives = self.archives;
        sig.first_wrapper = self.first_wrapper;
        sig.aggressive = self.aggressive;
        sig.deep = self.deep;
        sig.heuristic = self.heuristic;
        sig.verbose = self.verbose;
        sig.include_tags = self.include_tags.clone();
        sig.exclude_tags = self.exclude_tags.clone();
    }
    pub(super) fn capture(&mut self, c: &Classic, f: &Flags) {
        self.preferences.clone_from(&c.preferences);
        self.preferences.vt_api_key.clear();
        self.advanced = c.advanced;
        self.stay_on_top = c.stay_on_top;
        self.scan_after_open = c.scan_after_open;
        self.remember_recent = c.remember_recent;
        self.save_last_directory = c.save_last_directory;
        self.highlight = c.highlight;
        self.format_results = c.format_results;
        self.sort_results = c.sort_results;
        self.hide_unknown = c.hide_unknown;
        self.recent = c.recent.clone();
        self.last_directory = c.last_directory.clone();
        self.engine = c.engine;
        let base = Flags::default();
        self.db = (f.db_dir != base.db_dir).then(|| f.db_dir.clone());
        // An explicitly configured path remains explicit on a no-op save.
        // Unconfigured installations keep a relocatable default.
        if self.yara.as_ref() != Some(&f.yara_dir) {
            self.yara = (f.yara_dir != base.yara_dir).then(|| f.yara_dir.clone());
        }
        self.all_types = f.all_types;
        self.peid = (f.peid_db != base.peid_db).then(|| f.peid_db.clone());
        self.custom = f.custom_db.clone().or_else(|| c.custom_path.clone());
        self.use_custom = f.custom_db.is_some() || self.custom.is_none();
        self.analysis = f.analysis;
        self.disassembly_limit = f.disassembly_limit;
        self.max_bytes = f.max_bytes;
        let sig = &f.signature_options;
        self.recursive = sig.recursive;
        self.overlay = sig.overlay;
        self.resources = sig.resources;
        self.archives = sig.archives;
        self.first_wrapper = sig.first_wrapper;
        self.aggressive = sig.aggressive;
        self.deep = sig.deep;
        self.heuristic = sig.heuristic;
        self.verbose = sig.verbose;
        self.include_tags = sig.include_tags.clone();
        self.exclude_tags = sig.exclude_tags.clone();
        self.sanitize();
    }
}
impl Session {
    pub fn load(smoke: bool) -> Self {
        if smoke {
            return Self::default();
        }
        let Some(dir) = directory() else {
            return Self::default();
        };
        Self::from_path(dir.join("binaryfacet-gui.json"))
    }
    fn from_path(filename: PathBuf) -> Self {
        let mut values = Profile::default();
        if let Ok(meta) = filename.symlink_metadata() {
            if !meta.file_type().is_file() || meta.len() > LIMIT {
                return Self::default();
            }
            let Ok(file) = std::fs::File::open(&filename) else {
                return Self::default();
            };
            let Ok(v) = serde_json::from_reader(file.take(LIMIT)) else {
                return Self::default();
            };
            values = v;
            values.sanitize();
        }
        Self {
            values,
            filename: Some(filename),
            primary: None,
        }
    }
    pub(super) fn save(&self) -> io::Result<()> {
        let Some(path) = &self.filename else {
            return Ok(());
        };
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        std::fs::create_dir_all(parent)?;
        if path
            .symlink_metadata()
            .is_ok_and(|m| !m.file_type().is_file())
        {
            return Err(io::Error::other("Settings file is not a regular file"));
        }
        let data = serde_json::to_vec_pretty(&self.values).map_err(io::Error::other)?;
        if data.len() as u64 > LIMIT {
            return Err(io::Error::other("Settings size limit exceeded"));
        }
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(&data)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|e| e.error)?;
        Ok(())
    }
}
impl Inspector {
    pub(super) fn save_session(&mut self) {
        if !self.smoke {
            self.session.values.capture(&self.classic, &self.options);
            if let Err(e) = self.session.save() {
                self.fail(format!("Could not save options: {e}"));
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn yara_uses_default_rules_only_for_unconfigured_profiles() {
        let temp = tempfile::tempdir().unwrap();
        let config = temp.path().join("settings.json");
        let supplied = Flags::default().yara_dir;
        // Test binaries can live deeper than the portable resource lookup.
        // On disk, as in production, explicit profile paths must be absolute.
        let legacy = std::path::absolute(binaryfacet::bundled_yara_dialog_dir()).unwrap();
        assert!(supplied.ends_with(binaryfacet::DEFAULT_YARA_PROFILE));
        assert!(legacy.ends_with("yara_rules_4.1.0"));
        let mut c = Classic::default();
        for path in [
            None,
            Some(std::path::absolute(&supplied).unwrap()),
            Some(legacy.clone()),
            Some(temp.path().join("missing custom rules")),
        ] {
            let input = serde_json::json!({"yara": path, "engine": "Yara"});
            std::fs::write(&config, serde_json::to_vec(&input).unwrap()).unwrap();
            let mut session = Session::from_path(config.clone());
            let mut flags = Flags {
                yara_dir: legacy.clone(),
                ..Flags::default()
            };
            session.values.apply(&mut c, &mut flags);
            assert!(flags.yara && flags.yara_dialog);
            assert_eq!(flags.yara_dir, path.as_ref().unwrap_or(&supplied).as_path());
            session.values.capture(&c, &flags);
            session.save().unwrap();
            assert_eq!(Session::from_path(config.clone()).values.yara, path);
        }
        let mut profile = Profile::default();
        let mut flags = Flags {
            yara_dir: legacy.clone(),
            ..Flags::default()
        };
        profile.capture(&c, &flags);
        assert_eq!(profile.yara, Some(legacy));
        flags.yara_dir = supplied;
        profile.capture(&c, &flags);
        assert_eq!(profile.yara, None);
    }
    #[test]
    fn history_and_flags_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("settings.json");
        let (mut c, mut f) = (Classic::default(), Flags::default());
        let mut session = Session::from_path(profile.clone());
        session.values.apply(&mut c, &mut f);
        assert!(c.scan_after_open && c.remember_recent && c.highlight && c.sort_results);
        assert!(
            f.signature_options.recursive
                && f.signature_options.deep
                && f.signature_options.heuristic
                && f.signature_options.verbose
        );
        assert!(
            !f.signature_options.overlay
                && !f.signature_options.resources
                && !f.signature_options.archives
        );
        c.advanced = true;
        for i in 0..31 {
            c.remember(&dir.path().join(format!("sample{i}")));
        }
        c.remember(&dir.path().join("sample15"));
        c.engine = Engine::Yara;
        f.signature_options.include_tags = vec!["build".into()];
        session.values.capture(&c, &f);
        session.save().unwrap();
        let mut next = Session::from_path(profile.clone());
        next.values.apply(&mut c, &mut f);
        assert_eq!(c.recent.len(), MAX_RECENT);
        assert!(c.recent[0].ends_with("sample15"));
        assert_eq!(f.signature_options.include_tags, ["build"]);
        assert!(c.advanced && f.yara && !f.signatures);
        c.remember_recent = false;
        next.values.capture(&c, &f);
        next.save().unwrap();
        assert!(Session::from_path(profile.clone()).values.recent.is_empty());
        std::fs::write(&profile, "not json").unwrap();
        Session::from_path(profile.clone()).save().unwrap();
        assert_eq!(std::fs::read_to_string(profile).unwrap(), "not json");
    }
}

// Single-application mode forwards only a request to inspect a regular local
// file. The primary instance owns a released-on-exit lock; it never opens URLs,
// executes the selected file, or accepts command lines from the rendezvous.
#[derive(Serialize, Deserialize)]
struct OpenRequest {
    path: Option<PathBuf>,
}
impl Session {
    fn request_path(&self) -> Option<PathBuf> {
        self.filename
            .as_ref()
            .map(|p| p.with_file_name("binaryfacet-open.json"))
    }
    fn acquire(&mut self) -> io::Result<bool> {
        if self.primary.is_some() {
            return Ok(true);
        }
        let Some(file) = &self.filename else {
            return Ok(false);
        };
        let parent = file
            .parent()
            .ok_or_else(|| io::Error::other("Missing profile folder"))?;
        std::fs::create_dir_all(parent)?;
        let lock = parent.join("binaryfacet-gui.lock");
        if lock
            .symlink_metadata()
            .is_ok_and(|m| !m.file_type().is_file())
        {
            return Ok(false);
        }
        let handle = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock)?;
        match handle.try_lock() {
            Ok(()) => {
                self.primary = Some(handle);
                Ok(true)
            }
            Err(std::fs::TryLockError::WouldBlock) => Ok(false),
            Err(std::fs::TryLockError::Error(e)) => Err(e),
        }
    }
    pub fn forwarded(&mut self, path: Option<&Path>) -> bool {
        if !self.values.preferences.single
            || self.filename.is_none()
            || self.acquire().unwrap_or(true)
        {
            return false;
        }
        let Some(dest) = self.request_path() else {
            return false;
        };
        let path = match path {
            None => None,
            Some(p) => match std::path::absolute(p) {
                Ok(p) if local_absolute(&p) && super::catalog::plain(&p, false) => Some(p),
                _ => return false,
            },
        };
        let request = OpenRequest { path };
        let send = || -> io::Result<()> {
            let mut tmp = tempfile::NamedTempFile::new_in(
                dest.parent()
                    .ok_or_else(|| io::Error::other("No application folder"))?,
            )?;
            serde_json::to_writer(&mut tmp, &request)?;
            tmp.flush()?;
            tmp.persist_noclobber(&dest).map_err(|e| e.error)?;
            Ok(())
        };
        send().is_ok()
    }
    fn receive(&self) -> Option<OpenRequest> {
        let file = self.request_path()?;
        if self.primary.is_none() || !super::catalog::plain(&file, false) {
            return None;
        }
        let metadata = file.symlink_metadata().ok()?;
        if metadata.len() > 65536 {
            return None;
        }
        let content = std::fs::read(&file).ok()?;
        let req: OpenRequest = serde_json::from_slice(&content).ok()?;
        std::fs::remove_file(&file).ok()?;
        if metadata.modified().ok()?.elapsed().ok()?.as_secs() > 60 {
            return None;
        }
        if let Some(p) = req.path.as_deref()
            && (!local_absolute(p) || !super::catalog::plain(p, false))
        {
            return None;
        }
        Some(req)
    }
}
impl Inspector {
    pub(super) fn poll_forwarded(&mut self, ctx: &eframe::egui::Context) {
        if !self.classic.preferences.single || self.smoke || self.session.filename.is_none() {
            self.session.primary = None;
            return;
        }
        if !self.session.acquire().unwrap_or(false) {
            return;
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(300));
        if self.job.is_some()
            || self.settings
            || self.classic.dialog.is_some()
            || self.error.is_some()
        {
            return;
        }
        if let Some(req) = self.session.receive() {
            ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Focus);
            if let Some(p) = req.path {
                self.open(ctx, p);
            }
        }
    }
}
#[cfg(test)]
mod instance_tests {
    use super::*;
    #[test]
    fn forwards_one_local_file_without_executing_it() {
        let folder = tempfile::tempdir().unwrap();
        let data = folder.path().join("data.txt");
        std::fs::write(&data, b"static sample").unwrap();
        let profile = folder.path().join("prefs.json");
        let mut a = Session::from_path(profile.clone());
        let mut b = Session::from_path(profile);
        a.values.preferences.single = true;
        b.values.preferences.single = true;
        assert!(!a.forwarded(None));
        assert!(b.forwarded(Some(&data)));
        assert_eq!(a.receive().unwrap().path, Some(data.clone()));
        assert!(a.receive().is_none());
        assert_eq!(std::fs::read(data).unwrap(), b"static sample");
        drop(a);
        assert!(!b.forwarded(None));
    }
}
