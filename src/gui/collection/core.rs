//! Native collection processing. Every result is produced by a local NFD
//! scan, never by launching the Qt application or the inspected input.
use super::{
    Flags, members,
    storage::{self, Buffers, Pending, Stamp},
    template::{self, Template},
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use binaryfacet::{ScanReport, nfd::NfdMatch};

pub(super) const FLAGS: [&str; 9] = [
    "Deep scan",
    "Heuristic scan",
    "All types",
    "Recursive scan",
    "Verbose",
    "Overlay scan",
    "Resource scan",
    "Archive scan",
    "First Wrapper Only",
];
pub(super) const FAMILIES: &[&str] = &[
    ".NET",
    "Amiga Hunk",
    "APK",
    "Binary",
    "CFBF",
    "COM",
    "DEX",
    "DOS/16M",
    "DOS/4G",
    "ELF32",
    "ELF64",
    "FAT",
    "GEMDOS",
    "Image",
    "IPA",
    "ISO 9660",
    "JAR",
    "Java Class",
    "JPEG",
    "LE",
    "LX",
    "Mach-O32",
    "Mach-O64",
    "Mach-O FAT",
    "MSA",
    "MSDOS",
    "NE",
    "NPM",
    "PDF",
    "PE32",
    "PE64",
    "PNG",
    "Python Bytecode",
    "RAR",
    "ZIP",
];
pub(super) const KINDS: &[&str] = &[
    ".NET Compressor",
    ".NET Obfuscator",
    "APK Obfuscator",
    "APK Tool",
    "Archive",
    "Author",
    "Certificate",
    "Compiler",
    "Compressor",
    "Converter",
    "Corrupted data",
    "Creator",
    "Crypter",
    "Cryptor",
    "Data",
    "Database",
    "Debug data",
    "Document",
    "Dongle Protection",
    "DOS Extender",
    "Format",
    "Generic",
    "Image",
    "Installer",
    "Installer data",
    "JAR Obfuscator",
    "Joiner",
    "Language",
    "Library",
    "Licensing",
    "Linker",
    "Loader",
    "Malware",
    "Obfuscator",
    "Operation system",
    "Overlay",
    "Package",
    "Packer",
    "Personal data",
    "PE Tool",
    "Platform",
    "Player",
    "Producer",
    "Protection",
    "Protector",
    "Protector data",
    "ROM",
    "SFX",
    "SFX data",
    "Sign tool",
    "Source code",
    "Stub",
    "Tool",
    "Trojan",
    "Virtual machine",
    "Virus",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Action {
    #[default]
    Keep,
    Remove,
    First,
}
#[derive(Clone)]
pub(super) struct Settings {
    pub result: PathBuf,
    pub flags: [bool; 9],
    pub subdirs: bool,
    pub log: bool,
    pub buffers: Buffers,
    pub all_files: bool,
    pub all_types: bool,
    pub files: BTreeSet<&'static str>,
    pub kinds: BTreeSet<&'static str>,
    pub unknown: bool,
    pub catalog: bool,
    pub copy: bool,
    pub catalog_format: String,
    pub copy_format: String,
    pub action: Action,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            result: "collection".into(),
            flags: [true, false, false, false, false, false, false, false, false],
            subdirs: true,
            log: false,
            buffers: Buffers::default(),
            all_files: true,
            all_types: true,
            files: BTreeSet::new(),
            kinds: BTreeSet::new(),
            unknown: false,
            catalog: false,
            copy: false,
            catalog_format: template::CATALOG.into(),
            copy_format: template::COPY.into(),
            action: Action::Keep,
        }
    }
}
impl Settings {
    fn options(&self, mut opts: Flags, stop: Arc<AtomicBool>) -> Flags {
        opts.nfd = true;
        opts.signatures = false;
        opts.yara = false;
        opts.yara_dialog = false;
        opts.peid = false;
        opts.auto_engine = false;
        opts.analysis = false;
        opts.disassembly_limit = 0;
        opts.force_file_type = None;
        opts.cancel = Some(stop);
        opts.max_bytes = opts.max_bytes.min(binaryfacet::DEFAULT_LIMIT);
        opts.nested = false;
        opts.signature_options.library_root = None;
        let s = &mut opts.signature_options;
        [
            s.deep,
            s.heuristic,
            opts.all_types,
            s.recursive,
            s.verbose,
            s.overlay,
            s.resources,
            s.archives,
            s.first_wrapper,
        ] = self.flags;
        opts
    }

    fn accepts_family(&self, name: &str, r: &ScanReport) -> bool {
        self.all_files
            || self.files.is_empty()
            || self.files.contains(name)
            || (self.files.contains(".NET") && r.pe_metadata.as_ref().is_some_and(|p| p.has_clr))
            || (self.files.contains("Image") && matches!(name, "PNG" | "JPEG"))
            || (self.files.contains("ZIP") && matches!(name, "JAR" | "IPA" | "APK"))
            || (self.files.contains("MSDOS") && matches!(name, "DOS/16M" | "DOS/4G"))
    }
    fn accepts_kind(&self, k: &str) -> bool {
        self.all_types
            || if self.kinds.is_empty() {
                !self.unknown || k == "Unknown"
            } else {
                self.kinds.iter().any(|v| v.eq_ignore_ascii_case(k))
            }
    }
}

#[derive(Debug)]
pub(super) struct Line {
    pub file: PathBuf,
    pub status: String,
    pub error: bool,
}

#[derive(Debug, Default)]
pub(super) struct Summary {
    pub output: PathBuf,
    pub scanned: usize,
    pub records: usize,
    pub copies: usize,
    pub catalogs: usize,
    pub errors: usize,
    pub removed: usize,
    pub cancelled: bool,
    pub pending: Vec<Pending>,
    pub action: Action,
    pub buffers: Buffers,
}

const MAX_PATHS: usize = 10_000;
const MAX_OUTPUT: u64 = 4 * 1024 * 1024 * 1024;
const MAX_TEXT: usize = 32 * 1024 * 1024;
const MAX_RECORDS: usize = 100_000;
const MAX_COPIES: usize = 20_000;

struct Job<'a> {
    settings: Settings,
    opts: Flags,
    emit: &'a mut dyn FnMut(Line),
    stop: Arc<AtomicBool>,
    summary: Summary,
    catalog: Option<Template>,
    copy: Option<Template>,
    documents: BTreeMap<PathBuf, Vec<u8>>,
    text_size: usize,
    written: u64,
}

fn family(r: &ScanReport) -> String {
    match r.format.format.as_str() {
        "DOS16M" => "DOS/16M".into(),
        "DOS4G" => "DOS/4G".into(),
        "ISO9660" => "ISO 9660".into(),
        name @ ("CFBF" | "IPA" | "FAT" | "RAR") => name.into(),
        "Binary"
            if r.nfd.iter().any(|h| {
                h.kind == "Format"
                    && matches!(h.name.as_str(), "PNG" | "GIF" | "Windows Bitmap" | "TIFF")
            }) =>
        {
            "Image".into()
        }
        _ => r.format.raw_label(),
    }
}

fn describe(ft: &str, h: &NfdMatch) -> String {
    let mut text = format!("{ft} / {}: {}", h.kind, h.name);
    if !h.version.is_empty() {
        text.push_str(&format!(" ({})", h.version));
    }
    if !h.info.is_empty() {
        text.push_str(&format!(" [{}]", h.info));
    }
    text
}

fn unknown(fallback: bool) -> NfdMatch {
    let name = if fallback { "" } else { "Unknown" };
    NfdMatch {
        kind: name.into(),
        name: name.into(),
        version: String::new(),
        info: String::new(),
        offset: None,
    }
}

fn display_file(f: &Path) -> String {
    f.to_string_lossy().replace('\\', "/")
}

impl Job<'_> {
    fn append(&mut self, rel: PathBuf, s: &str) -> io::Result<()> {
        self.text_size = self.text_size.saturating_add(s.len() + 2);
        if self.text_size > MAX_TEXT
            || (self.documents.len() >= MAX_PATHS && !self.documents.contains_key(&rel))
        {
            return Err(io::Error::other("catalog/log safety limit reached"));
        }
        let doc = self.documents.entry(rel).or_default();
        doc.extend_from_slice(s.as_bytes());
        doc.extend_from_slice(b"\r\n");
        Ok(())
    }

    fn problem(&mut self, path: &Path, msg: impl ToString) {
        self.summary.errors += 1;
        let status = msg.to_string();
        (self.emit)(Line {
            file: path.to_owned(),
            status: status.clone(),
            error: true,
        });
        if self.settings.log {
            let _ = self.append(
                "error.log".into(),
                &format!("{}\r\n{status}", display_file(path)),
            );
        }
    }

    fn enumerate(&mut self, root: &Path) -> io::Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        let mut dirs = vec![(root.to_owned(), 0usize)];
        let mut seen = 0usize;
        let out = storage::key(&self.summary.output);
        let canonical_out = match storage::guard(&self.summary.output, false) {
            Ok(_lock) => Some(storage::key(&fs::canonicalize(&self.summary.output)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        while let Some((dir, depth)) = dirs.pop() {
            storage::check(&self.stop)?;
            if depth > 40 {
                return Err(io::Error::other("folder nesting limit reached"));
            }
            let _locks = storage::guard(&dir, false)?;
            if let Some(ref target) = canonical_out {
                let real = storage::key(&fs::canonicalize(&dir)?);
                if real.starts_with(target) {
                    continue;
                }
            }
            for item in fs::read_dir(&dir)? {
                storage::check(&self.stop)?;
                let item = item?;
                let path = item.path();
                if storage::key(&path).starts_with(&out) {
                    continue;
                }
                seen += 1;
                if seen > MAX_PATHS {
                    return Err(io::Error::other(
                        "more than 10,000 entries; select a smaller source folder",
                    ));
                }
                let md = fs::symlink_metadata(&path)?;
                if !storage::plain(&md) {
                    self.problem(&path, "linked, offline or special entry skipped");
                } else if md.is_dir() {
                    if self.settings.subdirs {
                        dirs.push((path, depth + 1));
                    }
                } else {
                    files.push(path);
                }
            }
        }
        files.sort();
        Ok(files)
    }

    fn process(
        &mut self,
        path: &Path,
        data: &[u8],
        source: Option<Stamp>,
        depth: usize,
        budget: &mut members::Budget,
    ) -> io::Result<()> {
        storage::check(&self.stop)?;
        self.summary.scanned += 1;
        let r = binaryfacet::scan_data(path, data, &self.opts).map_err(io::Error::other)?;
        if !r.warnings.is_empty() {
            return Err(io::Error::other(r.warnings.join("; ")));
        }
        let mut originals = Vec::new();
        let mut filtered = Vec::new();
        let no_match = unknown(false);
        let placeholder = unknown(true);
        let mut allowed = false;
        let mut fallback = None;
        for report in std::iter::once(&r).chain(&r.alternates) {
            let ft = family(report);
            let arch = report
                .info
                .get("Architecture")
                .map(String::as_str)
                .or(report.format.architecture.as_deref())
                .unwrap_or("");
            let eligible = self.settings.accepts_family(&ft, report);
            if eligible && !allowed {
                fallback = Some((ft.clone(), arch, &placeholder));
            }
            allowed |= eligible;
            let hits = if report.nfd.is_empty() {
                std::slice::from_ref(&no_match)
            } else {
                &report.nfd[..]
            };
            for hit in hits {
                if self.settings.log {
                    originals.push(describe(&ft, hit));
                }
                if eligible && self.settings.accepts_kind(&hit.kind) {
                    filtered.push((ft.clone(), arch, hit));
                }
            }
        }
        if self.settings.log {
            let text = filtered
                .iter()
                .map(|(ft, _, h)| describe(ft, h))
                .collect::<Vec<_>>()
                .join("\r\n");
            self.append(
                "info.log".into(),
                &format!(
                    "{}\r\nOriginal\r\n{}\r\nFiltered\r\n{text}",
                    display_file(path),
                    originals.join("\r\n")
                ),
            )?;
        }
        if filtered.is_empty()
            && !self.settings.all_types
            && self.settings.unknown
            && let Some(entry) = fallback
        {
            filtered.push(entry);
        }
        if filtered.len() > 512 || self.summary.records.saturating_add(filtered.len()) > MAX_RECORDS
        {
            return Err(io::Error::other("record safety limit reached"));
        }
        self.summary.records += filtered.len();
        let md5 = if !filtered.is_empty()
            && [self.catalog.as_ref(), self.copy.as_ref()]
                .into_iter()
                .flatten()
                .any(|t| t.md5)
        {
            binaryfacet::analysis::md5(data)
        } else {
            String::new()
        };
        let mut destinations = Vec::new();
        let mut names = BTreeSet::new();
        let mut catalogs = BTreeSet::new();
        for (ft, arch, hit) in &filtered {
            if let Some(tpl) = &self.catalog {
                catalogs.insert(Path::new("catalog").join(tpl.render(path, ft, arch, hit, &md5)?));
            }
            if let Some(tpl) = &self.copy
                && (destinations.is_empty() || self.settings.action != Action::First)
            {
                let target = Path::new("files").join(tpl.render(path, ft, arch, hit, &md5)?);
                if names.insert(storage::key(&target)) {
                    destinations.push(target);
                }
            }
        }
        for rel in catalogs {
            self.append(rel, &display_file(path))?;
        }
        let mut copies = Vec::new();
        for rel in destinations {
            self.written = self.written.saturating_add(data.len() as u64);
            if self.written > MAX_OUTPUT || self.summary.copies >= MAX_COPIES || copies.len() >= 64
            {
                return Err(io::Error::other("copy safety limit reached"));
            }
            let saved = storage::publish(
                &self.summary.output,
                &rel,
                data,
                self.settings.buffers,
                &self.stop,
            )?;
            self.summary.copies += 1;
            copies.push(saved);
        }
        if self.settings.action != Action::Keep
            && !copies.is_empty()
            && let Some(source) = source
        {
            if !source.unique() {
                return Err(io::Error::other(
                    "multiple links or no stable identity; original kept",
                ));
            }
            self.summary.pending.push(Pending { source, copies });
        }
        let mut status = filtered
            .iter()
            .take(5)
            .map(|(ft, _, h)| {
                if h.kind.is_empty() {
                    format!("{ft} / Unknown")
                } else {
                    describe(ft, h)
                }
            })
            .collect::<Vec<_>>()
            .join("  |  ");
        if filtered.is_empty() {
            status = "Filtered out".into();
        }
        if filtered.len() > 5 {
            status.push_str(&format!("  (+{} records)", filtered.len() - 5));
        }
        (self.emit)(Line {
            file: path.into(),
            status,
            error: false,
        });
        if depth < 3 && (depth == 0 || self.opts.signature_options.recursive) {
            let opts = self.opts.clone();
            members::visit(path, data, &r, &opts, budget, |label, bytes, remaining| {
                self.process(&label, bytes, None, depth + 1, remaining)
            })?;
        }
        Ok(())
    }

    fn execute(&mut self, root: &Path) -> io::Result<()> {
        storage::check(&self.stop)?;
        if self.settings.catalog {
            self.catalog = Some(Template::parse(&self.settings.catalog_format)?);
        }
        if self.settings.copy {
            self.copy = Some(Template::parse(&self.settings.copy_format)?);
        }
        let writing = self.copy.is_some() || self.catalog.is_some() || self.settings.log;
        self.summary.output = storage::roots(root, &self.settings.result, writing)?;
        let _src = storage::guard(root, false)?;
        let _dst = if writing {
            storage::guard(&self.summary.output, false)?
        } else {
            Vec::new()
        };
        let files = self.enumerate(root)?;
        for path in files {
            storage::check(&self.stop)?;
            let res = storage::load(
                &path,
                self.opts.max_bytes,
                self.settings.buffers,
                self.settings.copy && self.settings.action != Action::Keep,
                &self.stop,
            )
            .and_then(|(data, stamp)| {
                self.process(
                    &path,
                    &data,
                    Some(stamp),
                    0,
                    &mut members::Budget::default(),
                )
            });
            if let Err(e) = res {
                storage::check(&self.stop)?;
                self.problem(&path, e);
                if self.written > MAX_OUTPUT
                    || self.text_size > MAX_TEXT
                    || self.summary.copies >= MAX_COPIES
                    || self.summary.records >= MAX_RECORDS
                {
                    break;
                }
            }
        }
        // Group catalog rows in memory; no append to pre-existing user files.
        for (rel, bytes) in std::mem::take(&mut self.documents) {
            storage::check(&self.stop)?;
            match storage::publish(
                &self.summary.output,
                &rel,
                &bytes,
                self.settings.buffers,
                &self.stop,
            ) {
                Ok(_) if rel.starts_with("catalog") => self.summary.catalogs += 1,
                Ok(_) => (),
                Err(e) => self.problem(&self.summary.output.join(&rel), e),
            }
        }
        Ok(())
    }
}

pub(super) fn run(
    root: PathBuf,
    settings: Settings,
    opts: Flags,
    stop: Arc<AtomicBool>,
    emit: &mut dyn FnMut(Line),
) -> Summary {
    let opts = settings.options(opts, stop.clone());
    let summary = Summary {
        action: settings.action,
        buffers: settings.buffers,
        ..Default::default()
    };
    let mut job = Job {
        settings,
        opts,
        emit,
        stop,
        summary,
        catalog: None,
        copy: None,
        documents: BTreeMap::new(),
        text_size: 0,
        written: 0,
    };
    let result = job.execute(&root);
    job.summary.cancelled = job.stop.load(Ordering::Relaxed);
    if !job.summary.cancelled
        && let Err(e) = result
    {
        job.problem(&root, e);
    }
    if job.summary.errors != 0 || job.summary.cancelled {
        job.summary.pending.clear();
    }
    job.summary
}

/// This is called by the separate, intentionally gated GUI review screen only.
pub(super) fn confirmed(
    mut summary: Summary,
    stop: Arc<AtomicBool>,
    emit: &mut dyn FnMut(Line),
) -> Summary {
    if !matches!(summary.action, Action::Remove | Action::First)
        || summary.cancelled
        || summary.errors != 0
    {
        summary.pending.clear();
        return summary;
    }
    for item in std::mem::take(&mut summary.pending) {
        if stop.load(Ordering::Relaxed) {
            summary.cancelled = true;
            break;
        }
        let file = item.source.path.clone();
        let outcome = storage::commit(item, summary.buffers, &stop);
        let error = outcome.is_err();
        let status = match outcome {
            Ok(()) => {
                summary.removed += 1;
                "Original removed after copy verification".into()
            }
            Err(e) => {
                summary.errors += 1;
                format!("Original kept: {e}")
            }
        };
        emit(Line {
            file,
            status,
            error,
        });
        if error {
            break;
        }
    }
    summary.cancelled |= stop.load(Ordering::Relaxed);
    summary
}
