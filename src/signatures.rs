//! DiE-JS compatibility. Inputs are never executed. Framework and rule sources
//! are loaded only from the selected, trusted database; no host filesystem,
//! process, module-loader or network APIs are available to guest JavaScript.
//! Boa's loop/stack limits are resource guards, not a security sandbox for
//! untrusted third-party JavaScript. Treat a rule pack like extension code.
mod audio;
mod bindings;
#[cfg(feature = "gui")]
pub mod debugger;
mod dex;
#[cfg(feature = "gui")]
pub mod editor;
mod image;
pub use image::import_hashes;
mod managed;
mod pattern;
mod snapshot;
mod specialize;
use crate::formats::FileInfo;
use boa_engine::{
    Context, JsData, JsString, JsValue, NativeFunction, Source, module::IdleModuleLoader,
    property::Attribute,
};
use boa_gc::{Finalize, Trace};
use regex::Regex;
use serde::Serialize;
use std::{
    cell::RefCell,
    collections::HashSet,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, Ordering},
    },
};
type ResultBox<T> = Result<T, Box<dyn std::error::Error>>;

/// Per-invocation options. Tags refer to the database's _metadata text files,
/// not untrusted comments in the JavaScript source. "extra" is a convenience
/// shorthand for explicitly adding the extra tag to the include filter.
#[derive(Debug, Clone, Default)]
pub struct SignatureOptions {
    pub extra: bool,
    pub verbose: bool,
    pub deep: bool,
    pub heuristic: bool,
    pub aggressive: bool,
    pub first_wrapper: bool,
    pub recursive: bool,
    pub archives: bool,
    pub resources: bool,
    pub overlay: bool,
    /// Optional real file parent for read-only version metadata of directly
    /// imported QtCore DLLs. Never pass a path from an archive member here.
    pub library_root: Option<PathBuf>,
    pub include_tags: Vec<String>,
    pub exclude_tags: Vec<String>,
    /// Cooperative cancellation, checked between scripts and group initialization.
    pub cancel: Option<Arc<AtomicBool>>,
}
impl SignatureOptions {
    fn check_cancelled(&self) -> io::Result<()> {
        if self
            .cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "scan cancelled"));
        }
        Ok(())
    }
}

mod options;
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SignatureMatch {
    pub kind: String,
    pub name: String,
    pub version: String,
    pub options: String,
    pub rule: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RuleFailure {
    pub rule: String,
    pub error: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ScanReport {
    pub matches: Vec<SignatureMatch>,
    pub attempted: usize,
    pub succeeded: usize,
    pub failures: Vec<RuleFailure>,
}

#[derive(Trace, Finalize, JsData)]
struct Host {
    #[unsafe_ignore_trace]
    managed: managed::State,
    #[unsafe_ignore_trace]
    dex: std::cell::OnceCell<Option<dex::Index>>,
    #[unsafe_ignore_trace]
    cancel: Option<Arc<AtomicBool>>,
    first_wrapper: bool,
    // All ignored fields are Rust-owned data; none keeps GC handles.
    #[unsafe_ignore_trace]
    bytes: Arc<[u8]>,
    #[unsafe_ignore_trace]
    info: FileInfo,
    #[unsafe_ignore_trace]
    results: RefCell<Vec<SignatureMatch>>,
    #[unsafe_ignore_trace]
    current: RefCell<String>,
    #[unsafe_ignore_trace]
    patterns: RefCell<std::collections::HashMap<String, Option<pattern::Pattern>>>,
}
const MAX_SOURCE: u64 = 2 * 1024 * 1024;
const MAX_GROUP: usize = 32 * 1024 * 1024;
const MAX_RULES: usize = 8192;

fn plain(path: &Path, dir: bool) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    let redirect = {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0
    };
    #[cfg(not(windows))]
    let redirect = m.file_type().is_symlink();
    if redirect
        || if dir {
            !m.is_dir()
        } else {
            !m.is_file() || m.len() > MAX_SOURCE
        }
    {
        return Err(io::Error::other(format!(
            "not a bounded regular database entry: {}",
            path.display()
        )));
    }
    Ok(())
}
fn source(path: &Path) -> io::Result<String> {
    plain(path, false)?;
    let mut s = String::new();
    fs::File::open(path)?
        .take(MAX_SOURCE + 1)
        .read_to_string(&mut s)?;
    if s.len() > MAX_SOURCE as usize {
        return Err(io::Error::other("rule too large"));
    }
    if s.starts_with('\u{feff}') {
        s.remove(0);
    }
    Ok(s)
}
static INCLUDE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^[ \t]*includeScript\s*\(\s*["']([a-zA-Z0-9_-]+)["']\s*\)\s*;?[ \t]*"#)
        .unwrap()
});

// Expand only literal, database-local helper names. JS cannot choose a path.
fn expand(root: &Path, s: &str, loaded: &mut HashSet<String>, depth: usize) -> io::Result<String> {
    if depth > 16 || loaded.len() > 256 {
        return Err(io::Error::other("include depth or count exceeded"));
    }
    let mut cursor = 0;
    let mut out = String::with_capacity(s.len());
    for captures in INCLUDE.captures_iter(s) {
        let tok = captures.get(0).unwrap();
        out.push_str(&s[cursor..tok.start()]);
        let name = &captures[1];
        if loaded.insert(name.to_owned()) {
            let child = source(&root.join(name))?;
            out.push_str(&expand(root, &child, loaded, depth + 1)?);
            out.push('\n');
        }
        if out.len() > MAX_GROUP {
            return Err(io::Error::other("expanded script too large"));
        }
        cursor = tok.end();
    }
    out.push_str(&s[cursor..]);
    Ok(out)
}

fn rule_order(path: &Path) -> (String, String) {
    // The pinned implementation compares the penultimate suffix as a
    // string, followed by the case-sensitive file name.
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let priority = stem
        .rsplit_once('.')
        .map(|(_, p)| p)
        .filter(|p| !p.is_empty())
        .unwrap_or("9");
    (priority.to_string(), stem.into_owned())
}

fn group_context(
    db: &Path,
    group: &str,
    info: &FileInfo,
    data: Arc<[u8]>,
    options: &SignatureOptions,
    prior: &[SignatureMatch],
    filename: &str,
) -> ResultBox<(Context, HashSet<String>)> {
    let meta = group_image(group, info, &data, options, filename);
    context_from_image(db, info, data, options, prior, &meta, None)
}

fn group_image(
    group: &str,
    info: &FileInfo,
    data: &[u8],
    options: &SignatureOptions,
    filename: &str,
) -> serde_json::Value {
    let mut meta = image::metadata(data, info, group, filename);
    if group == "PE"
        && let Some(root) = &options.library_root
    {
        image::library_versions(root, info, &mut meta);
    }
    meta["scan"] = serde_json::json!({"verbose":options.verbose,"deep":options.deep,
        "heuristic":options.heuristic,"aggressive":options.aggressive,"first_wrapper":options.first_wrapper,
        "recursive":options.recursive,"archives":options.archives,"resources":options.resources,
        "overlay":options.overlay});
    meta
}

fn context_host(
    info: &FileInfo,
    data: Arc<[u8]>,
    options: &SignatureOptions,
    prior: &[SignatureMatch],
    meta: &serde_json::Value,
) -> ResultBox<Context> {
    let mut ctx = Context::builder()
        .module_loader(Rc::new(IdleModuleLoader))
        .can_block(false)
        .build()?;
    ctx.runtime_limits_mut().set_loop_iteration_limit(200_000);
    ctx.runtime_limits_mut().set_stack_size_limit(8192);
    ctx.runtime_limits_mut().set_recursion_limit(128);
    let val = JsValue::from_json(meta, &mut ctx)?;
    ctx.register_global_property(JsString::from("__image"), val, Attribute::READONLY)?;
    ctx.insert_data(Host {
        managed: managed::State::read(&data, meta),
        dex: std::cell::OnceCell::new(),
        cancel: options.cancel.clone(),
        first_wrapper: options.first_wrapper,
        bytes: data,
        info: info.clone(),
        results: RefCell::new(prior.to_vec()),
        current: RefCell::new(String::new()),
        patterns: RefCell::default(),
    });
    ctx.register_global_builtin_callable(
        JsString::from("__native"),
        1,
        NativeFunction::from_fn_ptr(bindings::dispatch),
    )?;
    ctx.eval(Source::from_bytes(include_str!("signatures/bridge.js")))?;
    Ok(ctx)
}

fn context_from_image(
    db: &Path,
    info: &FileInfo,
    data: Arc<[u8]>,
    options: &SignatureOptions,
    prior: &[SignatureMatch],
    meta: &serde_json::Value,
    snapshot: Option<&snapshot::Snapshot>,
) -> ResultBox<(Context, HashSet<String>)> {
    let group = meta["group"].as_str().ok_or("missing rule group")?;
    let dir = db.join(group);
    let mut ctx = context_host(info, data, options, prior, meta)?;
    let mut includes = HashSet::new();
    for (index, init) in [db.join("_init"), dir.join("_init")].iter().enumerate() {
        let expanded;
        let text = if let Some(plan) = snapshot {
            let Some(text) = plan.init[index].as_deref() else {
                continue;
            };
            text
        } else {
            if !init.try_exists()? {
                continue;
            }
            let mut framework = source(init)?;
            // DiE's includeScript loads declarations into the global realm.
            // Boa's strict block-level functions otherwise disappear after
            // this particular conditional include. We provide none of the
            // four native archive APIs, so its legacy branch is unconditional.
            // Only relocate this exact audited include in the stock framework.
            if group == "APK"
                && index == 1
                && crate::analysis::sha256(framework.as_bytes())
                    == "3fbe7108f7f76222544cc8d33e49d5bcd00b6b27395a61fb946400152a299428"
            {
                framework = framework.replacen(
                    "if (!APK_NFD_hasNativeIO) {\r\n    includeScript(\"_apk_legacy\");\r\n}",
                    "\r\nincludeScript(\"_apk_legacy\");\r\n",
                    1,
                );
            }
            expanded = expand(db, &framework, &mut includes, 0)?;
            &expanded
        };
        ctx.eval(Source::from_bytes(text))
            .map_err(|e| format!("{}: {e}", init.display()))?;
    }
    if let Some(plan) = snapshot {
        includes.clone_from(&plan.includes);
    }
    Ok((ctx, includes))
}

fn scan_group(
    db: &Path,
    group: &str,
    info: &FileInfo,
    data: Arc<[u8]>,
    report: &mut ScanReport,
    filename: &str,
    options: &SignatureOptions,
) -> ResultBox<()> {
    let dir = db.join(group);
    if !dir.try_exists()? {
        return Ok(());
    }
    plain(&dir, true)?;
    let mut rules = Vec::<PathBuf>::new();
    for entry in fs::read_dir(&dir)? {
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("sg"))
        {
            rules.push(path);
            if rules.len() > MAX_RULES {
                return Err("too many signatures in one group".into());
            }
        }
    }
    if rules.is_empty() {
        return Ok(());
    }
    let filter = options::TagFilter::load(db, group, options)?;
    rules.retain(|p| filter.allows(p, options));
    if rules.is_empty() {
        return Ok(());
    }
    rules.sort_by_cached_key(|p| rule_order(p));
    let mut prepared = snapshot::Snapshot::verified(db, group, &rules, options);
    options.check_cancelled()?;
    let mut key = None;
    let (mut ctx, includes) = if let Some(plan) = prepared.as_ref() {
        let meta = group_image(group, info, &data, options, filename);
        if report.attempted == 0 && report.matches.is_empty() {
            key = plan.key(&data, info, &meta);
            if let Some(saved) = key.as_ref().and_then(snapshot::recent) {
                *report = saved;
                return Ok(());
            }
        }
        options.check_cancelled()?;
        context_from_image(db, info, data, options, &report.matches, &meta, Some(plan))?
    } else {
        group_context(db, group, info, data, options, &report.matches, filename)?
    };
    let mut total = 0;
    for (index, rule) in rules.into_iter().enumerate() {
        options.check_cancelled()?;
        let id = format!(
            "{group}/{}",
            rule.file_name().unwrap_or_default().to_string_lossy()
        );
        let host = ctx.get_data::<Host>().expect("host initialized");
        *host.current.borrow_mut() = id.clone();
        let checkpoint = host.results.borrow().clone();
        report.attempted += 1;
        let result = (|| -> ResultBox<()> {
            let mut text = if let Some(plan) = prepared.as_mut() {
                let original = std::mem::take(&mut plan.texts[index]);
                if id == "Binary/audio.1.sg" {
                    let host = ctx.get_data::<Host>().expect("host initialized");
                    audio::prune(&original, &host.bytes, options).unwrap_or(original)
                } else {
                    original
                }
            } else {
                let text = source(&rule)?;
                total += text.len();
                if total > MAX_GROUP {
                    return Err("rule group exceeds source budget".into());
                }
                if text.contains("includeScript") {
                    expand(db, &text, &mut includes.clone(), 0)?
                } else {
                    text
                }
            };
            // This upstream Qt script declares tp as both var and block-local
            // const. Modern ECMAScript rejects it before any rule can run.
            // Remove only the unused outer var; never edit the database file.
            if id == "Binary/format_bin.Nintendo-certified-file.1.sg"
                && text.contains("const attr = X.U16(8, e), tp = X.U16(0xA, e)")
            {
                text = text.replacen("var tp, e;", "var e;", 1);
            }
            // Each signature owns its declarations, including detect(). The
            // framework's variables and cached helpers persist across rules.
            let scoped = format!(
                "(function(){{\nbDetected=false; sType=sName=sVersion=sOptions=sLang=sLangVersion='';\n{text}\nreturn detect();\n}})();"
            );
            ctx.eval(Source::from_bytes(&scoped))?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                report.succeeded += 1;
                if options.first_wrapper
                    && !ctx.get_data::<Host>().unwrap().results.borrow().is_empty()
                {
                    break;
                }
            }
            Err(e) => {
                *ctx.get_data::<Host>().unwrap().results.borrow_mut() = checkpoint;
                let error = e.to_string().chars().take(360).collect();
                report.failures.push(RuleFailure { rule: id, error });
            }
        }
    }
    report.matches = ctx.get_data::<Host>().unwrap().results.borrow().clone();
    report
        .matches
        .sort_by_key(|r| options::type_priority(&r.kind));
    options.check_cancelled()?;
    if let Some(key) = key {
        snapshot::remember(key, report);
    }
    Ok(())
}

pub fn scan_with_report(data: &[u8], info: &FileInfo, db: &Path) -> ResultBox<ScanReport> {
    scan_named(data, info, db, "")
}
/// Optional basename enables extension-dependent detections without granting
/// the scripts access to paths or any other file on the system.
pub fn scan_named(
    data: &[u8],
    info: &FileInfo,
    db: &Path,
    filename: &str,
) -> ResultBox<ScanReport> {
    scan_named_with_options(data, info, db, filename, &SignatureOptions::default())
}

pub fn scan_named_with_options(
    data: &[u8],
    info: &FileInfo,
    db: &Path,
    filename: &str,
    options: &SignatureOptions,
) -> ResultBox<ScanReport> {
    options.check_cancelled()?;
    plain(db, true)?;
    let name = Path::new(filename)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();
    let bytes: Arc<[u8]> = Arc::from(data);
    let mut groups = Vec::new();
    let kind = info.format.as_str();
    if !kind.is_empty() && kind != "Binary" && kind.bytes().all(|c| c.is_ascii_alphanumeric()) {
        groups.push(kind);
    }
    // DiE dispatches one primary rule group. Running unrelated generic rules
    // over a typed image creates duplicate and conflicting file detections.
    if groups.is_empty() || !db.join(kind).is_dir() {
        groups.push("Binary");
    }
    // Boa can recursively parse large expressions in upstream framework files.
    // Keep that work off UI stacks and convert engine panics into diagnostics.
    let result = std::thread::scope(|s| -> io::Result<ScanReport> {
        std::thread::Builder::new()
            .name("die-js".into())
            .stack_size(32 * 1024 * 1024)
            .spawn_scoped(s, move || -> io::Result<ScanReport> {
                let mut report = ScanReport::default();
                for group in groups {
                    options.check_cancelled()?;
                    if let Err(e) =
                        scan_group(db, group, info, bytes.clone(), &mut report, &name, options)
                    {
                        if e.downcast_ref::<io::Error>()
                            .is_some_and(|e| e.kind() == io::ErrorKind::Interrupted)
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "scan cancelled",
                            ));
                        }
                        report.attempted += 1;
                        report.failures.push(RuleFailure {
                            rule: format!("{group}/_init"),
                            error: e.to_string(),
                        });
                    }
                }
                Ok(report)
            })?
            .join()
            .map_err(|_| io::Error::other("DiE-JS engine failed while evaluating rules"))?
    })?;
    options.check_cancelled()?;
    if result.attempted == 0
        && !options.extra
        && options.include_tags.is_empty()
        && options.exclude_tags.is_empty()
    {
        return Err("no applicable .sg rules in the selected database".into());
    }
    Ok(result)
}

pub fn scan(data: &[u8], info: &FileInfo, db: &Path) -> ResultBox<Vec<SignatureMatch>> {
    let report = scan_with_report(data, info, db)?;
    if report.succeeded == 0 {
        return Err("none of the applicable DiE-JS signatures ran successfully".into());
    }
    Ok(report.matches)
}

#[cfg(test)]
mod profile;
#[cfg(test)]
mod tests;
