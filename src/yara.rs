//! Native, read-only YARA scanning using YARA-X.
//! [compile] uses XYara's flat *.yar directory and QFileInfo::baseName()
//! namespace semantics. [compile_recursive] is an explicit extension.
//! No target bytes are executed. [compile] rejects invalid rulesets.
//! [scan_dialog] retains both partial results and explicit compiler errors.
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::{self, Read};
use std::ops::Range;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use yara_x::{Compiler, Rules, Scanner, SourceCode};
use yara_x_parser::ast::{AST, Item, WithSpan};

type Fallible<T> = Result<T, Box<dyn Error>>;
const MAX_FILES: usize = 4096;
const MAX_TREE_ENTRIES: usize = 65_536;
const MAX_SOURCE_BYTES: usize = 64 * 1024 * 1024;
const MAX_EXPANDED_BYTES: usize = 128 * 1024 * 1024;
const MAX_DEPTH: usize = 48;
// Both engines use a one-million-hit per-pattern evaluation limit.
// Bound the serialized result separately; never silently truncate a report.
const MAX_PATTERN_MATCHES: usize = 1_000_000;
const MAX_EVIDENCE: usize = 1_000_000;
const MAX_IDENTIFIER_BYTES: usize = 32 * 1024 * 1024;
const MAX_SCAN_BYTES: usize = 1024 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PatternHit {
    pub id: String,
    pub offset: usize,
    pub length: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct YaraMatch {
    pub id: String,
    pub namespace: String,
    /// Relative to the selected bundle, never an absolute host path.
    pub source_file: String,
    pub tags: Vec<String>,
    /// Ordered [key, value] pairs preserve repeated YARA metadata keys.
    pub metadata: serde_json::Value,
    /// File offsets, not raw content. Truncation affects only this report.
    pub patterns: Vec<PatternHit>,
    pub patterns_truncated: bool,
}

/// Compile once, instantiate a fresh scanner for every independent buffer.
#[derive(Clone)]
pub struct RuleSet {
    rules: Arc<Rules>,
    // YARA-X's matching_rules() order is unspecified. Classic libyara emits
    // callbacks in source/declaration order, including for global rules.
    order: Arc<BTreeMap<String, BTreeMap<String, usize>>>,
    sources: Arc<BTreeMap<String, String>>,
    restored_warnings: Arc<[String]>,
    entry_symbol: Option<String>,
    source_count: usize,
    rule_count: usize,
}

impl RuleSet {
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }
    pub fn source_count(&self) -> usize {
        self.source_count
    }

    /// The compiler limits retained non-fatal warnings. No errors are ignored.
    pub fn warnings(&self) -> impl Iterator<Item = String> + '_ {
        self.rules
            .warnings()
            .iter()
            .map(ToString::to_string)
            .chain(self.restored_warnings.iter().cloned())
    }

    pub fn scan(&self, data: &[u8]) -> Fallible<Vec<YaraMatch>> {
        if data.len() > MAX_SCAN_BYTES {
            return Err("YARA input exceeds 1 GiB; refusing to scan a truncated file".into());
        }
        let mut scanner = Scanner::new(&self.rules);
        if let Some(name) = &self.entry_symbol {
            let ep = match classic_entry_point(data) {
                Some(offset) => serde_json::json!([0, offset]),
                None => serde_json::json!([0]),
            };
            scanner.set_global(name, ep)?;
        }
        scanner
            .fast_scan(false)
            .max_matches_per_pattern(MAX_PATTERN_MATCHES)
            .set_timeout(Duration::from_secs(60));
        let result = scanner.scan(data)?;
        let mut out = Vec::new();
        let mut remaining = MAX_EVIDENCE;
        let mut identifier_budget = MAX_IDENTIFIER_BYTES;
        let mut matched = result.matching_rules().collect::<Vec<_>>();
        matched.sort_unstable_by_key(|r| self.order[r.namespace()][r.identifier()]);
        for rule in matched {
            let mut patterns = Vec::new();
            let mut patterns_truncated = false;
            'patterns: for pattern in rule.patterns() {
                for hit in pattern.matches() {
                    if remaining == 0 || identifier_budget < pattern.identifier().len() {
                        patterns_truncated = true;
                        break 'patterns;
                    }
                    let range = hit.range();
                    patterns.push(PatternHit {
                        id: pattern.identifier().to_owned(),
                        offset: range.start,
                        length: range.len(),
                    });
                    remaining -= 1;
                    identifier_budget -= pattern.identifier().len();
                }
            }
            out.push(YaraMatch {
                id: rule.identifier().to_owned(),
                namespace: rule.namespace().to_owned(),
                source_file: self.sources[rule.namespace()].clone(),
                tags: rule.tags().map(|t| t.identifier().to_owned()).collect(),
                metadata: rule.metadata().into_json(),
                patterns,
                patterns_truncated,
            });
        }
        Ok(out)
    }
}

/// One compiler or scanner callback. File names are relative to the selected
/// bundle. UI code can display or open them without exposing host paths.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Diagnostic {
    pub file: String,
    pub line: Option<usize>,
    pub message: String,
    pub is_error: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct DialogReport {
    pub matches: Vec<YaraMatch>,
    pub diagnostics: Vec<Diagnostic>,
    /// Original progress total. Includes declarations abandoned by the
    /// release compiler after it reserved a rule slot.
    pub rule_count: usize,
    /// Number of complete declarations actually evaluated by Rust.
    pub evaluated_rule_count: usize,
    pub elapsed_ms: u64,
}

#[derive(Clone, Default)]
struct DialogPlan {
    diagnostics: Vec<Diagnostic>,
    rules: Option<RuleSet>,
    rejected_slots: usize,
    accepted_files: usize,
}

impl Diagnostic {
    fn error(file: &str, message: impl ToString) -> Self {
        Self {
            file: file.into(),
            message: message.to_string(),
            is_error: true,
            line: None,
        }
    }

    fn from_native(file: &str, report: String, is_error: bool) -> Self {
        let line = report
            .lines()
            .find_map(|s| s.trim().strip_prefix("--> "))
            .and_then(|location| location.rsplit(':').nth(1)?.parse().ok());
        Self {
            file: file.into(),
            message: report.lines().next().unwrap_or(&report).to_string(),
            line,
            is_error,
        }
    }
}

// XYara's warnings and errors are not YARA-X's diagnostics. This offline
// manifest is generated by tools/yara_window.py using the pinned compiler.
// It is used only for byte-identical source files. It contains no matches,
// input hashes, precomputed conditions or scan results of any kind.
fn classic_diagnostics(hash: &str) -> Option<&'static [Diagnostic]> {
    static MESSAGES: std::sync::OnceLock<BTreeMap<String, Vec<Diagnostic>>> =
        std::sync::OnceLock::new();
    MESSAGES
        .get_or_init(|| {
            serde_json::from_str(include_str!("yara_classic.json"))
                .expect("checked classic YARA diagnostic catalog")
        })
        .get(hash)
        .map(Vec::as_slice)
}

const RELEASE_ENHANCED_SHA: &str =
    "5630dcac6074a55b8a743f04db9407237092159768f6da099d977df3741ece1c";

// In the pinned *release* build, yr_compiler_add_file reserves a slot in
// parser phase 1 but emits OP_MATCH_RULE only after phase 2 succeeds. An
// unused string leaves its rule without OP_MATCH_RULE. The later broken
// regex stops this file at end-of-input. The directory loop then continues
// with the next root. Keep exactly the completed declarations, not a repair.
// This applies only to the original stock bytes: custom files use YARA-X.
fn completed_release_declarations(source: &mut String) -> Fallible<usize> {
    let bad = source
        .find("rule Anomaly__SectionNameNonPrintable {")
        .ok_or("Missing rejected stock YARA declaration")?;
    let resume = source
        .find("rule Anomaly__SectionZeroRawSize {")
        .ok_or("Missing stock YARA continuation")?;
    let stop = source
        .find("rule Anomaly__LargeOverlay {")
        .ok_or("Missing incomplete stock YARA declaration")?;
    if !(bad < resume && resume < stop) {
        return Err("Unexpected stock YARA declaration order".into());
    }
    source.truncate(stop);
    source.replace_range(bad..resume, "");
    Ok(2)
}

// Trusted built-ins are produced offline from the verified source snapshot.
// No executable code/cache is ever accepted from a scanned file, custom rule
// directory, or writable runtime cache. An index mismatch is a cache miss:
// the normal source compiler remains the authority, not a stale snapshot.
#[cfg(strata_local_yara)]
#[derive(Serialize, serde::Deserialize)]
struct BuiltinInfo {
    adapter: String,
    sources: String,
    engine: String,
    package_sha256: String,
    uncompressed_sha256: String,
    uncompressed_bytes: usize,
    rules: usize,
    warnings: usize,
    rejected_slots: usize,
}

#[cfg(strata_local_yara)]
fn sha_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

#[cfg(strata_local_yara)]
fn adapter_fingerprint() -> &'static str {
    static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        // Changes to the adapter, build features, or dependencies that own
        // the compiled representation invalidate the image without relying
        // on filesystem dates. Strip CR on a Windows autocrlf checkout.
        let mut h = Sha256::new();
        let code = include_str!("yara.rs").replace('\r', "");
        let cfg_test = concat!("#[cfg(", "test)]\nmod tests");
        h.update(code.split_once(cfg_test).map_or(code.as_str(), |v| v.0));
        for line in include_str!("../Cargo.toml")
            .lines()
            .filter(|l| l.starts_with("yara-x"))
        {
            h.update(line);
        }
        let lock = include_str!("../Cargo.lock").replace('\r', "");
        for package in lock.split("[[package]]").skip(1) {
            let name = package.trim_start().lines().next().unwrap_or_default();
            if [
                "yara-x",
                "yara-x-parser",
                "wasmtime",
                "bincode",
                "daachorse",
            ]
            .iter()
            .any(|n| name == format!("name = \"{n}\""))
            {
                h.update(package.trim());
            }
        }
        format!("{:x}", h.finalize())
    })
}

fn source_fingerprint(bundle: &Bundle, files: &[PathBuf]) -> Fallible<String> {
    let mut sha = Sha256::new();
    for file in files {
        sha.update(bundle.origin(file)?.as_bytes());
        sha.update([0]);
        sha.update(bundle.units[file].digest.as_bytes());
    }
    Ok(format!("{:x}", sha.finalize()))
}

#[cfg(strata_local_yara)]
fn unpack_builtin(
    package: &'static [u8],
    info: &BuiltinInfo,
    bundle: &Bundle,
    files: &[PathBuf],
) -> Option<DialogPlan> {
    use flate2::read::DeflateDecoder;
    if info.uncompressed_bytes > 96 * 1024 * 1024 || sha_hex(package) != info.package_sha256 {
        return None;
    }
    let mut raw = Vec::with_capacity(info.uncompressed_bytes);
    DeflateDecoder::new(package)
        .take(info.uncompressed_bytes as u64 + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() != info.uncompressed_bytes || sha_hex(&raw) != info.uncompressed_sha256 {
        return None;
    }

    // Rules::serialize omits compiler warnings. Preserve them in a separate
    // length-prefixed section so strict CLI output doesn't change on a hit.
    let len = u32::from_le_bytes(raw.get(..4)?.try_into().ok()?) as usize;
    let end = 4usize.checked_add(len)?;
    let warnings: Vec<String> = serde_json::from_slice(raw.get(4..end)?).ok()?;
    if warnings.len() != info.warnings {
        return None;
    }
    // Only the two private include_bytes! images can reach this call. YARA-X
    // checks serialization versions and Wasmtime checks target/CPU/ABI. An
    // incompatible native module falls back to the portable WebAssembly
    // bundled by YARA-X; any other incompatibility falls back to source.
    let rules = Rules::deserialize(raw.get(end..)?).ok()?;
    let mut sources = BTreeMap::new();
    let mut plan = DialogPlan::default();
    for file in files {
        let messages = classic_diagnostics(&bundle.units[file].digest)?;
        let mapped = if messages.iter().any(|d| d.is_error) {
            String::new()
        } else {
            plan.accepted_files += 1;
            bundle.origin(file).ok()?
        };
        plan.diagnostics.extend_from_slice(messages);
        sources.insert(bundle.namespace(file).ok()?, mapped);
    }
    plan.rejected_slots = info.rejected_slots;
    let mut set = finalize_rules(
        rules,
        files.len(),
        sources,
        entry_symbol(bundle, files).ok()?,
    )
    .ok()?;
    if set.rule_count() != info.rules {
        return None;
    }
    set.restored_warnings = warnings.into();
    plan.rules = Some(set);
    Some(plan)
}

#[cfg(strata_local_yara)]
fn builtin(bundle: &Bundle, files: &[PathBuf], dialog: bool) -> Option<DialogPlan> {
    use std::sync::OnceLock;
    if !cfg!(all(windows, target_arch = "x86_64")) || !bundle.is_distribution(files) {
        return None;
    }
    static INDEX: OnceLock<Option<BTreeMap<String, BuiltinInfo>>> = OnceLock::new();
    static STOCK: OnceLock<Option<DialogPlan>> = OnceLock::new();
    static SUPPLIED: OnceLock<Option<DialogPlan>> = OnceLock::new();
    let (label, package, cache): (&str, &'static [u8], _) =
        if bundle.units.contains_key(&bundle.root.join("peid.yar")) {
            (
                "supplied",
                include_bytes!("../tools/yara-snapshots/supplied.deflate"),
                &SUPPLIED,
            )
        } else if dialog {
            // The release file set has compiler errors. Its successful
            // declarations must never bypass strict validation.
            (
                "stock",
                include_bytes!("../tools/yara-snapshots/stock.deflate"),
                &STOCK,
            )
        } else {
            return None;
        };
    let index = INDEX
        .get_or_init(|| {
            serde_json::from_str(include_str!("../tools/yara-snapshots/index.json")).ok()
        })
        .as_ref()?;
    let info = index.get(label)?;
    if info.engine != yara_x::VERSION
        || info.sources != source_fingerprint(bundle, files).ok()?
        || info.adapter != adapter_fingerprint()
    {
        return None;
    }
    cache
        .get_or_init(|| unpack_builtin(package, info, bundle, files))
        .clone()
}

fn dialog_plan(path: &Path) -> Fallible<DialogPlan> {
    static CACHE: Mutex<Option<([u8; 32], DialogPlan)>> = Mutex::new(None);
    let single = path.is_file();
    if !single && !path.is_dir() {
        return Err("YARA rules path not found".into());
    }
    let (bundle, files) = match load_bundle(path, false) {
        Err(err) if err.to_string().starts_with("No top-level .yar files") => {
            return Err("No YARA rules were loaded".into());
        }
        other => other?,
    };
    #[cfg(strata_local_yara)]
    if let Some(plan) = builtin(&bundle, &files, true) {
        return Ok(plan);
    }
    let mut sha = Sha256::new();
    sha.update([u8::from(single)]);
    for file in &files {
        sha.update(bundle.origin(file)?.as_bytes());
        sha.update([0]);
        sha.update(bundle.units[file].digest.as_bytes());
    }
    let key: [u8; 32] = sha.finalize().into();
    let cacheable = bundle.referenced.is_empty();
    if cacheable
        && let Some((old, plan)) = &*CACHE.lock().map_err(|_| "YARA cache unavailable")?
        && old == &key
    {
        return Ok(plan.clone());
    }
    let mut plan = DialogPlan::default();
    let compiled = build_internal(bundle, files, Some(&mut plan));
    if plan.accepted_files == 0 && plan.diagnostics.iter().any(|d| d.is_error) {
        if !single {
            plan.diagnostics
                .push(Diagnostic::error("", "No YARA rules were loaded"));
        }
    } else {
        match compiled {
            Ok(rules) => plan.rules = Some(rules),
            Err(err) => plan.diagnostics.push(Diagnostic::error("", err)),
        }
    }
    if cacheable {
        *CACHE.lock().map_err(|_| "YARA cache unavailable")? = Some((key, plan.clone()));
    }
    Ok(plan)
}

/// DiE 4.1 release dialog semantics: compiler errors and successful hits may
/// coexist. Always present error diagnostics. Use [compile] for strict,
/// all-or-nothing validation (the normal native CLI and library workflow).
pub fn scan_dialog(data: &[u8], rule_path: &Path) -> DialogReport {
    let started = std::time::Instant::now();
    let mut report = DialogReport::default();
    match dialog_plan(rule_path) {
        Err(error) => report
            .diagnostics
            .push(Diagnostic::error(&rule_path.to_string_lossy(), error)),
        Ok(plan) => {
            report.diagnostics = plan.diagnostics;
            if let Some(rules) = plan.rules {
                report.evaluated_rule_count = rules.rule_count();
                report.rule_count = report.evaluated_rule_count + plan.rejected_slots;
                match rules.scan(data) {
                    Ok(matches) => report.matches = matches,
                    Err(error) => report.diagnostics.push(Diagnostic::error("", error)),
                }
            }
        }
    }
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    report
}

/// One-shot convenience API. For batch scans use [compile] and [RuleSet::scan].
pub fn scan(data: &[u8], rule_dir: &Path) -> Fallible<Vec<YaraMatch>> {
    if data.len() > MAX_SCAN_BYTES {
        return Err("YARA input exceeds 1 GiB; refusing to scan a truncated file".into());
    }
    compile(rule_dir)?.scan(data)
}

type Cached = Option<([u8; 32], RuleSet)>;
static DISTRIBUTION: Mutex<Cached> = Mutex::new(None);
static CUSTOM: Mutex<Cached> = Mutex::new(None);

fn cached_rules(bundle: Bundle, entries: Vec<PathBuf>) -> Fallible<RuleSet> {
    #[cfg(strata_local_yara)]
    if let Some(rules) = builtin(&bundle, &entries, false).and_then(|plan| plan.rules) {
        return Ok(rules);
    }
    let cache = if bundle.is_distribution(&entries) {
        &DISTRIBUTION
    } else {
        &CUSTOM
    };
    let mut sha = Sha256::new();
    for path in &entries {
        sha.update(bundle.origin(path)?.as_bytes());
        sha.update([0]);
        sha.update(bundle.units[path].digest.as_bytes());
    }
    let key: [u8; 32] = sha.finalize().into();
    let mut guard = cache.lock().map_err(|_| "YARA cache unavailable")?;
    if let Some((old, rules)) = &*guard
        && old == &key
    {
        return Ok(rules.clone());
    }
    let rules = build(bundle, entries)?;
    *guard = Some((key, rules.clone()));
    Ok(rules)
}

struct Unit {
    text: String,
    digest: String,
    includes: Vec<(Range<usize>, PathBuf)>,
}

struct Bundle {
    root: PathBuf,
    recursive: bool,
    units: BTreeMap<PathBuf, Unit>,
    referenced: BTreeSet<PathBuf>,
    available: usize,
}

fn discover(root: &Path, recursive: bool) -> Fallible<Vec<PathBuf>> {
    let mut pending = vec![root.to_owned()];
    let mut files = Vec::new();
    let mut entries = 0;
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir)? {
            entries += 1;
            if entries > MAX_TREE_ENTRIES {
                return Err("YARA directory contains too many entries".into());
            }
            let entry = entry?;
            let ty = entry.file_type()?;
            if ty.is_symlink() {
                continue;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                // Directory junctions are not necessarily reported as symlinks.
                if entry.metadata()?.file_attributes() & 0x400 != 0 {
                    continue;
                }
            }
            let path = entry.path();
            if !recursive {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    // QDir::Files excludes hidden/system entries unless requested.
                    if entry.metadata()?.file_attributes() & 0x6 != 0 {
                        continue;
                    }
                }
                #[cfg(not(windows))]
                if entry.file_name().to_string_lossy().starts_with('.') {
                    continue;
                }
            }
            if ty.is_dir() && recursive {
                pending.push(path);
            } else if ty.is_file()
                && path.extension().is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yar")
                        || (recursive && ext.eq_ignore_ascii_case("yara"))
                })
            {
                files.push(path);
                if files.len() > MAX_FILES {
                    return Err("Too many YARA source files".into());
                }
            }
        }
    }
    // QDir::Name uses a case-sensitive UTF-16 lexical comparison.
    files.sort_by_cached_key(|p| p.to_string_lossy().encode_utf16().collect::<Vec<_>>());
    Ok(files)
}

impl Bundle {
    fn is_distribution(&self, entries: &[PathBuf]) -> bool {
        const NAMES: [&str; 7] = [
            "crypto_signature.yar",
            "DiE_BasicHeuristics_by_DosX.yar",
            "DiE_EnhancedHeuristics_by_DosX.yar",
            "DiE_InterestingThings_by_DosX.yar",
            "malware_analisys.yar",
            "packer_compiler_signatures.yar",
            "packer.yar",
        ];
        !self.recursive
            && self.referenced.is_empty()
            && entries.len() == NAMES.len() + 1
            && ["peid.yar", "DosX_Heuristic.yar"]
                .iter()
                .any(|name| self.units.contains_key(&self.root.join(name)))
            && NAMES
                .iter()
                .all(|n| self.units.contains_key(&self.root.join(n)))
    }
    fn include(&self, from: &Path, name: &str) -> Fallible<PathBuf> {
        let path = Path::new(name);
        if path
            .components()
            .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
            || name.contains(':')
            || name.starts_with('\\')
        {
            return Err(
                format!("{}: YARA include must be relative: {name}", from.display()).into(),
            );
        }
        let parent = from.parent().ok_or("YARA source has no parent")?;
        for base in [parent, self.root.as_path()] {
            // Resolve dot components lexically before probing the filesystem.
            let mut relative = base.strip_prefix(&self.root)?.to_owned();
            let mut within = true;
            for c in path.components() {
                match c {
                    Component::Normal(part) => relative.push(part),
                    Component::CurDir => {}
                    Component::ParentDir if relative.pop() => {}
                    _ => {
                        within = false;
                        break;
                    }
                }
            }
            if !within {
                continue;
            }
            let candidate = self.root.join(relative);
            match candidate.canonicalize() {
                Ok(p) if p.starts_with(&self.root) && p.is_file() => return Ok(p),
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("{}: include {name}: {e}", from.display()).into()),
            }
        }
        Err(format!(
            "{}: missing or out-of-bundle YARA include: {name}",
            from.display()
        )
        .into())
    }

    fn load(&mut self, path: &Path, depth: usize) -> Fallible<()> {
        if depth > MAX_DEPTH {
            return Err("YARA include depth limit exceeded".into());
        }
        if self.units.contains_key(path) {
            return Ok(());
        }
        if self.units.len() >= MAX_FILES {
            return Err("Too many YARA source files".into());
        }
        if !path.starts_with(&self.root) || !path.is_file() {
            return Err(format!("Not a regular YARA source: {}", path.display()).into());
        }
        let mut text = String::new();
        let file = fs::File::open(path)?;
        if file.metadata()?.len() > self.available as u64 {
            return Err("YARA source bundle exceeds 64 MiB".into());
        }
        file.take(self.available as u64 + 1)
            .read_to_string(&mut text)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        self.available = self
            .available
            .checked_sub(text.len())
            .ok_or("YARA source bundle exceeds 64 MiB")?;
        let digest = format!("{:x}", Sha256::digest(text.as_bytes()));
        if text.starts_with('\u{feff}') {
            text.drain(..3);
        }
        let mut includes = Vec::new();
        // Inspect only possible includes. The AST ignores keywords in comments,
        // string literals and regular expressions, including multiline rules.
        // The entire pinned source inventory has no include directives.
        // Checking the content digest avoids reparsing hundreds of kilobytes
        // of metadata/comments just because they contain the word include.
        if classic_diagnostics(&digest).is_none() && text.contains("include") {
            let ast = AST::from(text.as_str());
            for item in ast.items() {
                if let Item::Include(inc) = item {
                    let child = self.include(path, inc.file_name)?;
                    includes.push((inc.span().range(), child));
                }
            }
        }
        let children: Vec<_> = includes.iter().map(|(_, p)| p.clone()).collect();
        self.units.insert(
            path.to_owned(),
            Unit {
                text,
                digest,
                includes,
            },
        );
        for child in children {
            self.referenced.insert(child.clone());
            self.load(&child, depth + 1)?;
        }
        Ok(())
    }

    fn namespace(&self, path: &Path) -> Fallible<String> {
        let origin = self.origin(path)?;
        if self.recursive {
            return Ok(origin);
        }
        // QFileInfo::baseName() removes all suffixes, not only the last.
        Ok(origin.split('.').next().unwrap_or_default().to_owned())
    }
    fn origin(&self, path: &Path) -> Fallible<String> {
        let rel = path.strip_prefix(&self.root)?;
        let name = rel.to_str().ok_or("YARA filenames must be valid Unicode")?;
        Ok(name.replace(std::path::MAIN_SEPARATOR, "/"))
    }

    // Materialize the exact, prechecked source bytes in the original order.
    // The compiler is not allowed to perform a second, unbounded file read.
    fn expand(
        &self,
        path: &Path,
        active: &mut BTreeSet<PathBuf>,
        visited: &mut BTreeSet<PathBuf>,
        budget: &mut usize,
        text: &mut String,
    ) -> Fallible<()> {
        if active.len() > MAX_DEPTH {
            return Err("YARA include depth limit exceeded".into());
        }
        if !active.insert(path.to_owned()) {
            return Err(format!("Circular YARA include at {}", path.display()).into());
        }
        visited.insert(path.to_owned());
        let unit = &self.units[path];
        *budget = budget
            .checked_sub(unit.text.len().max(1))
            .ok_or("Expanded YARA bundle exceeds 128 MiB")?;
        let mut start = 0;
        for (span, child) in &unit.includes {
            text.push_str(&unit.text[start..span.start]);
            text.push('\n');
            self.expand(child, active, visited, budget, text)?;
            text.push('\n');
            start = span.end;
        }
        text.push_str(&unit.text[start..]);
        active.remove(path);
        Ok(())
    }
}

/// Compile a single rule file or the top-level *.yar files in a directory.
/// All include paths must resolve inside that directory (or a single file's
/// parent). A malformed rule reports the source and fails the whole operation.
pub fn compile(rule_dir: &Path) -> Fallible<RuleSet> {
    // Require a freshly computed content digest before reusing compiled rules.
    let (bundle, entries) = load_bundle(rule_dir, false)?;
    if bundle.referenced.is_empty() {
        return cached_rules(bundle, entries);
    }
    build(bundle, entries)
}

/// Extension for non-XYara bundles. Discover both .yar and .yara recursively,
/// using relative path namespaces and not scanning include targets twice.
pub fn compile_recursive(rule_dir: &Path) -> Fallible<RuleSet> {
    let (bundle, entries) = load_bundle(rule_dir, true)?;
    build(bundle, entries)
}

fn load_bundle(rule_dir: &Path, recursive: bool) -> Fallible<(Bundle, Vec<PathBuf>)> {
    let selected = rule_dir
        .canonicalize()
        .map_err(|e| format!("Cannot open YARA source {}: {e}", rule_dir.display()))?;
    let (root, entries) = if selected.is_file() {
        (
            selected
                .parent()
                .ok_or("YARA source has no parent")?
                .to_owned(),
            vec![selected],
        )
    } else {
        let entries = discover(&selected, recursive)?;
        (selected, entries)
    };
    if entries.is_empty() {
        let kind = if recursive {
            ".yar or .yara"
        } else {
            "top-level .yar"
        };
        return Err(format!("No {kind} files in {}", rule_dir.display()).into());
    }
    let mut bundle = Bundle {
        root,
        recursive,
        units: BTreeMap::new(),
        referenced: BTreeSet::new(),
        available: MAX_SOURCE_BYTES,
    };
    for file in &entries {
        bundle.load(file, 0)?;
    }
    Ok((bundle, entries))
}

// Classic libyara 4.5.2 scan.c, _yr_scan_verify_re_match: for a
// forward-only /[class]{N}/ the wide callback gets byte (not wide) fullword
// flags. Reify the wide branch in bytes before evaluation so counts, offsets,
// lengths, conditions and dependent rules all see the same evidence. Keep
// this narrow: no literal atom, no negated/escaped classes, no variable runs.
fn forward_wide_repeat(p: &yara_x_parser::ast::RegexpPattern<'_>) -> Option<String> {
    p.modifiers.fullword()?;
    p.modifiers.wide()?;
    let re = &p.regexp;
    let (class, count) = re
        .src
        .strip_prefix('[')?
        .strip_suffix('}')?
        .split_once("]{")?;
    let n = count.parse::<u16>().ok()?;
    if !(2..=4096).contains(&n)
        || count != n.to_string()
        || !class
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        || !class
            .as_bytes()
            .windows(3)
            .any(|s| s[1] == b'-' && s[2].saturating_sub(s[0]) >= 8)
    {
        return None;
    }
    let raw = re.src;
    let flags = &re.literal[raw.len() + 2..];
    let wide = format!(r"([{class}]\x00){{{count}}}");
    Some(if p.modifiers.ascii().is_some() {
        format!("/{wide}|{raw}/{flags}")
    } else {
        format!("/{wide}/{flags}")
    })
}

// Static file-offset semantics for classic YARA's entrypoint keyword. This
// is separate from the PE/ELF modules: their mapping and zero/undefined
// behavior differ. See XYara's pinned 4.5.2 exefiles.c and the bundled BSD
// notice. No inspected input is mapped as executable or passed to a loader.
fn classic_entry_point(data: &[u8]) -> Option<i64> {
    fn le(data: &[u8], at: usize, width: usize) -> Option<u64> {
        let field = data.get(at..at.checked_add(width)?)?;
        let mut bytes = [0u8; 8];
        bytes.get_mut(..width)?.copy_from_slice(field);
        Some(u64::from_le_bytes(bytes))
    }

    fn pe_offset(nt: &[u8]) -> Option<u64> {
        let entry = le(nt, 40, 4)?;
        let count = le(nt, 6, 2)?.min(60) as usize;
        let table = 24 + le(nt, 20, 2)? as usize;
        let (mut base, mut file) = (0, 0);
        for i in 0..count {
            let at = table + i * 40;
            if at + 40 >= nt.len() {
                return None;
            }
            let start = le(nt, at + 12, 4)?;
            if (base..=entry).contains(&start) {
                base = start;
                file = le(nt, at + 20, 4)?;
            }
        }
        Some(file + (entry - base))
    }

    fn elf_offset(data: &[u8], wide: bool) -> Option<u64> {
        let width = if wide { 8 } else { 4 };
        let entry = le(data, 24, width)?;
        let use_segments = le(data, 16, 2)? == 2;
        // Table offset and count, record size, address/file offset/length.
        let (offset_at, count_at, stride, addr, pos, len) = match (wide, use_segments) {
            (false, true) => (28, 44, 32, 8, 4, 20),
            (true, true) => (32, 56, 56, 16, 8, 40),
            (false, false) => (32, 48, 40, 12, 16, 20),
            (true, false) => (40, 60, 64, 16, 24, 32),
        };
        let offset = usize::try_from(le(data, offset_at, width)?).ok()?;
        let count = le(data, count_at, 2)? as usize;
        if offset == 0 || count == 0 {
            return None;
        }
        let table = data.get(offset..offset.checked_add(count * stride)?)?;
        for entry_record in table.chunks_exact(stride) {
            if !use_segments && matches!(le(entry_record, 4, 4)?, 0 | 8) {
                continue;
            }
            let address = le(entry_record, addr, width)?;
            let Some(delta) = entry.checked_sub(address) else {
                continue;
            };
            let size = le(entry_record, len, width)?;
            if delta >= size
                || address.checked_add(size).is_none()
                || (!wide && address + size > u32::MAX as u64)
            {
                continue;
            }
            let result = le(entry_record, pos, width)?.checked_add(delta)?;
            return (wide || result <= u32::MAX as u64).then_some(result);
        }
        None
    }

    if data.starts_with(b"MZ") && data.len() >= 64 {
        let nt = data.get(le(data, 60, 4)? as usize..)?;
        if nt.len() <= 248 || !nt.starts_with(b"PE\0\0") || !matches!(le(nt, 4, 2)?, 0x14c | 0x8664)
        {
            return None;
        }
        Some(pe_offset(nt).unwrap_or(0) as i64)
    } else if data.starts_with(b"\x7fELF") {
        let wide = match data.get(4)? {
            1 if data.len() >= 52 => false,
            2 if data.len() >= 64 => true,
            _ => return None,
        };
        let result = elf_offset(data, wide).unwrap_or(0);
        (result != 0xfffa_bada_faba_daff).then_some(result as i64)
    } else {
        None
    }
}

fn entry_symbol(bundle: &Bundle, files: &[PathBuf]) -> Fallible<Option<String>> {
    if !bundle.units.values().any(|u| u.text.contains("entrypoint")) {
        return Ok(None);
    }
    let digest = source_fingerprint(bundle, files)?;
    let name = format!("__strata_entry_{}", &digest[..24]);
    if bundle.units.values().any(|u| u.text.contains(&name)) {
        return Err("Reserved YARA entry-point identifier collision".into());
    }
    Ok(Some(name))
}

// Replace only actual keyword AST nodes. Metadata, regexes, comments and
// quoted occurrences stay untouched. An out-of-range lookup implements
// YARA's undefined value rather than treating a non-executable as offset 0.
fn adapt_classic(source: &mut String, entry: Option<&str>) {
    use yara_x_parser::ast::{
        Expr, Pattern,
        dfs::{DFSEvent, DFSIter},
    };
    let wide = source.contains("fullword") && source.contains("wide");
    let ep = entry.filter(|_| source.contains("entrypoint"));
    if ep.is_none() && !wide {
        return;
    }
    let ast = AST::from(source.as_str());
    let mut changes = Vec::new();
    for rule in ast.rules() {
        if wide {
            for pattern in rule.patterns.iter().flatten() {
                if let Pattern::Regexp(p) = pattern
                    && let Some(modifier) = p.modifiers.wide()
                    && let Some(replacement) = forward_wide_repeat(p)
                {
                    changes.push((p.regexp.span().range(), replacement));
                    changes.push((modifier.span().range(), " ".to_owned()));
                }
            }
        }
        if let Some(name) = ep {
            for event in DFSIter::new(&rule.condition) {
                if let DFSEvent::Enter(Expr::Entrypoint { span }) = event {
                    changes.push((span.range(), format!("{name}[1]")));
                }
            }
        }
    }
    drop(ast);
    changes.sort_unstable_by_key(|(span, _)| span.start);
    for (range, replacement) in changes.into_iter().rev() {
        source.replace_range(range, &replacement);
    }
}

fn build(bundle: Bundle, entries: Vec<PathBuf>) -> Fallible<RuleSet> {
    build_internal(bundle, entries, None)
}

fn build_internal(
    bundle: Bundle,
    entries: Vec<PathBuf>,
    mut dialog: Option<&mut DialogPlan>,
) -> Fallible<RuleSet> {
    let mut visited = BTreeSet::new();
    let mut budget = MAX_EXPANDED_BYTES;
    let mut compiler = Compiler::new();
    let symbol = entry_symbol(&bundle, &entries)?;
    if let Some(name) = &symbol {
        compiler.define_global(name, serde_json::json!([0, 0]))?;
    }
    let mut sources = BTreeMap::new();
    compiler
        .colorize_errors(false)
        .relaxed_re_syntax(true)
        .enable_includes(false);
    for file in &entries {
        if bundle.recursive && bundle.referenced.contains(file) {
            continue;
        }
        let namespace = bundle.namespace(file)?;
        let mut source = String::new();
        bundle.expand(
            file,
            &mut BTreeSet::new(),
            &mut visited,
            &mut budget,
            &mut source,
        )?;
        let origin = bundle.origin(file)?;
        let mut recorded = false;
        let mut rejected = false;
        if let Some(view) = dialog.as_deref_mut() {
            let hash = &bundle.units[file].digest;
            if let Some(messages) = classic_diagnostics(hash) {
                recorded = true;
                for d in messages {
                    let mut d = d.clone();
                    d.file.clone_from(&origin);
                    rejected |= d.is_error;
                    view.diagnostics.push(d);
                }
            }
            if hash == RELEASE_ENHANCED_SHA {
                view.rejected_slots += completed_release_declarations(&mut source)?;
                rejected = true;
            }
        }
        adapt_classic(&mut source, symbol.as_deref());
        compiler.new_namespace(&namespace);
        // XYara uses a namespace -> filename QMap; a later root with the
        // same base name replaces the previous entry in that map.
        let src = SourceCode::from(source.as_str()).with_origin(origin.clone());
        let before_errors = compiler.errors().len();
        let before_warnings = compiler.warnings().len();
        let err = compiler.add_source(src).err();
        if let Some(view) = dialog.as_deref_mut() {
            if !recorded {
                for warning in &compiler.warnings()[before_warnings..] {
                    view.diagnostics.push(Diagnostic::from_native(
                        &origin,
                        warning.to_string(),
                        false,
                    ));
                }
            }
            if err.is_some() {
                rejected = true;
                for issue in &compiler.errors()[before_errors..] {
                    view.diagnostics.push(Diagnostic::from_native(
                        &origin,
                        issue.to_string(),
                        true,
                    ));
                }
            }
            if rejected {
                // A failed _handleRulesFile does not add a filename mapping,
                // even though completed declarations can still report hits.
                sources.entry(namespace.clone()).or_default();
                continue;
            }
            view.accepted_files += 1;
        }
        sources.insert(namespace.clone(), origin.clone());
        if let Some(first) = err {
            let n = compiler.errors().len();
            let other = compiler
                .errors()
                .iter()
                .skip(1)
                .take(7)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n");
            return Err(format!(
                "YARA compilation failed in {origin} ({n} errors):\n{first}\n{other}"
            )
            .into());
        }
    }
    if visited.len() != bundle.units.len() {
        return Err("Circular YARA includes: one or more files have no independent root".into());
    }
    finalize_rules(compiler.build(), visited.len(), sources, symbol)
}

fn finalize_rules(
    rules: Rules,
    source_count: usize,
    sources: BTreeMap<String, String>,
    entry_symbol: Option<String>,
) -> Fallible<RuleSet> {
    let mut order: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    for (index, rule) in rules.iter().enumerate() {
        let old = order
            .entry(rule.namespace().to_owned())
            .or_default()
            .insert(rule.identifier().to_owned(), index);
        if old.is_some() {
            return Err(format!(
                "Duplicate YARA rule {}:{}",
                rule.namespace(),
                rule.identifier()
            )
            .into());
        }
    }
    let rule_count = rules.iter().count();
    if rule_count == 0 {
        return Err("No YARA rules were compiled".into());
    }
    Ok(RuleSet {
        rules: Arc::new(rules),
        order: Arc::new(order),
        sources: Arc::new(sources),
        restored_warnings: Arc::from([]),
        entry_symbol,
        source_count,
        rule_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fixture(PathBuf, Vec<PathBuf>);
    impl Fixture {
        fn new(sources: &[(&str, &str)]) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "binaryfacet-yara-{}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            let mut written = Vec::new();
            for (name, text) in sources {
                let file = dir.join(name);
                fs::create_dir_all(file.parent().unwrap()).unwrap();
                fs::write(&file, text).unwrap();
                written.push(file);
            }
            Fixture(dir, written)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            for file in &self.1 {
                let _ = fs::remove_file(file);
            }
            for file in &self.1 {
                if let Some(parent) = file.parent().filter(|p| *p != self.0) {
                    let _ = fs::remove_dir(parent);
                }
            }
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn legacy_entrypoint_preserves_noncode_and_rejects_non_executables() {
        let f = Fixture::new(&[(
            "legacy.yar",
            r#"
          // Keep the text "$marker at entrypoint" in this comment.
          rule legacy {
            meta: message = "$marker at entrypoint"
            strings: $marker = "entrypoint"
            condition: $marker at entrypoint
          }"#,
        )]);
        let rules = compile(&f.0).unwrap();
        assert_eq!(rules.rule_count(), 1);
        assert!(rules.scan(b"entrypoint").unwrap().is_empty());
        assert_eq!(
            rules.rules.iter().next().unwrap().metadata().into_json(),
            serde_json::json!([["message", "$marker at entrypoint"]])
        );
    }

    // Header-only test vectors with read-only data, no instructions or imports.
    fn synthetic_headers() -> [(Vec<u8>, usize); 2] {
        fn word(buf: &mut [u8], at: usize, n: u16) {
            buf[at..at + 2].copy_from_slice(&n.to_le_bytes());
        }
        fn dword(buf: &mut [u8], at: usize, n: u32) {
            buf[at..at + 4].copy_from_slice(&n.to_le_bytes());
        }
        let mut pe = vec![0u8; 1024];
        pe[0..2].copy_from_slice(b"MZ");
        dword(&mut pe, 0x3c, 0x80);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        word(&mut pe, 0x84, 0x14c);
        word(&mut pe, 0x86, 1);
        word(&mut pe, 0x94, 224);
        word(&mut pe, 0x96, 0x102);
        let opt = 0x98;
        word(&mut pe, opt, 0x10b);
        dword(&mut pe, opt + 16, 0x1010); // RVA maps to file offset 0x210.
        dword(&mut pe, opt + 28, 0x400000);
        dword(&mut pe, opt + 32, 0x1000);
        dword(&mut pe, opt + 36, 0x200);
        dword(&mut pe, opt + 56, 0x2000);
        dword(&mut pe, opt + 60, 0x200);
        word(&mut pe, opt + 68, 3);
        dword(&mut pe, opt + 92, 16);
        let section = opt + 224;
        pe[section..section + 6].copy_from_slice(b".rdata");
        dword(&mut pe, section + 8, 0x200);
        dword(&mut pe, section + 12, 0x1000);
        dword(&mut pe, section + 16, 0x200);
        dword(&mut pe, section + 20, 0x200);
        dword(&mut pe, section + 36, 0x40000040);

        let mut elf = vec![0u8; 512];
        elf[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        word(&mut elf, 16, 2);
        word(&mut elf, 18, 3);
        dword(&mut elf, 20, 1);
        dword(&mut elf, 24, 0x8048100); // VA maps to file offset 0x100.
        dword(&mut elf, 28, 52);
        word(&mut elf, 40, 52);
        word(&mut elf, 42, 32);
        word(&mut elf, 44, 1);
        word(&mut elf, 46, 40);
        dword(&mut elf, 52, 1);
        dword(&mut elf, 60, 0x8048000);
        dword(&mut elf, 64, 0x8048000);
        dword(&mut elf, 68, 512);
        dword(&mut elf, 72, 512);
        dword(&mut elf, 76, 4);
        dword(&mut elf, 80, 4096);
        [(pe, 0x210), (elf, 0x100)]
    }

    #[test]
    fn legacy_entrypoint_undefined_and_expression_semantics() {
        let f = Fixture::new(&[(
            "legacy.yar",
            r#"
            rule absent_ep { condition: not defined entrypoint }
            rule present { condition: defined entrypoint }
            rule near { strings: $word = "fixture" condition: $word at entrypoint + 6 }
            rule in_range { strings: $word = "fixture" condition: $word in (entrypoint..entrypoint+12) }
            rule read { condition: defined entrypoint and uint8(entrypoint) == 0x74 }
        "#,
        )]);
        let rules = compile(&f.0).unwrap();
        let hits = rules.scan(b"text: fixture").unwrap();
        assert_eq!(
            hits.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            ["absent_ep"]
        );
        for (mut data, off) in synthetic_headers() {
            data[off..off + 13].copy_from_slice(b"text: fixture");
            let hits = rules.scan(&data).unwrap();
            assert_eq!(
                hits.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
                ["present", "near", "in_range", "read"]
            );
        }
    }

    #[test]
    fn legacy_entrypoint_compares_file_offsets_for_pe_and_elf() {
        let f = Fixture::new(&[(
            "legacy.yar",
            r#"
          import "pe"
          rule legacy {
            strings: $word = "fixture"
            condition: $word at entrypoint
          }"#,
        )]);
        let rules = compile(&f.0).unwrap();
        for (mut data, off) in synthetic_headers() {
            data[off + 32..off + 39].copy_from_slice(b"fixture");
            assert!(rules.scan(&data).unwrap().is_empty());
            data[off..off + 7].copy_from_slice(b"fixture");
            let found = rules.scan(&data).unwrap();
            assert_eq!(found.len(), 1, "failed to map entry at {off:#x}");
            assert!(found[0].patterns.iter().any(|e| e.offset == off));
        }
    }

    #[test]
    fn wide_forward_regexp_uses_classic_byte_boundaries_in_conditions() {
        let f = Fixture::new(&[(
            "wide.yar",
            r#"
          rule direct {
            meta: source = "/[0-9]{4}/ fullword wide ascii"
            strings: $d = /[0-9]{4}/ fullword wide ascii
            condition: #d == 1 and @d == 4 and !d == 8
          }
          rule dependent { condition: direct }
          rule wide_only { strings: $d = /[0-9]{4}/ fullword wide condition: $d }
        "#,
        )]);
        let rules = compile(&f.0).unwrap();
        let data = b"1\x002\x003\x004\x005\x006\x00";
        let hits = rules.scan(data).unwrap();
        assert_eq!(
            hits.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            ["direct", "dependent", "wide_only"]
        );
        assert_eq!(
            hits[0].metadata,
            serde_json::json!([["source", "/[0-9]{4}/ fullword wide ascii"]])
        );
        assert_eq!(
            hits[0].patterns[0],
            PatternHit {
                id: "$d".into(),
                offset: 4,
                length: 8
            }
        );
        assert!(rules.scan(b"123456").unwrap().is_empty());
        assert!(rules.scan(b"1234").unwrap().is_empty());
    }

    #[test]
    fn actual_conditions_tags_metadata_offsets_and_namespaces() {
        let f = Fixture::new(&[
            (
                "one.v1.yar",
                r#"rule sample : fixture text {
                meta: description = "test" priority = 2
                strings: $word = "hello" nocase
                condition: filesize == 8 and $word at 3
            }"#,
            ),
            (
                "two.YAR",
                r#"rule sample { strings: $magic = { 48 65 [1-2] 6f } condition: $magic }"#,
            ),
        ]);
        let rules = compile(&f.0).unwrap();
        assert_eq!(rules.rule_count(), 2);
        let matches = rules.scan(b"123Hello").unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].namespace, "one");
        assert_eq!(matches[0].source_file, "one.v1.yar");
        assert_eq!(matches[1].namespace, "two");
        assert_eq!(matches[0].tags, ["fixture", "text"]);
        assert_eq!(
            matches[0].metadata,
            serde_json::json!([["description", "test"], ["priority", 2]])
        );
        assert_eq!(
            matches[0].patterns[0],
            PatternHit {
                id: "$word".into(),
                offset: 3,
                length: 5
            }
        );
        assert!(rules.scan(b"hello").unwrap().is_empty());
    }

    #[test]
    fn nested_includes_resolve_locally_without_duplicate_scans() {
        let f = Fixture::new(&[
            (
                "main.yar",
                "include \"defs/helper.yara\"\nrule use_it { condition: helper }",
            ),
            (
                "defs/helper.yara",
                "include \"prefix.inc\"\nprivate rule helper { condition: prefix }",
            ),
            (
                "defs/prefix.inc",
                "private rule prefix { condition: uint16(0) == 0x4241 }",
            ),
        ]);
        let rules = compile(&f.0).unwrap();
        assert_eq!(rules.source_count(), 3);
        assert_eq!(rules.rule_count(), 3);
        assert_eq!(rules.scan(b"AB").unwrap()[0].id, "use_it");
        assert!(rules.scan(b"BA").unwrap().is_empty());
    }

    #[test]
    fn source_failure_is_not_a_clean_scan() {
        let bad = Fixture::new(&[("bad.yar", "rule bad { condition: nonexistent_identifier }")]);
        let error = scan(b"", &bad.0).unwrap_err().to_string();
        assert!(
            error.contains("bad.yar") && error.contains("nonexistent_identifier"),
            "{error}"
        );
        let cycle = Fixture::new(&[
            ("a.yar", "include \"b.yar\""),
            ("b.yar", "include \"a.yar\""),
        ]);
        assert!(
            compile(&cycle.0)
                .err()
                .unwrap()
                .to_string()
                .contains("Circular")
        );
        let outside = Fixture::new(&[("a.yar", "include \"../outside.yar\"")]);
        assert!(
            compile(&outside.0)
                .err()
                .unwrap()
                .to_string()
                .contains("out-of-bundle")
        );
        assert!(compile(&Fixture::new(&[]).0).is_err());
    }

    #[test]
    fn xyara_directory_order_groups_and_explicit_recursive_mode() {
        let f = Fixture::new(&[
            (
                "Alpha.v1.yar",
                "rule zebra { condition: true } rule aardvark { condition: true }",
            ),
            ("Alpha.v2.yar", "rule other { condition: zebra }"),
            ("ignored.yara", "rule ignored { condition: true }"),
            ("nested/more.yar", "rule nested { condition: true }"),
            ("beta.yar", "rule beta { condition: true }"),
        ]);
        let rules = compile(&f.0).unwrap();
        let hits = rules.scan(b"text").unwrap();
        assert_eq!(hits[0].source_file, "Alpha.v2.yar");
        assert_eq!(hits[3].source_file, "beta.yar");
        assert_eq!(
            hits.iter()
                .map(|m| (m.namespace.as_str(), m.id.as_str()))
                .collect::<Vec<_>>(),
            [
                ("Alpha", "zebra"),
                ("Alpha", "aardvark"),
                ("Alpha", "other"),
                ("beta", "beta")
            ]
        );
        assert_eq!(
            scan(b"text", &f.0.join("ignored.yara")).unwrap()[0].namespace,
            "ignored"
        );
        let recursive = Fixture::new(&[
            ("aa.yara", "rule aa { condition: true }"),
            ("nested/b.yar", "rule b { condition: true }"),
        ]);
        let extended = compile_recursive(&recursive.0).unwrap();
        assert_eq!(extended.rule_count(), 2);
        assert_eq!(extended.scan(b"text").unwrap()[1].namespace, "nested/b.yar");
    }

    #[test]
    fn custom_rule_changes_are_picked_up_and_all_300_hits_retained() {
        let f = Fixture::new(&[(
            "x.yar",
            r#"rule example { strings: $s = "word" condition: #s > 260 }"#,
        )]);
        let path = f.0.join("x.yar");
        let matches = scan(&b"word".repeat(300), &path).unwrap();
        assert_eq!(matches[0].patterns.len(), 300);
        assert_eq!(matches[0].patterns[299].offset, 1196);
        assert!(!matches[0].patterns_truncated);
        fs::write(&path, "rule second { condition: filesize == 0 }").unwrap();
        assert_eq!(scan(b"", &path).unwrap()[0].id, "second");
    }

    #[test]
    fn dialog_and_strict_compilation_have_distinct_error_contracts() {
        let f = Fixture::new(&[
            ("Alpha.yar", "rule good { condition: filesize == 1 }"),
            (
                "Beta.yar",
                "rule rejected { condition: missing_identifier }",
            ),
            ("Gamma.yar", "rule next { condition: filesize == 1 }"),
        ]);
        assert!(compile(&f.0).is_err());
        let shown = scan_dialog(b"X", &f.0);
        assert!(
            shown
                .diagnostics
                .iter()
                .any(|d| d.is_error && d.file == "Beta.yar")
        );
        assert_eq!(
            shown
                .matches
                .iter()
                .map(|m| m.id.as_str())
                .collect::<Vec<_>>(),
            ["good", "next"]
        );
        assert_eq!(shown.evaluated_rule_count, 2);
        let invalid = scan_dialog(b"X", &f.0.join("Beta.yar"));
        assert_eq!(invalid.rule_count, 0);
        assert!(invalid.diagnostics.iter().any(|d| d.is_error));
        assert!(invalid.matches.is_empty());
    }

    #[cfg(strata_local_yara)]
    #[test]
    fn unmodified_stock_window_shows_three_errors_and_retains_completed_rules() {
        let stock = Path::new(env!("CARGO_MANIFEST_DIR")).join("yara_rules_4.1.0");
        let text = scan_dialog(b"0123456789abcdef0123", &stock);
        let messages: Vec<_> = text
            .diagnostics
            .iter()
            .filter(|d| d.is_error)
            .map(|d| (d.line, d.message.as_str()))
            .collect();
        assert_eq!(
            messages,
            [
                (Some(182), "unreferenced string \"$np\""),
                (Some(367), "unterminated regular expression"),
                (
                    Some(367),
                    "syntax error, unexpected end of file, expecting '}'"
                ),
            ]
        );
        assert_eq!(text.diagnostics.iter().filter(|d| !d.is_error).count(), 16);
        assert_eq!((text.rule_count, text.evaluated_rule_count), (2426, 2424));
        assert!(text.matches.iter().any(|m| m.id == "Big_Numbers0"));
        let invalid = scan_dialog(b"text", &stock.join("DiE_EnhancedHeuristics_by_DosX.yar"));
        assert_eq!(invalid.rule_count, 0);
        assert_eq!(invalid.diagnostics.iter().filter(|d| d.is_error).count(), 3);
        assert!(invalid.matches.is_empty());
    }

    // Do not run during ordinary builds. This is the only snapshot writer.
    // The source inventory is checked before invoking the Rust compiler.
    #[cfg(strata_local_yara)]
    #[test]
    #[ignore = "use tools/yara_bake.py to rebuild trusted built-ins"]
    fn bake_verified_profiles() {
        use flate2::{Compression, write::DeflateEncoder};
        use std::io::Write;
        assert!(cfg!(all(windows, target_arch = "x86_64")));
        assert_eq!(
            std::env::var("STRATA_BAKE_VERIFIED_YARA").as_deref(),
            Ok("1")
        );
        let base = Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = base.join("tools/yara-snapshots");
        let expected: serde_json::Value =
            serde_json::from_str(include_str!("../tools/yara-window-baseline.json")).unwrap();
        let write = |name: &str, data: &[u8]| {
            let mut out = tempfile::NamedTempFile::new_in(&dir).unwrap();
            out.write_all(data).unwrap();
            out.flush().unwrap();
            out.persist(dir.join(name)).unwrap();
        };
        let mut index = BTreeMap::new();
        let mut compiled = Vec::new();
        for (profile, folder) in [("stock", "yara_rules_4.1.0"), ("supplied", "yara_rules")] {
            let (bundle, files) = load_bundle(&base.join(folder), false).unwrap();
            assert!(bundle.is_distribution(&files));
            let original = &expected["profiles"][profile];
            let hashes: BTreeMap<_, _> = files
                .iter()
                .map(|file| {
                    (
                        bundle.origin(file).unwrap(),
                        bundle.units[file].digest.clone(),
                    )
                })
                .collect();
            assert_eq!(serde_json::to_value(hashes).unwrap(), original["sources"]);
            let sources = source_fingerprint(&bundle, &files).unwrap();
            let mut plan = DialogPlan::default();
            let rules = build_internal(bundle, files, Some(&mut plan)).unwrap();
            assert_eq!(
                rules.rule_count() + plan.rejected_slots,
                original["compiler_slots"].as_u64().unwrap() as usize
            );
            let errors: Vec<_> = plan.diagnostics.iter().filter(|d| d.is_error).collect();
            assert_eq!(serde_json::to_value(errors).unwrap(), original["errors"]);
            let warnings: Vec<_> = rules.warnings().collect();
            let messages = serde_json::to_vec(&warnings).unwrap();
            let mut raw = Vec::new();
            raw.extend_from_slice(&u32::try_from(messages.len()).unwrap().to_le_bytes());
            raw.extend_from_slice(&messages);
            rules.rules.serialize_into(&mut raw).unwrap();
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::new(4));
            encoder.write_all(&raw).unwrap();
            let archive = encoder.finish().unwrap();
            let info = BuiltinInfo {
                adapter: adapter_fingerprint().to_string(),
                sources,
                engine: yara_x::VERSION.to_string(),
                uncompressed_bytes: raw.len(),
                uncompressed_sha256: sha_hex(&raw),
                package_sha256: sha_hex(&archive),
                rules: rules.rule_count(),
                warnings: warnings.len(),
                rejected_slots: plan.rejected_slots,
            };
            println!(
                "YARA_BAKED {profile}: {} rules, {} warnings, {} raw, {} packed",
                info.rules,
                info.warnings,
                raw.len(),
                archive.len()
            );
            index.insert(profile, info);
            compiled.push((format!("{profile}.deflate"), archive));
        }
        for (file, bytes) in compiled {
            write(&file, &bytes);
        }
        write("index.json", &serde_json::to_vec_pretty(&index).unwrap());
    }

    #[cfg(strata_local_yara)]
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn embedded_profiles_validate_and_reject_edits() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        for (folder, count) in [("yara_rules_4.1.0", 2424), ("yara_rules", 10045)] {
            let (mut bundle, files) = load_bundle(&root.join(folder), false).unwrap();
            let plan = builtin(&bundle, &files, true)
                .expect("Rebuild verified YARA built-ins via tools/yara_bake.py");
            let rules = plan.rules.unwrap();
            assert_eq!(rules.rule_count(), count);
            if folder == "yara_rules" {
                assert_eq!(rules.warnings().count(), 358);
                assert!(builtin(&bundle, &files, false).is_some());
            } else {
                assert!(builtin(&bundle, &files, false).is_none());
            }
            bundle.units.get_mut(&files[0]).unwrap().digest = sha_hex(b"modified source");
            assert!(builtin(&bundle, &files, true).is_none());
        }
    }

    // Opt-in timings: no network or disk mutation, no executable scan input.
    // Run this single test in a fresh process for a genuine cold measurement.
    #[cfg(strata_local_yara)]
    #[test]
    #[ignore = "run in an otherwise idle process with --nocapture"]
    fn benchmark_yara_profiles() {
        use std::time::Instant;
        fn timed<T>(f: impl FnOnce() -> T) -> (T, u128) {
            let at = Instant::now();
            let result = f();
            (result, at.elapsed().as_micros())
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let data = b"0123456789abcdef0123";
        let mut pe = synthetic_headers()[0].0.clone();
        pe[0x210..0x217].copy_from_slice(b"fixture");
        for (name, folder) in [("stock", "yara_rules_4.1.0"), ("supplied", "yara_rules")] {
            let path = root.join(folder);
            let (cold, cold_us) = timed(|| scan_dialog(data, &path));
            assert!(cold.matches.iter().any(|r| r.id == "Big_Numbers0"));
            let (plan, lookup_us) = timed(|| dialog_plan(&path).unwrap());
            let rules = plan.rules.unwrap();
            let expected = rules.scan(&pe).unwrap();
            let mut reads = Vec::new();
            let mut warm = Vec::new();
            let mut eval = Vec::new();
            for _ in 0..5 {
                let (_, t) = timed(|| load_bundle(&path, false).unwrap());
                reads.push(t);
                let (seen, t) = timed(|| scan_dialog(&pe, &path));
                assert_eq!(seen.matches, expected);
                warm.push(t);
                let (hits, t) = timed(|| rules.scan(&pe).unwrap());
                assert_eq!(hits, expected);
                eval.push(t);
            }
            reads.sort();
            warm.sort();
            eval.sort();
            let output = serde_json::json!({
                "profile":name,"optimized_build":!cfg!(debug_assertions),"cold_us":cold_us,
                "embedded":!rules.restored_warnings.is_empty(),
                "lookup_us":lookup_us, "read_median_us":reads[2], "warm_median_us":warm[2],
                "eval_median_us":eval[2], "rule_count":cold.rule_count,
                "sha256": format!("{:x}", Sha256::digest(serde_json::to_vec(
                    &(cold.matches, cold.diagnostics, expected)
                ).unwrap())),
            });
            println!("YARA_BENCH {output}");
        }
    }

    // Verify every declaration and scan in a temporary folder from the pinned
    // test-only oracle. This is intentionally not an application code path.
    #[cfg(strata_local_yara)]
    #[test]
    #[ignore = "run via python -I tools/yara_window.py"]
    fn compare_window_oracle() {
        let dir =
            PathBuf::from(std::env::var_os("STRATA_TEST_YARA_WINDOW").expect("test directory"));
        let expected: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("reference.json")).unwrap()).unwrap();
        for (profile, path) in [("stock", "yara_rules_4.1.0"), ("supplied", "yara_rules")] {
            let rule_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
            let result = &expected[profile];
            // Check every declaration, including rules with no fixture hits.
            // These are completed source declarations, not matches synthesized
            // from the recorded fixture data. The release parser reserved two
            // slots for invalid declarations and never emitted a match opcode.
            let expected_rules = result["declarations"].as_array().unwrap();
            let plan = dialog_plan(&rule_path).unwrap();
            let loaded = plan.rules.unwrap();
            let mut actual = loaded.rules.iter();
            let mut abandoned = Vec::new();
            for entry in expected_rules {
                if profile == "stock"
                    && entry["namespace"] == "DiE_EnhancedHeuristics_by_DosX"
                    && matches!(
                        entry["id"].as_str(),
                        Some("Anomaly__SectionNameNonPrintable" | "Anomaly__LargeOverlay")
                    )
                {
                    abandoned.push(entry["id"].as_str().unwrap());
                    continue;
                }
                let rule = actual.next().expect("missing Rust declaration");
                let fields = serde_json::json!({
                    "id": rule.identifier(),
                    "namespace": rule.namespace(),
                    "source_file": loaded.sources[rule.namespace()],
                    "tags": rule.tags().map(|t| t.identifier().to_owned()).collect::<Vec<_>>(),
                    "metadata": rule.metadata().into_json(),
                    "private": rule.is_private(),
                    "global": rule.is_global(),
                    "pattern_names": rule.patterns().map(|p| p.identifier().to_owned()).collect::<Vec<_>>(),
                });
                assert_eq!(
                    &fields,
                    entry,
                    "{profile}: declaration {}:{}",
                    rule.namespace(),
                    rule.identifier()
                );
            }
            assert!(
                actual.next().is_none(),
                "{profile}: unexpected additional declaration"
            );
            assert_eq!(abandoned.len(), plan.rejected_slots);
            assert_eq!(expected_rules.len(), loaded.rule_count() + abandoned.len());
            eprintln!(
                "{profile}: {} complete declarations; {} abandoned",
                loaded.rule_count(),
                abandoned.len()
            );
            let scans = result["scans"].as_object().unwrap();
            assert!(scans.len() >= 60);
            let mut rows = 0;
            let mut locations = 0;
            for (file, actual) in scans {
                assert!(
                    Path::new(file)
                        .file_name()
                        .is_some_and(|s| s == file.as_str())
                );
                let bytes = fs::read(dir.join(profile).join(file)).unwrap();
                let report = scan_dialog(&bytes, &rule_path);
                assert_eq!(
                    report.rule_count as u64,
                    result["rule_count"].as_u64().unwrap(),
                    "{profile}/{file}: slots"
                );
                assert_eq!(
                    serde_json::to_value(report.diagnostics).unwrap(),
                    result["diagnostics"],
                    "{profile}/{file}: callbacks"
                );
                assert_eq!(
                    serde_json::to_value(&report.matches).unwrap(),
                    actual["matches"],
                    "{profile}/{file}: matches"
                );
                rows += report.matches.len();
                locations += report
                    .matches
                    .iter()
                    .map(|m| m.patterns.len())
                    .sum::<usize>();
            }
            eprintln!(
                "{profile}: {} file pairs; {rows} matches, {locations} locations",
                scans.len()
            );
        }
    }

    /// Called only by tools/yara_formats_compare.py, with a scratch working
    /// directory and identical generated buffers for each independent engine.
    #[cfg(not(strata_local_yara))]
    #[test]
    #[ignore = "opt-in release measurement with generated inert data"]
    fn profile_public_formats() {
        use std::{hint::black_box, time::Instant};

        assert_eq!(
            std::env::var("BINARYFACET_FORMATS_TEST").as_deref(),
            Ok("1")
        );
        if cfg!(debug_assertions) {
            panic!("use a release test binary");
        }
        let files = (0..36)
            .map(|n| {
                let name = format!("{n:02}.bin");
                let size = if n < 32 { 1024 } else { 4 << 20 };
                let mut bytes = Vec::with_capacity(size as usize);
                fs::File::open(name)
                    .unwrap()
                    .take(size + 1)
                    .read_to_end(&mut bytes)
                    .unwrap();
                assert_eq!(bytes.len() as u64, size);
                bytes
            })
            .collect::<Vec<_>>();
        let source = Path::new("formats.yar");
        assert_eq!(
            fs::read(source).unwrap(),
            include_bytes!("../resources/yara-default/formats.yar")
        );
        let start = Instant::now();
        let rules = compile(source).unwrap();
        let compile_ns = start.elapsed().as_nanos();
        assert_eq!(rules.rule_count(), 16);
        let batch = |samples: &[Vec<u8>], repeats: usize| {
            let mut checksum = 0u64;
            let mut count = 0;
            let mut patterns = 0;
            let start = Instant::now();
            for _ in 0..repeats {
                for sample in samples {
                    let hits = rules.scan(black_box(sample)).unwrap();
                    count += hits.len();
                    for hit in hits {
                        assert!(!hit.patterns_truncated);
                        for point in hit.patterns {
                            patterns += 1;
                            checksum = checksum
                                .wrapping_mul(65599)
                                .wrapping_add(point.offset as u64 * 131 + point.length as u64);
                        }
                    }
                }
            }
            (start.elapsed().as_nanos(), count, patterns, checksum)
        };
        // One warm pass for each group. Filesystem and JSON emission are
        // outside the samples. The ordinary production RuleSet::scan is timed.
        black_box(batch(&files, 1));
        let small = batch(&files[..32], 32);
        let large = batch(&files[32..], 1);
        let stats = serde_json::json!({
            "compile_ns": compile_ns, "small": small, "large": large
        });
        println!("FORMAT_BENCH {stats}");
    }

    #[test]
    fn public_format_rules_match_headers_not_file_names() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/yara-default");
        let compiled = compile(&path).unwrap();
        assert_eq!(compiled.source_count(), 1);
        assert_eq!(compiled.rule_count(), 16);
        assert!(compiled.restored_warnings.is_empty());
        assert_eq!(compiled.warnings().count(), 0);

        let fixtures: [(&str, &[u8]); 14] = [
            ("ELF", b"\x7fELF\x02\x01\x01"),
            ("Dex", b"dex\n035\0"),
            ("WebAssembly", b"\0asm\x01\0\0\0"),
            ("ZIP", b"PK\x05\x06"),
            ("Gzip", b"\x1f\x8b\x08\0"),
            ("XZ", b"\xfd7zXZ\0"),
            ("Bzip2", b"BZh9"),
            ("7z", b"7z\xbc\xaf\x27\x1c"),
            ("SQLite3", b"SQLite format 3\0"),
            ("PDF", b"%PDF-1.7"),
            ("PNG", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"),
            ("GIF", b"GIF89a"),
            ("JPEG", b"\xff\xd8\xff\xe0"),
            ("RIFF", b"RIFF\x04\0\0\0WAVE"),
        ];
        for (kind, header) in fixtures {
            let mut input = [0; 128];
            input[..header.len()].copy_from_slice(header);
            let hits = compiled.scan(&input).unwrap();
            assert_eq!(hits.len(), 1, "{kind}");
            assert_eq!(hits[0].id, format!("Format_{kind}"));
            assert_eq!(hits[0].patterns[0].offset, 0);
            let shown = scan_dialog(&input, &path);
            assert_eq!(shown.matches, hits);
            assert!(shown.diagnostics.is_empty());
            input[0] = 0xfe;
            assert!(compiled.scan(&input).unwrap().is_empty(), "{kind}");
        }
        let mut sample = [0; 512];
        sample[257..263].copy_from_slice(b"ustar\0");
        let tar = compiled.scan(&sample).unwrap();
        assert_eq!(tar[0].id, "Format_Tar");
        assert_eq!(tar[0].patterns[0].offset, 257);
        sample.fill(0);
        sample[..2].copy_from_slice(b"MZ");
        sample[60] = 128;
        sample[128..132].copy_from_slice(b"PE\0\0");
        let pe = compiled.scan(&sample).unwrap();
        assert_eq!(pe[0].id, "Format_PE");
        assert_eq!(pe[0].patterns[0].offset, 128);
        sample[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(compiled.scan(&sample).unwrap().is_empty());
        assert!(compiled.scan(b"").unwrap().is_empty());
    }

    #[test]
    fn classic_error_sequence_is_available_without_private_data() {
        let diagnostics = classic_diagnostics(RELEASE_ENHANCED_SHA).unwrap();
        let errors: Vec<_> = diagnostics
            .iter()
            .filter(|item| item.is_error)
            .map(|item| (item.line, item.message.as_str()))
            .collect();
        assert_eq!(
            errors,
            [
                (Some(182), "unreferenced string \"$np\""),
                (Some(367), "unterminated regular expression"),
                (
                    Some(367),
                    "syntax error, unexpected end of file, expecting '}'"
                ),
            ]
        );
        assert!(classic_diagnostics("not a packaged source").is_none());
    }

    // Exercise every upstream rule, not just a synthetic YARA subset.
    #[cfg(strata_local_yara)]
    #[test]
    fn bundled_sources_compile_and_match_a_benign_fixture() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("yara_rules");
        let (bundle, entries) = load_bundle(&dir, false).unwrap();
        assert!(bundle.is_distribution(&entries));
        let rules = cached_rules(bundle, entries).unwrap();
        let same = compile(&dir).unwrap();
        assert!(Arc::ptr_eq(&rules.rules, &same.rules));
        eprintln!(
            "YARA-X {} compiled {} files, {} rules; {} retained warnings",
            yara_x::VERSION,
            rules.source_count(),
            rules.rule_count(),
            rules.warnings().count()
        );
        assert_eq!(rules.source_count(), 8);
        // Several disabled rules remain in upstream block comments. Count using
        // the parser rather than grepping for the word "rule" in the source.
        let (snapshot, paths) = load_bundle(&dir, false).unwrap();
        let mut expected = BTreeMap::new();
        for path in paths {
            let ast = AST::from(snapshot.units[&path].text.as_str());
            assert!(
                ast.errors().is_empty(),
                "{}: {:?}",
                path.display(),
                ast.errors()
            );
            expected.insert(snapshot.namespace(&path).unwrap(), ast.rules().count());
        }
        let mut actual = BTreeMap::new();
        for rule in rules.rules.iter() {
            *actual.entry(rule.namespace().to_owned()).or_insert(0usize) += 1;
        }
        eprintln!("YARA active declarations by source: {actual:?}");
        assert_eq!(actual, expected);
        assert!(rules.rule_count() >= 10_000);
        let data = b"0123456789abcdef0123";
        let matches = scan(data, &dir).unwrap();
        assert!(
            matches
                .iter()
                .any(|m| m.namespace == "crypto_signature" && m.id == "Big_Numbers0")
        );
    }
}
