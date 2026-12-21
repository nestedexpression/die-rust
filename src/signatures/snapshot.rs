//! Source preparation for the pinned, deterministic DiE database. This is
//! not a cache of Javascript state: every evaluation gets a fresh Boa realm.
//! A cached answer is usable only after hashing the complete expanded source,
//! options, image metadata (including any neighbor version fields), file
//! bytes and caller-provided parsed view. Caller-supplied scripts not in the
//! audited stock database always follow the ordinary interpreter path.
use super::{
    FileInfo, HashSet, MAX_GROUP, Path, PathBuf, ScanReport, SignatureOptions, expand, source,
};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

pub(super) type Key = [u8; 32];
const CACHE_ENTRIES: usize = 8;
const MAX_RESULT_BYTES: usize = 128 * 1024;
static RECENT: Mutex<VecDeque<(Key, ScanReport)>> = Mutex::new(VecDeque::new());
static READING: AtomicBool = AtomicBool::new(false);

// SHA-256 over length-delimited (group, two expanded initializers, sorted
// (filename,expanded source) pairs). These are hashes of rule definitions
// only. A changed or even same-size edited file disables the specialization,
// including changes to shared helpers or the rule list/order.
fn expected(group: &str, count: usize) -> Option<&'static str> {
    match (group, count) {
        // Exact public release subsets. We verify the entire source graph,
        // not just its rule count. Keep the separately supplied full database
        // hashes below; never reuse an answer across different source packs.
        ("PE", 1188) => Some("4ed07c13ded9042ba2d8b2f247e9e9d7eee2dc366d9c23f18da3efee02a5d482"),
        ("Binary", 461) => Some("d08c09bb34c472715aba4f2debe11a361fd8d68198e21c7725abdbbf75ce2d2f"),
        ("ELF", 47) => Some("3c5e707041d330703c2a88363c585421928f05b5471731b49ea736ecdad6b3b0"),
        ("PE", 1191) => Some("07ff31f6c7c20f485117f83c45d20098bb201005c1b6372510bd560b28981c3b"),
        ("Binary", 463) => Some("130720a05f2f173469e84ae4d6c403bb0a506c995ffde641b45e96d57ffdc829"),
        ("ELF", 117) => Some("498d98b629ebd9d7eecee981d2dc926ff3d3d13253a7e3805d9111dc7122e3fd"),
        _ => None,
    }
}
fn field(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u64).to_le_bytes());
    h.update(b);
}

struct Permit;
impl Permit {
    fn acquire() -> Option<Self> {
        READING
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self)
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        READING.store(false, Ordering::Release)
    }
}

/// Collect an immutable snapshot, with a bounded amount of simultaneous
/// file I/O. Only one scan can start auxiliary readers at a time; a batch
/// that is already using several threads does not multiply fan-out.
fn texts(
    db: &Path,
    rules: &[PathBuf],
    loaded: &HashSet<String>,
    opts: &SignatureOptions,
) -> Option<Vec<String>> {
    let permit = Permit::acquire();
    let workers = if permit.is_some() {
        std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(4)
    } else {
        1
    };
    let processed = AtomicUsize::new(0);
    let load = |items: &[PathBuf]| -> Option<Vec<String>> {
        let mut out = Vec::with_capacity(items.len());
        for path in items {
            opts.check_cancelled().ok()?;
            let text = source(path).ok()?;
            let size = text.len();
            let text = if text.contains("includeScript") {
                expand(db, &text, &mut loaded.clone(), 0).ok()?
            } else {
                text
            };
            let add = size.max(text.len());
            if processed
                .fetch_add(add, Ordering::Relaxed)
                .saturating_add(add)
                > MAX_GROUP
            {
                return None;
            }
            out.push(text);
        }
        Some(out)
    };
    if workers < 2 {
        return load(rules);
    }
    std::thread::scope(|scope| {
        let mut chunks = rules.chunks(rules.len().div_ceil(workers));
        let first = chunks.next()?;
        let mut tasks = Vec::with_capacity(workers - 1);
        for chunk in chunks {
            let load = &load;
            let task = std::thread::Builder::new()
                .name("signature-reader".into())
                .spawn_scoped(scope, move || load(chunk))
                .ok()?;
            tasks.push(task);
        }
        let mut result = load(first)?;
        result.reserve(rules.len() - result.len());
        for task in tasks {
            result.append(&mut task.join().ok()??);
        }
        Some(result)
    })
}

pub(super) struct Snapshot {
    pub(super) init: [Option<String>; 2],
    pub(super) includes: HashSet<String>,
    pub(super) texts: Vec<String>,
    pub(super) digest: Key,
}

impl Snapshot {
    pub(super) fn verified(
        db: &Path,
        group: &str,
        rules: &[PathBuf],
        opts: &SignatureOptions,
    ) -> Option<Self> {
        // Early-stop scans must not read or determine the status of later rules.
        if opts.first_wrapper {
            return None;
        }
        let expected = expected(group, rules.len())?;
        let mut hash = Sha256::new();
        field(&mut hash, group.as_bytes());
        let mut init = [None, None];
        let mut includes = HashSet::new();
        for (i, p) in [db.join("_init"), db.join(group).join("_init")]
            .iter()
            .enumerate()
        {
            if p.try_exists().ok()? {
                let s = expand(db, &source(p).ok()?, &mut includes, 0).ok()?;
                field(&mut hash, s.as_bytes());
                init[i] = Some(s);
            } else {
                field(&mut hash, b"");
            }
        }
        let mut texts = texts(db, rules, &includes, opts)?;
        for (rule, src) in rules.iter().zip(&texts) {
            field(&mut hash, rule.file_name()?.to_str()?.as_bytes());
            field(&mut hash, src.as_bytes());
        }
        let digest = hash.finalize();
        if format!("{digest:x}") != expected {
            return None;
        }
        super::specialize::specialize(group, &mut init, rules, &mut texts, opts);
        Some(Self {
            init,
            includes,
            texts,
            digest: digest.into(),
        })
    }
    pub(super) fn key(
        &self,
        data: &[u8],
        info: &FileInfo,
        meta: &serde_json::Value,
    ) -> Option<Key> {
        let mut hash = Sha256::new();
        field(&mut hash, &self.digest);
        field(&mut hash, data);
        // FileInfo can be a forced alternate view and is not necessarily
        // recoverable from the bytes or the JS image object alone.
        field(&mut hash, &serde_json::to_vec(info).ok()?);
        field(&mut hash, &serde_json::to_vec(meta).ok()?);
        Some(hash.finalize().into())
    }
}

pub(super) fn recent(key: &Key) -> Option<ScanReport> {
    let mut entries = RECENT.lock().ok()?;
    let i = entries.iter().position(|(k, _)| k == key)?;
    let item = entries.remove(i)?;
    let result = item.1.clone();
    entries.push_front(item);
    Some(result)
}

pub(super) fn remember(key: Key, report: &ScanReport) {
    if !report.failures.is_empty() || report.succeeded != report.attempted || report.attempted == 0
    {
        return;
    }
    let size = report
        .matches
        .iter()
        .map(|m| {
            std::mem::size_of_val(m)
                + m.kind.len()
                + m.name.len()
                + m.version.len()
                + m.options.len()
                + m.rule.len()
        })
        .sum::<usize>();
    if size > MAX_RESULT_BYTES {
        return;
    }
    if let Ok(mut entries) = RECENT.lock() {
        entries.retain(|(k, _)| k != &key);
        entries.push_front((key, report.clone()));
        entries.truncate(CACHE_ENTRIES);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signatures::{RuleFailure, SignatureMatch, group_image, rule_order, scan_named};
    use std::fs;

    #[test]
    fn report_key_includes_file_view_flags_name_and_neighbors() {
        let plan = Snapshot {
            init: [None, None],
            includes: HashSet::new(),
            texts: vec![],
            digest: [113; 32],
        };
        let info = FileInfo::default();
        let data = b"one";
        let opts = SignatureOptions::default();
        let image = group_image("Binary", &info, data, &opts, "one.dat");
        let key = plan.key(data, &info, &image).unwrap();
        assert_ne!(plan.key(b"two", &info, &image), Some(key));
        let parsed = FileInfo {
            entry_offset: Some(1),
            ..Default::default()
        };
        assert_ne!(plan.key(data, &parsed, &image), Some(key));
        let renamed = group_image("Binary", &info, data, &opts, "two.dat");
        assert_ne!(plan.key(data, &info, &renamed), Some(key));
        let verbose = SignatureOptions {
            verbose: true,
            ..Default::default()
        };
        let detailed = group_image("Binary", &info, data, &verbose, "one.dat");
        assert_ne!(plan.key(data, &info, &detailed), Some(key));
        let mut neighbor = image.clone();
        neighbor["library_versions"] = serde_json::json!({"qt5core.dll":"5.15.2.0"});
        assert_ne!(plan.key(data, &info, &neighbor), Some(key));
    }

    #[test]
    fn only_complete_warning_free_reports_are_shared() {
        let bad_key = [0x92; 32];
        let mut r = ScanReport {
            attempted: 1,
            succeeded: 1,
            ..Default::default()
        };
        r.failures.push(RuleFailure {
            rule: "foo".into(),
            error: "warning".into(),
        });
        remember(bad_key, &r);
        assert!(recent(&bad_key).is_none());
        r.failures.clear();
        r.succeeded = 0;
        remember(bad_key, &r);
        assert!(recent(&bad_key).is_none());
        r.succeeded = 1;
        r.matches.push(SignatureMatch {
            name: "too long".repeat(MAX_RESULT_BYTES),
            ..Default::default()
        });
        remember(bad_key, &r);
        assert!(recent(&bad_key).is_none());
        let valid = [0x93; 32];
        r.matches.clear();
        remember(valid, &r);
        let mut first = recent(&valid).unwrap();
        first.attempted = 99;
        assert_eq!(recent(&valid).unwrap().attempted, 1);
    }

    #[test]
    fn custom_scripts_get_a_fresh_realm_and_immediate_reloads() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("Binary");
        fs::create_dir(&dir).unwrap();
        let first = dir.join("first.1.sg");
        let second = dir.join("second.2.sg");
        fs::write(tmp.path().join("helper"), "var token='blue';").unwrap();
        fs::write(
            &first,
            r#"includeScript("helper");
function detect() {
    globalThis.seq=(globalThis.seq||0)+1;
    Object.prototype.thisScanOnly='ok';
    _setResult("unit",token,String(globalThis.seq),"");
}"#,
        )
        .unwrap();
        fs::write(
            &second,
            r#"function detect(){
    if (typeof token !== 'undefined') throw Error("local declaration escaped");
    if (globalThis.seq !== 1 || ({}).thisScanOnly !== 'ok') throw Error("invalid file state");
}"#,
        )
        .unwrap();
        let check = || scan_named(b"inert", &FileInfo::default(), tmp.path(), "one.dat").unwrap();
        for _ in 0..2 {
            let r = check();
            assert!(r.failures.is_empty(), "{:?}", r.failures);
            assert_eq!(r.matches[0].name, "blue");
            assert_eq!(r.matches[0].version, "1");
        }
        fs::write(tmp.path().join("helper"), "var token='pink';").unwrap();
        assert_eq!(check().matches[0].name, "pink");
        fs::write(
            &first,
            r#"function detect(){_setResult("unit","rollback","",""); throw Error("bad");}"#,
        )
        .unwrap();
        let failed = check();
        assert_eq!(failed.failures.len(), 2);
        assert!(failed.matches.is_empty());
    }

    #[test]
    #[ignore = "requires the unmodified stock ELF rule group"]
    fn same_length_and_timestamp_rule_or_include_edit_disables_reuse() {
        let source_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("db");
        let source = source_root.join("ELF");
        assert!(source.is_dir());
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path();
        let dir = db.join("ELF");
        fs::create_dir(&dir).unwrap();
        let mut rules = Vec::new();
        // Copy only the inert rule definitions and their actual includes.
        let mut queue = vec![PathBuf::from("_init"), PathBuf::from("ELF/_init")];
        for entry in fs::read_dir(source).unwrap() {
            let p = entry.unwrap().path();
            if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("sg")) {
                rules.push(dir.join(p.file_name().unwrap()));
                queue.push(p.strip_prefix(&source_root).unwrap().to_path_buf());
            }
        }
        rules.sort_by_cached_key(|p| rule_order(p));
        while let Some(p) = queue.pop() {
            if db.join(&p).is_file() {
                continue;
            }
            let text = fs::read_to_string(source_root.join(&p)).unwrap();
            for c in super::super::INCLUDE.captures_iter(&text) {
                queue.push(PathBuf::from(&c[1]));
            }
            fs::write(db.join(p), text).unwrap();
        }
        let eligible =
            || Snapshot::verified(db, "ELF", &rules, &SignatureOptions::default()).is_some();
        assert!(eligible(), "test requires the pinned stock ELF database");
        for p in [rules[0].clone(), db.join("_debug"), dir.join("_init")] {
            let original = fs::read(&p).unwrap();
            let stamp = fs::metadata(&p).unwrap().modified().unwrap();
            let mut changed = original.clone();
            let last = changed.last_mut().unwrap();
            *last = if *last == b' ' { b'\n' } else { b' ' };
            fs::write(&p, changed).unwrap();
            fs::File::options()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(stamp)
                .unwrap();
            assert!(!eligible(), "stale source {}", p.display());
            fs::write(p, original).unwrap();
            assert!(eligible());
        }
        let early = SignatureOptions {
            first_wrapper: true,
            ..Default::default()
        };
        assert!(Snapshot::verified(db, "ELF", &rules, &early).is_none());
    }
}
