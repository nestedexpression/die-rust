use super::*;
#[test]
fn rejects_empty_databases() {
    assert!(scan_with_report(&[], &FileInfo::default(), Path::new("not-a-rule-db")).is_err());
}
#[test]
fn framework_uses_native_bindings() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("db");
    if !dir.join("Binary").is_dir() {
        return;
    }
    let mut image = vec![0u8; 100];
    image[..16].copy_from_slice(b"SQLite format 3\0");
    image[56..60].copy_from_slice(&1u32.to_be_bytes());
    image[96..100].copy_from_slice(&3_045_001u32.to_be_bytes());
    let info = crate::formats::inspect(&image);
    let r = scan_with_report(&image, &info, &dir).unwrap();
    assert!(
        r.matches
            .iter()
            .any(|m| m.name.contains("SQLite") && m.version == "3.45.1"),
        "hits: {:?}; errors: {:?}",
        r.matches,
        r.failures.iter().take(6).collect::<Vec<_>>()
    );
    assert_eq!(r.attempted, r.succeeded + r.failures.len());
    assert!(r.attempted > 400);
}

/// Opt-in differential check. Materialize the immutable byte fixtures from
/// tools/parity.py::fixtures into target/die-signatures/fixtures first.
/// The original CLI's synthetic Unknown group is presentation-only.
#[test]
#[ignore = "uses the pinned parity fixtures and the entire signature database"]
fn ordered_reference_detections() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let db = root.join("db");
    let fixtures = root.join("target/die-signatures/fixtures");
    let baseline: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("tools/parity-baseline.json")).unwrap())
            .unwrap();
    // Optional second run compares verbose output, captured independently
    // using the pinned reference and exactly the same per-fixture hashes.
    // STRATA_TEST_GUI_FLAGS compares -jdubr top-level detection tuples,
    // captured against the same SHA-verified inert corpus.
    let gui = std::env::var_os("STRATA_TEST_GUI_FLAGS").is_some();
    let verbose = gui || std::env::var_os("STRATA_TEST_VERBOSE").is_some();
    let mut baseline = baseline;
    if verbose {
        let filename = if gui {
            "reference-gui.json"
        } else {
            "reference-verbose.json"
        };
        let verbose_data: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join("target/die-signatures").join(filename)).unwrap(),
        )
        .unwrap();
        for (name, item) in baseline["fixtures"].as_object_mut().unwrap() {
            item["detects"] = verbose_data[name].clone();
        }
    }
    let mut cases: Vec<_> = baseline["fixtures"].as_object().unwrap().iter().collect();
    cases.sort_by_key(|(name, _)| {
        (
            !name.starts_with("pe"),
            !name.starts_with("elf"),
            name.as_str(),
        )
    });
    let mut mismatches = Vec::new();
    let mut total = 0;
    for batch in cases.chunks(3) {
        std::thread::scope(|s| {
            let db = &db;
            let fixtures = &fixtures;
            let workers: Vec<_> = batch
                .iter()
                .map(|(name, expected)| {
                    s.spawn(move || {
                        assert!(Path::new(name).components().count() == 1);
                        let bytes = std::fs::read(fixtures.join(name)).unwrap();
                        assert_eq!(crate::analysis::sha256(&bytes), expected["sha256"]);
                        let info = crate::formats::inspect(&bytes);
                        let report = scan_named_with_options(
                            &bytes,
                            &info,
                            db,
                            name,
                            &SignatureOptions {
                                verbose,
                                heuristic: gui,
                                deep: gui,
                                recursive: gui,
                                ..Default::default()
                            },
                        )
                        .unwrap();
                        let actual: Vec<_> = report
                            .matches
                            .iter()
                            .map(|r| serde_json::json!([r.kind, r.name, r.version, r.options]))
                            .collect();
                        let wanted: Vec<_> = expected["detects"][0]["values"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter(|v| v.get("type").is_some() && v["type"] != "Unknown")
                            .map(|r| {
                                serde_json::json!([r["type"], r["name"], r["version"], r["info"]])
                            })
                            .collect();
                        let ok = report.failures.is_empty() && actual == wanted;
                        eprintln!(
                            "{name}: {}/{} ordered={} errors={:?}",
                            report.succeeded,
                            report.attempted,
                            actual == wanted,
                            report.failures.iter().take(5).collect::<Vec<_>>()
                        );
                        if !ok {
                            eprintln!("{name}: got={actual:?} expected={wanted:?}");
                        }
                        (name.to_string(), ok, report.attempted)
                    })
                })
                .collect();
            for w in workers {
                let (name, ok, count) = w.join().unwrap();
                total += count;
                if !ok {
                    mismatches.push(name);
                }
            }
        });
    }
    eprintln!("{} fixtures, {total} signature invocations", cases.len());
    assert!(mismatches.is_empty(), "{mismatches:?}");
}

#[test]
#[ignore = "additional differential options, uses the pinned parity fixtures"]
fn reference_options() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let db = root.join("db");
    let fixtures = root.join("target/die-signatures/fixtures");
    let baseline: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("tools/exact-cli-baseline.json")).unwrap())
            .unwrap();
    let mut mismatches = Vec::new();
    for (mode, filename) in [
        ("verbose-json", "archive.zip"),
        ("verbose-fat", "universal.bin"),
        ("heuristic", "pe32.bin"),
        ("verbose-pe", "pe32.bin"),
    ] {
        let bytes = std::fs::read(fixtures.join(filename)).unwrap();
        let info = crate::formats::inspect(&bytes);
        let options = SignatureOptions {
            verbose: mode.starts_with("verbose-"),
            heuristic: mode == "heuristic",
            deep: mode == "verbose-fat",
            ..Default::default()
        };
        let r = scan_named_with_options(&bytes, &info, &db, filename, &options).unwrap();
        let actual: Vec<_> = r
            .matches
            .iter()
            .map(|r| serde_json::json!([r.kind, r.name, r.version, r.options]))
            .collect();
        let wanted: Vec<_> = if mode == "verbose-pe" {
            vec![serde_json::json!([
                "operation system",
                "Windows",
                "XP",
                "I386, 32-bit"
            ])]
        } else {
            let record = &baseline["cases"][format!("options/{mode}")];
            let out: serde_json::Value =
                serde_json::from_str(record["stdout"].as_str().unwrap()).unwrap();
            out["detects"][0]["values"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| serde_json::json!([v["type"], v["name"], v["version"], v["info"]]))
                .collect()
        };
        eprintln!(
            "{mode}: got {actual:?} expected {wanted:?} errors={:?}",
            r.failures.iter().take(8).collect::<Vec<_>>()
        );
        if !r.failures.is_empty() || actual != wanted {
            mismatches.push(mode);
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:?}");
}

#[test]
fn cancelled_before_opening_database() {
    let options = SignatureOptions {
        cancel: Some(Arc::new(AtomicBool::new(true))),
        ..Default::default()
    };
    let err = scan_named_with_options(
        &[],
        &FileInfo::default(),
        Path::new("not-a-rule-db"),
        "",
        &options,
    )
    .unwrap_err();
    assert_eq!(
        err.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::Interrupted
    );
}

#[test]
fn wrapper_policy_and_type_precedence() {
    assert!(options::wrapper("PACKER") && options::wrapper("installer"));
    assert!(!options::wrapper("~protection"));
    assert!(options::type_priority("format") < options::type_priority("source"));
    assert_eq!(
        options::type_priority("~protection"),
        options::type_priority("protection")
    );
}

#[test]
#[ignore = "uses the official DiE release DLLs staged by the reference tests"]
fn bundled_pe_libraries() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("tools/reference/cli-4.1.0");
    let db = root.join("db");
    let opts = SignatureOptions {
        library_root: Some(dir.clone()),
        ..Default::default()
    };
    for (name, debug) in [
        ("Qt5Concurrent.dll", "CodeView, VC Feature, POGO"),
        (
            "msvcp140_1.dll",
            "CodeView, Ext-DLL Characteristics, POGO, REPRO",
        ),
    ] {
        let d = std::fs::read(dir.join(name)).unwrap();
        let info = crate::formats::inspect(&d);
        let report = scan_named_with_options(&d, &info, &db, name, &opts).unwrap();
        eprintln!("{name}: {:?} errors: {:?}", report.matches, report.failures);
        assert!(report.failures.is_empty());
        assert!(
            report
                .matches
                .iter()
                .any(|r| r.kind == "debug data" && r.options == debug)
        );
        if name.starts_with("Qt") {
            assert!(
                report
                    .matches
                    .iter()
                    .any(|r| r.kind == "library" && r.name == "Qt" && r.version == "5.15.2.0")
            );
        }
    }
}
