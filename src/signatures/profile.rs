//! Opt-in wall-clock and stage diagnostic for the supplied rule database.
//! Run in a release build without concurrent jobs for consistent timings.
use super::*;
use std::time::{Duration, Instant};

#[test]
#[ignore = "benchmarks the local rule database and generated inert fixtures"]
fn signature_performance() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let db = root.join("db");
    let fixtures = root.join("target/die-signatures/fixtures");
    let mut cases: Vec<_> = ["text.txt", "elf64.bin", "pe32.bin", "pe64.bin"]
        .into_iter()
        .map(|name| fixtures.join(name))
        .collect();
    if let Some(runtime) = std::env::var_os("STRATA_TEST_DOTNET") {
        cases.push(Path::new(&runtime).join("System.Runtime.dll"));
        cases.push(Path::new(&runtime).join("System.Console.dll"));
    }
    let count = std::env::var("STRATA_BENCH_SCANS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(4)
        .clamp(1, 20);
    for file in cases {
        let name = file.file_name().unwrap().to_str().unwrap();
        let data = fs::read(&file).unwrap();
        let info = crate::formats::inspect(&data);
        let mut baseline = None;
        let mut scans = Vec::new();
        if std::env::var_os("STRATA_BENCH_STAGES").is_some() {
            let group = &info.format;
            let info = &info;
            let data = &data;
            let db = &db;
            std::thread::scope(|s| {
                std::thread::Builder::new()
                    .stack_size(32 * 1024 * 1024)
                    .spawn_scoped(s, move || stage_costs(db, group, info, data, name))
                    .unwrap()
                    .join()
                    .unwrap()
            });
        }
        for _ in 0..count {
            let t = Instant::now();
            let report = scan_named(&data, &info, &db, name).unwrap();
            scans.push(t.elapsed().as_micros());
            assert!(report.failures.is_empty(), "{name}: {:?}", report.failures);
            let result = serde_json::to_value(&report).unwrap();
            assert_eq!(baseline.get_or_insert_with(|| result.clone()), &result);
        }
        eprintln!("signature scan {name} microseconds = {scans:?}");
    }
}

// Measure the original serial workload on the same host. This deliberately
// separates parse, compilation, and evaluation at the Boa API boundary.
fn stage_costs(db: &Path, group: &str, info: &FileInfo, data: &[u8], name: &str) {
    let t = Instant::now();
    let mut files: Vec<_> = fs::read_dir(db.join(group))
        .unwrap()
        .map(|x| x.unwrap().path())
        .filter(|p| p.extension().is_some_and(|s| s.eq_ignore_ascii_case("sg")))
        .collect();
    files.sort_by_cached_key(|p| rule_order(p));
    let (mut ctx, includes) = group_context(
        db,
        group,
        info,
        Arc::from(data),
        &SignatureOptions::default(),
        &[],
        name,
    )
    .unwrap();
    let mut times = [Duration::ZERO; 5];
    times[0] = t.elapsed();
    let mut worst = (Duration::ZERO, String::new());
    for rule in files {
        let t = Instant::now();
        let id = format!("{group}/{}", rule.file_name().unwrap().to_string_lossy());
        *ctx.get_data::<Host>().unwrap().current.borrow_mut() = id.clone();
        let mut txt = expand(db, &source(&rule).unwrap(), &mut includes.clone(), 0).unwrap();
        if id == "Binary/format_bin.Nintendo-certified-file.1.sg"
            && txt.contains("const attr = X.U16(8, e), tp = X.U16(0xA, e)")
        {
            txt = txt.replacen("var tp, e;", "var e;", 1);
        }
        let wrapped = format!(
            "(function(){{\nbDetected=false; sType=sName=sVersion=sOptions=sLang=sLangVersion='';\n{txt}\nreturn detect();\n}})();"
        );
        times[1] += t.elapsed();
        let start = Instant::now();
        let script =
            boa_engine::Script::parse(Source::from_bytes(&wrapped), None, &mut ctx).unwrap();
        times[2] += start.elapsed();
        let stage = Instant::now();
        script.codeblock(&mut ctx).unwrap();
        times[3] += stage.elapsed();
        let stage = Instant::now();
        script.evaluate(&mut ctx).unwrap();
        times[4] += stage.elapsed();
        let total = start.elapsed();
        if total > worst.0 {
            worst = (total, id)
        }
    }
    eprintln!(
        "serial profile {name} (init, read, parse, compile, eval) = {times:?} slowest={worst:?}"
    );
}
