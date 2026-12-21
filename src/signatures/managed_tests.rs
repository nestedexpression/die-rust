use super::super::{SignatureOptions, scan_named_with_options};
use super::*;
use std::cell::RefCell;
use std::path::Path;
use std::sync::Arc;

fn synthetic() -> (Vec<u8>, Value) {
    let mut data = vec![0u8; 128];
    // Two inert metadata-only fixtures: a one-byte method and a second
    // method containing a single static call reference. Nothing is run.
    data[8..10].copy_from_slice(&[6, 0x2a]);
    data[16..23].copy_from_slice(&[26, 0x28, 1, 0, 0, 6, 0x2a]);
    let mut names = vec![0u8];
    let mut add = |s: &str| {
        let i = names.len() as u16;
        names.extend_from_slice(s.as_bytes());
        names.push(0);
        i
    };
    let module = add("unit.dll");
    let ty = add("<Module>");
    let ctor = add(".cctor");
    let assembly = add("MyAssembly");
    let field = add("Value");
    let other = add("Other");
    let mut tables = vec![0u8; 24];
    tables[4] = 2;
    let valid = 1u64 | 1 << 2 | 1 << 4 | 1 << 6 | 1 << 32;
    tables[8..16].copy_from_slice(&valid.to_le_bytes());
    for rows in [1u32, 1, 1, 2, 1] {
        tables.extend_from_slice(&rows.to_le_bytes());
    }
    let mut row = |words: &[u16]| {
        for w in words {
            tables.extend_from_slice(&w.to_le_bytes());
        }
    };
    row(&[0, module, 0, 0, 0]); // Module
    row(&[0, 0, ty, 0, 0, 1, 1]); // TypeDef
    row(&[0, field, 1]); // Field
    row(&[8, 0, 0, 0, ctor, 1, 1]); // MethodDef 1
    row(&[16, 0, 0, 0, other, 1, 1]);
    row(&[0, 0, 1, 0, 0, 0, 0, 0, 0, assembly, 0]);
    let mut meta = json!({"group":"PE","headers":64,"base":0,"streams":{}});
    let mut insert = |name: &str, bytes: &[u8]| {
        meta["streams"][name] = json!([data.len(), bytes.len()]);
        data.extend_from_slice(bytes);
    };
    insert("#~", &tables);
    insert("#Strings", &names);
    insert("#Blob", &[0, 3, 0, 0, 1]);
    insert("#US", &[0, 5, b'O', 0, b'K', 0, 0]);
    (data, meta)
}
fn host(data: Vec<u8>, meta: &Value) -> Host {
    Host {
        dex: std::cell::OnceCell::new(),
        managed: State::Ready(Box::new(Metadata::parse(&data, meta).unwrap())),
        bytes: Arc::from(data),
        info: FileInfo::default(),
        cancel: None,
        first_wrapper: false,
        results: RefCell::default(),
        current: RefCell::default(),
        patterns: RefCell::default(),
    }
}
#[test]
fn managed_types_methods_and_heap_queries() {
    let (data, meta) = synthetic();
    let h = host(data, &meta);
    let lookup = |key: &str, n: u32, k: u32, args: &[&str]| {
        query(
            &h,
            key,
            |i| if i == 0 { n } else { k },
            |i| args[i].to_owned(),
        )
        .unwrap()
    };
    assert_eq!(lookup("clr.module", 0, 0, &[]), "unit.dll");
    assert_eq!(lookup("clr.assembly", 0, 0, &[]), "MyAssembly");
    assert_eq!(lookup("clr.count", 0, 0, &[]), 2);
    assert_eq!(lookup("clr.cctor", 0, 0, &[]), true);
    assert_eq!(lookup("clr.type", 0, 0, &["", "<Module>"]), true);
    assert_eq!(lookup("clr.type", 0, 0, &["Missing", "<Module>"]), false);
    assert_eq!(lookup("clr.field", 0, 0, &["", "<Module>", "Value"]), true);
    assert_eq!(lookup("clr.method", 0, 0, &["", "<Module>", "Other"]), true);
    assert_eq!(lookup("clr.name", 0, 0, &["Value"]), true);
    assert_eq!(lookup("clr.name", 0, 0, &["alue"]), false);
    assert_eq!(lookup("clr.user", 0x70000001, 0, &[]), "OK");
    assert_eq!(lookup("clr.user", 1, 0, &[]), Value::Null);
    assert_eq!(lookup("clr.string", 0, 0, &["OK"]), true);
    assert_eq!(lookup("clr.string", 0, 0, &["O"]), false);
    assert_eq!(lookup("clr.called", 1, 2, &[]), true);
    assert_eq!(lookup("clr.called", 2, 1, &[]), false);
    let m = lookup("clr.info", 2, 0, &[]);
    assert_eq!(m["typeName"], "<Module>");
    assert_eq!(m["name"], "Other");
    assert_eq!(m["owner"], 1);
    assert_eq!(m["token"], 0x06000002);
    assert_eq!(m["signature"], "000001");
    assert_eq!(m["hasBody"], true);
    assert_eq!(m["codeOffset"], 17);
    assert_eq!(m["codeSize"], 6);
    assert_eq!(lookup("clr.info", 0, 0, &[]), Value::Null);
    assert_eq!(lookup("clr.info", 3, 0, &[]), Value::Null);
}
#[test]
fn rejects_broken_layouts_and_lengths() {
    let (mut data, mut meta) = synthetic();
    for i in 0..data.len() {
        assert!(Metadata::parse(&data[..i], &meta).is_err());
    }
    meta["streams"]["#~"][1] = json!(24);
    assert!(Metadata::parse(&data, &meta).is_err());
    let (_, meta) = synthetic();
    data[128 + 24..128 + 28].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(Metadata::parse(&data, &meta).is_err());
    assert!(compressed(&[0x80, 1, 0], 0).is_none());
    assert!(compressed(&[0xc0, 0, 0, 0], 0).is_none());
    assert!(compressed(&[0x80], 0).is_none());
    assert!(compressed(&[0xe0, 0, 0, 0], 0).is_none());
    let mut bytes = vec![0x80, 0x80];
    bytes.extend([0; 128]);
    assert_eq!(compressed(&bytes, 0).unwrap().0.len(), 128);
}
#[test]
fn wide_indices_expand_only_when_required() {
    let mut rows = [0; 64];
    rows[2] = 16384;
    rows[4] = 65536;
    rows[6] = 65535;
    let w = Widths {
        rows: &rows,
        strings: 4,
        blob: 2,
        guid: 4,
    };
    assert_eq!(w.simple(4), 4);
    assert_eq!(w.simple(6), 2);
    assert_eq!(w.coded(2, &[1, 2, 27]), 4);
    assert_eq!(w.stride(2), Some(22));
    assert_eq!(w.stride(32), Some(26));
}
#[test]
fn full_header_and_bad_exception_bounds() {
    let (mut data, meta) = synthetic();
    data[16..29].copy_from_slice(&[3, 0x30, 8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x2a]);
    let m = Metadata::parse(&data, &meta).unwrap();
    let file = FileInfo::default();
    let method = m.method_info(&data, &file, 2).unwrap();
    assert_eq!(method["codeSize"], 1);
    assert_eq!(method["codeOffset"], 28);
    data[16] = 0x0b;
    data[32..36].copy_from_slice(&[1, 16, 0, 0]);
    data[36..38].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(
        m.method_info(&data, &file, 2).unwrap()["hasExceptionHandlers"],
        true
    );
    data[40] = 2;
    assert_eq!(m.method_info(&data, &file, 2).unwrap()["hasBody"], false);
}

/// Reference tuples came from the SHA-verified DiE 4.1.0 CLI using -j and
/// -jdubr with the pinned database on Microsoft.NETCore.App 8.0.34 (Windows).
/// Set STRATA_TEST_DOTNET to that runtime directory; these are read only as
/// bytes. STRATA_TEST_GUI_FLAGS selects the second set of top-level tuples.
/// This module and its comparison data are excluded from production builds.
#[test]
#[ignore = "uses the pinned stock .NET comparison set"]
fn stock_managed_reference() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let runtime = std::env::var_os("STRATA_TEST_DOTNET")
        .expect("set STRATA_TEST_DOTNET to the .NET runtime folder");
    let gui = std::env::var_os("STRATA_TEST_GUI_FLAGS").is_some();
    let options = SignatureOptions {
        deep: gui,
        heuristic: gui,
        verbose: gui,
        recursive: gui,
        ..Default::default()
    };
    let mode = if gui { "gui" } else { "normal" };
    let records: Value = serde_json::from_str(include_str!("managed_reference.json")).unwrap();
    let mut issues = Vec::new();
    for name in [
        "System.Runtime.dll",
        "System.Console.dll",
        "System.Linq.dll",
        "System.Collections.dll",
        "System.Xml.dll",
    ] {
        let expected = &records[name];
        let bytes = std::fs::read(Path::new(&runtime).join(name)).unwrap();
        assert_eq!(crate::analysis::sha256(&bytes), expected["sha256"]);
        let info = crate::formats::inspect(&bytes);
        let meta = super::super::image::metadata(&bytes, &info, "PE", name);
        let m = Metadata::parse(&bytes, &meta).unwrap();
        assert_eq!(m.primary_name(&bytes, 0).unwrap(), name);
        assert_eq!(
            m.primary_name(&bytes, 32).unwrap(),
            name.trim_end_matches(".dll")
        );
        let r = scan_named_with_options(&bytes, &info, &root.join("db"), name, &options).unwrap();
        let wanted = expected[mode].as_array().unwrap().as_slice();
        let actual: Vec<_> = r
            .matches
            .iter()
            .map(|r| json!([r.kind, r.name, r.version, r.options]))
            .collect();
        eprintln!(
            "{name}: {} types {} methods; {}/{} rules, exact={} errors={:?}",
            m.tables[2].rows,
            m.tables[6].rows,
            r.succeeded,
            r.attempted,
            actual == wanted,
            r.failures.iter().take(6).collect::<Vec<_>>()
        );
        if actual != wanted || !r.failures.is_empty() || r.attempted == 0 {
            eprintln!("{name}: got={actual:?} expected={wanted:?}");
            issues.push(name);
        }
    }
    assert!(issues.is_empty(), "{issues:?}");
}
