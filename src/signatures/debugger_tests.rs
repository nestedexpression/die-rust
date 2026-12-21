use super::*;
fn session(text: &str) -> (tempfile::TempDir, Session) {
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join("Binary")).unwrap();
    let session = Session::start(
        Request {
            db: temp.path().into(),
            group: "Binary".into(),
            rule: "local.sg".into(),
            filename: "file.bin".into(),
            source: text.into(),
            options: SignatureOptions::default(),
        },
        || Ok(Arc::from(&b"inert bytes"[..])),
    )
    .unwrap();
    (temp, session)
}
fn next(s: &Session) -> Event {
    loop {
        match s.events.recv_timeout(Duration::from_secs(30)).unwrap() {
            Event::Ready(_) | Event::BreakpointHit { .. } | Event::Output(_) => continue,
            e => return e,
        }
    }
}
fn pause_at(s: &Session, line: usize) -> (Vec<Frame>, Vec<Local>) {
    let e = next(s);
    let Event::Paused { frames, locals, .. } = e else {
        panic!("expected pause at {line}: {e:#?}")
    };
    assert_eq!(frames[0].line, line, "{frames:?}");
    (frames, locals)
}
fn watch(s: &Session, frame: usize, source: &str) -> String {
    s.send(Command::Evaluate {
        frame,
        source: source.into(),
    })
    .unwrap();
    let Event::Evaluation(value) = next(s) else {
        panic!("expected evaluation")
    };
    value.unwrap()
}
fn resume(s: &Session, a: Action) {
    s.send(Command::Resume(a)).unwrap()
}
fn end(s: &Session) -> editor::Run {
    let e = next(s);
    let Event::Finished(value) = e else {
        panic!("expected completion: {e:?}")
    };
    value.unwrap()
}
#[test]
fn live_caller_frames_parameters_and_step_depth() {
    let (_temp, s) = session(
        "function plus(n) {\n let t=n+1;\n return t;\n}\nfunction detect(){\n var x=40;\n var y=plus(x);\n _setResult('unit',String(y),'','');\n return y;\n}",
    );
    let (frames, _) = pause_at(&s, 6);
    assert_eq!(frames[0].function, "detect");
    resume(&s, Action::StepOver);
    let (_, values) = pause_at(&s, 7);
    assert!(
        values.iter().any(|l| l.name == "x" && l.value == "40"),
        "{values:?}"
    );
    assert_eq!(watch(&s, 0, "x+2"), "42");
    assert_eq!(watch(&s, 0, "Binary.getSize()"), "11");
    resume(&s, Action::StepInto);
    let (frames, locals) = pause_at(&s, 2);
    assert_eq!(frames.len(), 2, "{frames:?}");
    assert_eq!(frames[0].function, "plus");
    assert_eq!(frames[1].function, "detect");
    assert!(
        locals.iter().any(|v| v.name == "n" && v.value == "40"),
        "{locals:?}"
    );
    assert_eq!(watch(&s, 1, "x"), "40");
    resume(&s, Action::StepOut);
    pause_at(&s, 8);
    assert_eq!(watch(&s, 0, "y"), "41");
    resume(&s, Action::Continue);
    let run = end(&s);
    assert_eq!(run.result, "41");
    assert_eq!(run.matches[0].name, "41")
}
#[test]
fn conditional_one_shot_run_to_debugger_and_no_skipped_statements() {
    let (_temp, s) = session(
        "function detect(){\n let sum=0;\n for(let i=0;i<5;i++) {\n  sum+=i;\n }\n debugger;\n sum++;\n return sum;\n}",
    );
    pause_at(&s, 2);
    let mut bp = Breakpoint::new(0, 4);
    bp.condition = "i>=2".into();
    bp.once = true;
    bp.ignore = 1;
    s.send(Command::Breakpoints(vec![bp])).unwrap();
    resume(&s, Action::Continue);
    pause_at(&s, 4);
    assert_eq!(watch(&s, 0, "i"), "3");
    assert_eq!(watch(&s, 0, "sum"), "3");
    resume(&s, Action::Continue);
    pause_at(&s, 6);
    assert_eq!(watch(&s, 0, "sum"), "10");
    resume(&s, Action::RunTo { file: 0, line: 8 });
    pause_at(&s, 8);
    resume(&s, Action::Continue);
    assert_eq!(end(&s).result, "11");
}
#[test]
fn cancel_pending_debugger_and_reject_statements() {
    for src in [
        "import('x')",
        "eval('1')",
        "__native('x')",
        "x=4",
        "while(true){}",
        "this.constructor.constructor('x')",
        "(()=>1)()",
        "x); other(); (x",
    ] {
        assert!(syntax::expression(src).is_err(), "accepted {src}")
    }
    let (_temp, s) = session("function detect(){\n return 3;\n}");
    pause_at(&s, 2);
    s.send(Command::Stop).unwrap();
    assert!(matches!(next(&s), Event::Finished(Err(_))));
}
#[test]
fn exact_pe32_qt_entry_and_explicit_breakpoint() {
    // Same inert, no-entry-point .rdata fixture as tools/parity.py::pe(False).
    let mut b = vec![0u8; 1024];
    b[..2].copy_from_slice(b"MZ");
    b[128..130].copy_from_slice(b"PE");
    for (pos, n) in [
        (132, 0x14cu16),
        (134, 1),
        (148, 224),
        (150, 0x2102),
        (152, 0x10b),
        (220, 3),
    ] {
        b[pos..pos + 2].copy_from_slice(&n.to_le_bytes())
    }
    for (pos, n) in [
        (60, 128u32),
        (160, 512),
        (180, 0x400000),
        (184, 4096),
        (188, 512),
        (208, 8192),
        (212, 512),
        (244, 16),
        (384, 32),
        (388, 4096),
        (392, 512),
        (396, 512),
        (412, 0x40000040),
    ] {
        b[pos..pos + 4].copy_from_slice(&n.to_le_bytes())
    }
    b[376..382].copy_from_slice(b".rdata");
    b[512..525].copy_from_slice(b"data fixture\n");
    let db = Path::new(env!("CARGO_MANIFEST_DIR")).join("db");
    let rule = "__GenericHeuristicAnalysis_By_DosX.7.sg";
    let text = source(&db.join("PE").join(rule)).unwrap();
    let options = SignatureOptions {
        heuristic: true,
        verbose: true,
        deep: true,
        ..Default::default()
    };
    let run = editor::evaluate(&b, "pe32.bin", &db, "PE", rule, &text, &options).unwrap();
    let s = Session::start(
        Request {
            db,
            group: "PE".into(),
            rule: rule.into(),
            filename: "pe32.bin".into(),
            source: text,
            options,
        },
        move || Ok(Arc::from(b)),
    )
    .unwrap();
    let (frames, _) = pause_at(&s, 115);
    assert_eq!(frames[0].function, "detect");
    resume(&s, Action::Continue);
    let (frames, _) = pause_at(&s, 206);
    assert_eq!(frames[0].function, "stubForWrongEnvironment");
    assert_eq!(watch(&s, 0, "PE.getSize()"), "1024");
    resume(&s, Action::Continue);
    let actual = end(&s);
    assert_eq!(actual.result, run.result);
    assert_eq!(
        serde_json::to_value(actual.matches).unwrap(),
        serde_json::to_value(run.matches).unwrap()
    );
}

#[test]
fn own_data_fields_do_not_touch_getters_or_proxies() {
    let (_temp, s) = session(
        "function detect(){\n let hits=0;\n let thing={word:'yes', list:[7], get bad(){hits++;return 1;}};\n let opaque=new Proxy(thing,{get(){hits++;}, ownKeys(){hits++;return [];}});\n debugger;\n return hits;\n}",
    );
    pause_at(&s, 2);
    resume(&s, Action::Continue);
    let (_, locals) = pause_at(&s, 5);
    let fields = &locals.iter().find(|l| l.name == "thing").unwrap().children;
    assert!(
        fields
            .iter()
            .any(|l| l.name == "word" && l.value == "\"yes\""),
        "{fields:?}"
    );
    assert_eq!(
        fields.iter().find(|l| l.name == "list").unwrap().children[0].value,
        "7"
    );
    assert!(fields.iter().all(|l| l.name != "bad"));
    assert!(
        locals
            .iter()
            .find(|l| l.name == "opaque")
            .unwrap()
            .children
            .is_empty()
    );
    resume(&s, Action::Continue);
    assert_eq!(end(&s).result, "0")
}
#[test]
fn stepping_uses_real_branches_and_skips_host_code() {
    let (_temp, s) = session(
        "function main(flag){\n if(flag){\n  return 7;\n } else {\n  const a=()=>9;\n  return a();\n }\n}\nfunction detect(){\n let out=main(false);\n return out;\n}",
    );
    pause_at(&s, 10);
    resume(&s, Action::StepInto);
    pause_at(&s, 2);
    resume(&s, Action::StepInto);
    pause_at(&s, 5);
    resume(&s, Action::StepOut);
    pause_at(&s, 11);
    assert_eq!(watch(&s, 0, "out"), "9");
    resume(&s, Action::Continue);
    assert_eq!(end(&s).result, "9");
}
#[test]
fn pause_running_and_cancel_handle_long_suspended_loops() {
    let (_temp, s) = session(
        "function detect(){\n let sum=0;\n for(let i=0;i<100000;i++){\n  sum+=i;\n }\n return sum;\n}",
    );
    pause_at(&s, 2);
    resume(&s, Action::Continue);
    s.interrupt();
    let Event::Paused { reason, .. } = next(&s) else {
        panic!("interrupt was ignored")
    };
    assert_eq!(reason, "Interrupted");
    s.send(Command::Stop).unwrap();
    assert!(matches!(next(&s), Event::Finished(Err(_))));
}
#[test]
fn real_helper_scripts_and_log_output() {
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join("Binary")).unwrap();
    fs::write(temp.path().join("_init"), "includeScript('calc');\n").unwrap();
    fs::write(
        temp.path().join("calc"),
        "function add(x){\n _log('actual hook');\n return x+6;\n}",
    )
    .unwrap();
    let s = Session::start(
        Request {
            db: temp.path().into(),
            group: "Binary".into(),
            rule: "local.sg".into(),
            filename: "file.bin".into(),
            source: "function detect(){\n let answer=add(10);\n return answer;\n}".into(),
            options: Default::default(),
        },
        || Ok(Arc::from(&b"inert bytes"[..])),
    )
    .unwrap();
    let Event::Ready(docs) = s.events.recv_timeout(Duration::from_secs(10)).unwrap() else {
        panic!("expected scripts")
    };
    pause_at(&s, 2);
    resume(&s, Action::NewScript);
    let (frames, _) = pause_at(&s, 2);
    assert_eq!(docs[frames[0].file].title, "calc");
    assert_eq!(watch(&s, 0, "x"), "10");
    resume(&s, Action::Continue);
    assert!(
        matches!(s.events.recv_timeout(Duration::from_secs(10)).unwrap(),Event::Output(s) if s=="actual hook")
    );
    assert_eq!(end(&s).result, "16")
}
#[test]
#[ignore = "full bundled database syntax audit"]
fn instrumentation_coverage_for_stock_database() {
    let db = Path::new(env!("CARGO_MANIFEST_DIR")).join("db");
    let mut total = 0;
    let mut bad = vec![];
    let mut no_sites = vec![];
    for group in fs::read_dir(&db)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
    {
        for file in fs::read_dir(group)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|s| s == "sg"))
        {
            total += 1;
            let name = file
                .strip_prefix(&db)
                .unwrap()
                .to_string_lossy()
                .to_string();
            let text = source(&file).unwrap();
            let mut plan = Plan::default();
            match plan.prepare(&db, name.clone(), text, 0) {
                Err(e) => bad.push((name, e.to_string())),
                Ok(_) if plan.documents[0].executable.is_empty() => no_sites.push(name),
                _ => {}
            }
        }
    }
    eprintln!(
        "{} stock scripts: parser errors = {} {:?}, no sites = {} {:?}",
        total,
        bad.len(),
        bad.iter().take(15).collect::<Vec<_>>(),
        no_sites.len(),
        no_sites.iter().take(15).collect::<Vec<_>>()
    );
    assert!(total > 2000);
    assert!(bad.is_empty() && no_sites.is_empty());
}
