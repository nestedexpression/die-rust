//! Run one explicitly selected, trusted database signature against inert bytes.
//! This shares the scanner's bounded JS host and cannot execute the sample.
use super::*;

pub const MAX_EDIT_BYTES: usize = MAX_SOURCE as usize;

#[derive(Debug)]
pub struct Run {
    pub result: String,
    pub matches: Vec<SignatureMatch>,
    pub elapsed: std::time::Duration,
}

pub fn evaluate(
    data: &[u8],
    filename: &str,
    db: &Path,
    group: &str,
    rule_name: &str,
    text: &str,
    options: &SignatureOptions,
) -> Result<Run, String> {
    if text.len() > MAX_EDIT_BYTES {
        return Err("Signature exceeds the 2 MiB limit.".into());
    }
    let valid_name =
        |s: &str| !s.is_empty() && s != "." && s != ".." && !s.contains(['/', '\\', ':', '\0']);
    if !valid_name(group)
        || !valid_name(rule_name)
        || !rule_name.to_ascii_lowercase().ends_with(".sg")
    {
        return Err("Choose a signature in the local database.".into());
    }
    plain(db, true).map_err(|e| e.to_string())?;
    plain(&db.join(group), true).map_err(|e| e.to_string())?;
    let name = Path::new(filename)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();
    let info = crate::formats::inspect(data);
    let bytes = Arc::from(data);
    let check = || options.check_cancelled().map_err(|e| e.to_string());
    check()?;
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("signature-editor".into())
            .stack_size(32 * 1024 * 1024)
            .spawn_scoped(scope, move || -> Result<Run, String> {
                let started = std::time::Instant::now();
                let (mut ctx, mut includes) =
                    group_context(db, group, &info, bytes, options, &[], &name)
                        .map_err(|e| e.to_string())?;
                *ctx.get_data::<Host>().expect("initialized").current.borrow_mut() =
                    format!("{group}/{rule_name}");
                let mut text = expand(db, text, &mut includes, 0).map_err(|e| e.to_string())?;
                if group == "Binary"
                    && rule_name == "format_bin.Nintendo-certified-file.1.sg"
                    && text.contains("const attr = X.U16(8, e), tp = X.U16(0xA, e)")
                {
                    text = text.replacen("var tp, e;", "var e;", 1);
                }
                check()?;
                let script = format!(
                    "(function(){{\nbDetected=false; sType=sName=sVersion=sOptions=sLang=sLangVersion='';\n{text}\nreturn detect();\n}})();"
                );
                let value = ctx.eval(Source::from_bytes(&script)).map_err(|e| e.to_string())?;
                let result = if value.is_undefined() || value.is_null() {
                    String::new()
                } else {
                    value.to_string(&mut ctx).map_err(|e| e.to_string())?
                        .to_std_string_escaped().chars().take(16384).collect()
                };
                check()?;
                let matches = ctx.get_data::<Host>().expect("initialized").results.borrow().clone();
                Ok(Run {result, matches, elapsed: started.elapsed()})
            })
            .map_err(|e| e.to_string())?
            .join()
            .map_err(|_| "Signature engine stopped while evaluating this rule.".to_owned())?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_unsaved_code_and_does_not_run_adjacent_rules() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir(temp.path().join("Binary")).unwrap();
        fs::write(
            temp.path().join("Binary/selected.sg"),
            "throw new Error('disk version')",
        )
        .unwrap();
        fs::write(
            temp.path().join("Binary/adjacent.sg"),
            "throw new Error('not selected')",
        )
        .unwrap();
        let data = b"static data";
        let options = SignatureOptions::default();
        let run = evaluate(
            data,
            "example.bin",
            temp.path(),
            "Binary",
            "selected.sg",
            "function detect() { return '3 + 4 = ' + (3 + 4); }",
            &options,
        )
        .unwrap();
        assert_eq!(run.result, "3 + 4 = 7");
        let err = evaluate(
            data,
            "example.bin",
            temp.path(),
            "Binary",
            "selected.sg",
            "function detect() { throw new Error('test diagnostic'); }",
            &options,
        )
        .unwrap_err();
        assert!(err.contains("test diagnostic"));
        assert!(
            evaluate(
                data,
                "example.bin",
                temp.path(),
                "../Binary",
                "selected.sg",
                "function detect() {}",
                &options
            )
            .is_err()
        );
    }
}
