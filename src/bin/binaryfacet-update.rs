//! Renamed native counterpart to the companion database updater.
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use binaryfacet::updater::{self, Config};

#[derive(Default)]
struct Args {
    mode: Option<bool>,
    force: bool,
    quiet: bool,
    json: bool,
    nosettings: bool,
    settings: Option<PathBuf>,
    database: Option<PathBuf>,
    url: Option<String>,
    help: bool,
    version: bool,
}
fn parse() -> Result<Args, String> {
    let mut a = Args::default();
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let opt = arg.to_string_lossy();
        let mut next = || args.next().ok_or_else(|| format!("{opt} needs a value"));
        match opt.as_ref() {
            "-h" | "--help" | "-?" => a.help = true,
            "-v" | "--version" => a.version = true,
            "-c" | "--check" | "-u" | "--update" => {
                let check = opt == "-c" || opt == "--check";
                if a.mode.is_some_and(|x| x != check) {
                    return Err("--check and --update are mutually exclusive".into());
                }
                a.mode = Some(check);
            }
            "-f" | "--force" => a.force = true,
            "-q" | "--quiet" => a.quiet = true,
            "-j" | "--json" => a.json = true,
            "--nosettings" => a.nosettings = true,
            "-D" | "--database" => a.database = Some(next()?.into()),
            "-U" | "--url" => a.url = Some(next()?.to_string_lossy().into_owned()),
            "-s" | "--settings" => a.settings = Some(next()?.into()),
            "-E" | "--extradatabase" => {
                return Err(format!(
                    "{opt} was removed: only the main database (-D) is updated"
                ));
            }
            _ => return Err(format!("unknown option: {opt}")),
        }
    }
    if !a.help && !a.version {
        if a.force && a.mode == Some(true) {
            return Err("--force applies to an update, not to --check".into());
        }
        if a.nosettings && a.settings.is_some() {
            return Err("--settings and --nosettings are mutually exclusive".into());
        }
    }
    Ok(a)
}
fn settings(path: &Path) -> Result<(Option<String>, Option<String>), String> {
    let metadata = std::fs::metadata(path)
        .map_err(|_| format!("Settings file not found: {}", path.display()))?;
    if !metadata.is_file() || metadata.len() > 1024 * 1024 {
        return Err(format!("Cannot read the settings in {}", path.display()));
    }
    let input = std::fs::read_to_string(path)
        .map_err(|_| format!("Cannot read the settings in {}", path.display()))?;
    let mut section = "";
    let mut db = None;
    let mut url = None;
    for line in input.lines().map(str::trim) {
        if let Some(s) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = if s == "General" { "" } else { s };
            continue;
        }
        if line.starts_with(['#', ';']) {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let prefix = if section.is_empty() {
            String::new()
        } else {
            format!("{section}/")
        };
        let key = format!("{prefix}{}", key.trim().replace('\\', "/"));
        let val = value.trim().trim_matches('"');
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "Scan/Die/Database/Main/Path" => db = Some(val.to_owned()),
            "Scan/Die/Database/Main/UpdateUrl" => url = Some(val.to_owned()),
            _ => {}
        }
    }
    Ok((db, url))
}

fn json(v: &serde_json::Value) -> io::Result<String> {
    use serde::Serialize as _;
    let mut bytes = Vec::new();
    v.serialize(&mut serde_json::Serializer::with_formatter(
        &mut bytes,
        serde_json::ser::PrettyFormatter::with_indent(b"    "),
    ))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned() + "\n")
}
fn windows(s: &str) -> String {
    if cfg!(windows) {
        s.replace("\r\n", "\n").replace('\n', "\r\n")
    } else {
        s.to_owned()
    }
}
fn run() -> Result<u8, String> {
    let args = parse()?;
    if args.help {
        let text = format!(
            "binaryfacet-update v4.1.0\nBinaryFacet signature database updater\n\nUsage: binaryfacet-update [options]\n\n\
            Without options the main database is updated when a newer one is available.\n\n\
              -h, --help                Display this help.\n\
              -v, --version             Display version information.\n\
              -c, --check               Check only (exit 1 when an update is available).\n\
              -u, --update              Install an available update (default).\n\
              -f, --force               Reinstall even when up to date.\n\
              -D, --database <path>     Main database folder.\n\
              -U, --url <url>           GitHub release page or ZIP URL.\n\
              -s, --settings <ini>      Read this settings file.\n\
                  --nosettings          Ignore stored settings.\n\
              -j, --json                Print the result as JSON.\n\
              -q, --quiet               Print errors only.\n\n\
            Default source: {}\nSettings: Scan/Die/Database/Main/Path, Scan/Die/Database/Main/UpdateUrl\n\
            Exit codes: 0 current/installed, 1 update available, 2 network, 3 database,\n\
            4 invalid argument/settings, 5 verification, 6 cancelled, 7 busy.\n",
            updater::DEFAULT_URL
        );
        print!("{}", windows(&text));
        return Ok(0);
    }
    if args.version {
        print!("{}", windows("binaryfacet-update v4.1.0\n"));
        return Ok(0);
    }
    let (main, url) = if let Some(path) = &args.settings {
        settings(path)?
    } else {
        (None, None)
    };
    let default = binaryfacet::ScanOptions::default().db_dir;
    let database = args
        .database
        .or_else(|| {
            main.map(|raw| {
                if let Some(suffix) = raw
                    .strip_prefix("$data")
                    .filter(|s| s.is_empty() || s.starts_with(['/', '\\']))
                {
                    default
                        .parent()
                        .unwrap_or(Path::new("."))
                        .join(suffix.trim_start_matches(['/', '\\']))
                } else {
                    raw.into()
                }
            })
        })
        .unwrap_or(default);
    let source = args
        .url
        .or(url)
        .or_else(|| std::env::var("BINARYFACET_UPDATE_URL").ok());
    let check = args.mode == Some(true);
    let o = updater::run_force(&Config { database, source }, check, args.force, None);
    if args.json {
        print!(
            "{}",
            windows(&json(&o.json(check)).map_err(|e| e.to_string())?)
        );
    } else {
        let settings = args.settings.as_ref().map(|x| x.to_string_lossy());
        let (out, err) = updater::text(&o, settings.as_deref(), args.quiet);
        print!("{}", windows(&out));
        eprint!("{}", windows(&err));
    }
    io::stdout().flush().map_err(|e| e.to_string())?;
    Ok(o.code)
}
fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprint!("{}", windows(&format!("binaryfacet-update: {e}\n")));
            ExitCode::from(4)
        }
    }
}
