mod compat_cli;
mod compat_db;
use clap::{Parser, ValueEnum};
use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};
use binaryfacet::{ScanOptions, ScanReport, scan_file};

#[derive(Clone, Copy, ValueEnum)]
enum Output {
    Text,
    Json,
    Ndjson,
}

#[derive(Parser)]
#[command(
    version,
    about = "BinaryFacet: static file identification and signature scanning"
)]
struct Args {
    #[arg(
        value_name = "FILE_OR_DIRECTORY",
        required_unless_present = "check_yara"
    )]
    files: Vec<PathBuf>,
    /// Emit structured JSON rather than a text summary.
    #[arg(short, long, conflicts_with = "output_format")]
    json: bool,
    #[arg(long)]
    native_json: bool,
    /// Choose a text, JSON, or newline-delimited JSON report.
    #[arg(long, value_enum)]
    output_format: Option<Output>,
    #[arg(short = 'r', long)]
    recursive: bool,
    #[arg(long)]
    no_yara: bool,
    /// Scan with the Windows YARA dialog contract and preserve recoverable compiler diagnostics.
    #[arg(long, conflicts_with_all = ["no_yara", "check_yara"])]
    yara_dialog: bool,
    #[arg(long)]
    no_signatures: bool,
    /// Use the native Nauz File Detector scan engine.
    #[arg(long)]
    nfd: bool,
    #[arg(long)]
    no_analysis: bool,
    #[arg(long, default_value_t = 0)]
    disassemble: usize,
    #[arg(long)]
    peid: bool,
    #[arg(long)]
    db: Option<PathBuf>,
    /// Scan a local .yar file or a directory of top-level .yar files instead of the default profile.
    #[arg(long)]
    yara_rules: Option<PathBuf>,
    #[arg(long)]
    peid_db: Option<PathBuf>,
    #[arg(long, default_value_t = 256, value_parser = clap::value_parser!(u64).range(1..=4096))]
    max_mib: u64,
    #[arg(long)]
    strict: bool,
    #[arg(long)]
    check_yara: bool,
}

fn walk(
    path: &Path,
    recursive: bool,
    files: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{}: symbolic links are not followed",
            path.display()
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(format!(
                "{}: reparse points are not followed",
                path.display()
            ));
        }
    }
    if meta.is_file() {
        if files.len() == 100_000 {
            return Err("batch contains more than 100,000 files".into());
        }
        files.push(path.to_owned());
        return Ok(());
    }
    if !meta.is_dir() {
        return Err(format!(
            "{}: not a regular file or directory",
            path.display()
        ));
    }
    if depth > 64 {
        return Err("directory nesting exceeds 64 levels".into());
    }
    let entries = fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut entries = entries
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let ty = entry.file_type().map_err(|e| e.to_string())?;
        if ty.is_file() || recursive && ty.is_dir() {
            walk(&entry.path(), recursive, files, depth + 1)?;
        }
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(untagged)]
enum Record {
    Report(Box<ScanReport>),
    Failed { file: PathBuf, error: String },
}

fn text(record: &Record) {
    match record {
        Record::Failed { file, error } => eprintln!("{}: {error}", file.display()),
        Record::Report(r) => {
            print!("{}: {}", r.file.display(), r.format.format);
            if let Some(hint) = r.content_hint.filter(|hint| *hint != r.format.format) {
                print!(" ({hint})");
            }
            if let Some(architecture) = &r.format.architecture {
                print!(" / {architecture}");
            }
            if let Some(bitness) = &r.format.bitness {
                print!(" / {bitness}-bit");
            }
            println!(" ({} bytes)", r.size);
            for item in &r.signatures {
                println!(
                    "  {}: {} {} {}",
                    item.kind, item.name, item.version, item.options
                );
            }
            for item in &r.nfd {
                println!(
                    "  {}: {} {} {}",
                    item.kind, item.name, item.version, item.info
                );
            }
            for item in &r.yara {
                println!("  YARA {}:{}", item.namespace, item.id);
            }
            for item in &r.peid {
                println!("  PEiD {} at 0x{:x}", item.name, item.offset);
            }
            for item in &r.disassembly {
                println!("  {:016x}  {:<32} {}", item.address, item.bytes, item.text);
            }
            for warning in &r.warnings {
                eprintln!("  warning: {warning}");
            }
        }
    }
}

fn run() -> Result<u8, String> {
    let args = Args::parse();
    let mut options = ScanOptions {
        yara: !args.no_yara && !args.nfd,
        nfd: args.nfd,
        yara_dialog: args.yara_dialog,
        signatures: !args.no_signatures,
        analysis: !args.no_analysis,
        peid: args.peid,
        disassembly_limit: args.disassemble,
        max_bytes: args.max_mib.saturating_mul(1024 * 1024),
        ..ScanOptions::default()
    };
    if let Some(db) = args.db {
        options.db_dir = db;
    }
    if cfg!(strata_local_yara) && args.yara_dialog {
        options.yara_dir = binaryfacet::bundled_yara_dialog_dir();
    }
    if let Some(yara) = args.yara_rules {
        options.yara_dir = yara;
    }
    if let Some(peid) = args.peid_db {
        options.peid_db = peid;
    }
    if args.check_yara {
        let rules = binaryfacet::yara::compile(&options.yara_dir).map_err(|e| e.to_string())?;
        let warning_count = rules.warnings().count();
        if warning_count > 0 {
            eprintln!("{warning_count} nonfatal YARA compiler warnings");
        }
        if args.files.is_empty() {
            println!("{} YARA rules compiled", rules.rule_count());
        } else {
            eprintln!("{} YARA rules compiled", rules.rule_count());
        }
        if args.files.is_empty() {
            return Ok(0);
        }
    }

    let mut files = Vec::new();
    let mut failures = Vec::new();
    for path in &args.files {
        if let Err(error) = walk(path, args.recursive, &mut files, 0) {
            failures.push(Record::Failed {
                file: path.clone(),
                error,
            });
        }
    }
    if files.is_empty() && failures.is_empty() {
        return Err("no files to scan".into());
    }
    let mode = if args.json || args.native_json {
        Output::Json
    } else {
        args.output_format.unwrap_or(Output::Text)
    };
    let single = args.files.len() == 1 && files.len() + failures.len() == 1;
    let mut had_failure = !failures.is_empty();
    let mut had_warning = false;
    let records = files
        .into_iter()
        .map(|file| match scan_file(&file, &options) {
            Ok(report) => {
                had_warning |= !report.warnings.is_empty();
                Record::Report(Box::new(report))
            }
            Err(error) => {
                had_failure = true;
                Record::Failed { file, error }
            }
        })
        .chain(failures);
    let mut first = true;
    if matches!(mode, Output::Json) && !single {
        println!("[");
    }
    for record in records {
        match mode {
            Output::Text => text(&record),
            Output::Ndjson => println!(
                "{}",
                serde_json::to_string(&record).map_err(|e| e.to_string())?
            ),
            Output::Json => {
                if !first {
                    println!(",");
                }
                print!(
                    "{}",
                    serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?
                );
                first = false;
            }
        }
    }
    if matches!(mode, Output::Json) {
        println!();
        if !single {
            println!("]");
        }
    }
    Ok(if had_failure || args.strict && had_warning {
        1
    } else {
        0
    })
}
fn main() -> ExitCode {
    let mut literal = false;
    let native = std::env::args_os().skip(1).any(|arg| {
        if arg == "--" {
            literal = true;
            return false;
        }
        if literal {
            return false;
        }
        let value = arg.to_string_lossy();
        let name = value
            .split_once('=')
            .map_or(value.as_ref(), |(name, _)| name);
        matches!(
            name,
            "--native-json"
                | "--output-format"
                | "--recursive"
                | "--no-yara"
                | "--no-signatures"
                | "--nfd"
                | "--no-analysis"
                | "--disassemble"
                | "--peid"
                | "--db"
                | "--yara-rules"
                | "--yara-dialog"
                | "--peid-db"
                | "--max-mib"
                | "--strict"
                | "--check-yara"
        )
    });
    if !native {
        return match compat_cli::run() {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                if error.kind() != std::io::ErrorKind::BrokenPipe {
                    eprintln!("BinaryFacet: {error}");
                }
                ExitCode::FAILURE
            }
        };
    }
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("binaryfacet: {error}");
            ExitCode::FAILURE
        }
    }
}
