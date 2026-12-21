#![forbid(unsafe_code)]
pub mod analysis;
pub mod archive;
pub mod disassembly;
pub mod formats;
mod members;
pub mod nfd;
pub use members::{alternate_reports, member_reports};
pub mod peid;
pub mod signatures;
pub mod updater;
pub mod yara;

use serde::Serialize;
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

pub const DEFAULT_LIMIT: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub yara: bool,
    pub yara_dialog: bool,
    pub cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    pub signatures: bool,
    pub nested: bool,
    pub all_types: bool,
    pub nfd: bool,
    pub nfd_sort: bool,
    pub auto_engine: bool,
    pub analysis: bool,
    pub peid: bool,
    pub disassembly_limit: usize,
    pub force_file_type: Option<String>,
    pub yara_dir: PathBuf,
    pub db_dir: PathBuf,
    pub custom_db: Option<PathBuf>,
    pub signature_options: signatures::SignatureOptions,
    pub peid_db: PathBuf,
    pub max_bytes: u64,
}

fn asset(relative: &str) -> PathBuf {
    if let Some(top) = std::env::var_os("BINARYFACET_DATA") {
        return PathBuf::from(top).join(relative);
    }
    if let Ok(exe) = std::env::current_exe() {
        for parent in exe.ancestors().skip(1).take(4) {
            let path = parent.join(relative);
            if path.exists() {
                return path;
            }
        }
    }
    PathBuf::from(relative)
}

/// Relative to the application data directory. Third-party packs are not
/// required by (or included with) the public distribution.
pub const DEFAULT_YARA_PROFILE: &str = if cfg!(strata_local_yara) {
    "yara_rules"
} else {
    "resources/yara-default"
};

fn yara_asset(relative: &str) -> PathBuf {
    if let Some(top) = std::env::var_os("BINARYFACET_DATA") {
        return PathBuf::from(top).join(relative);
    }
    let Ok(exe) = std::env::current_exe() else {
        return PathBuf::new();
    };
    let Some(base) = exe.parent() else {
        return PathBuf::new();
    };
    let direct = base.join(relative);
    if !direct.exists() {
        // Cargo test executables may be several levels inside target/.
        // Do not fall back to untrusted rules from the working directory.
        if let Some(root) = base
            .ancestors()
            .take(7)
            .find(|dir| dir.file_name().is_some_and(|name| name == "target"))
            .and_then(std::path::Path::parent)
            .filter(|root| root.join("Cargo.toml").is_file())
        {
            return root.join(relative);
        }
    }
    direct
}

/// Optional legacy profile. It is never downloaded or selected implicitly in
/// public builds; use an explicit rules folder when comparing against DiE.
pub fn bundled_yara_dialog_dir() -> PathBuf {
    yara_asset("yara_rules_4.1.0")
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            yara: true,
            yara_dialog: false,
            cancel: None,
            signatures: true,
            nested: false,
            all_types: false,
            nfd: false,
            nfd_sort: false,
            auto_engine: false,
            analysis: true,
            peid: false,
            disassembly_limit: 0,
            force_file_type: None,
            yara_dir: yara_asset(DEFAULT_YARA_PROFILE),
            db_dir: asset("db"),
            custom_db: None,
            signature_options: signatures::SignatureOptions::default(),
            peid_db: asset("peid_rules/PE/userdb.txt"),
            max_bytes: DEFAULT_LIMIT,
        }
    }
}

#[derive(Serialize)]
pub struct ScanChild {
    pub part: &'static str,
    pub name: String,
    pub method: String,
    pub offset: usize,
    pub report: Box<ScanReport>,
}

#[derive(Serialize)]
pub struct ScanReport {
    pub file: PathBuf,
    pub size: usize,
    pub format: formats::FileInfo,
    pub content_hint: Option<&'static str>,
    pub info: std::collections::BTreeMap<String, String>,
    pub pe_metadata: Option<formats::PeMetadata>,
    pub archive: Option<archive::ArchiveInfo>,
    pub signatures: Vec<signatures::SignatureMatch>,
    pub nfd: Vec<nfd::NfdMatch>,
    pub engine: &'static str,
    pub children: Vec<ScanChild>,
    pub alternates: Vec<ScanReport>,
    pub signature_diagnostics: Option<SignatureDiagnostics>,
    pub yara: Vec<yara::YaraMatch>,
    pub yara_diagnostics: Vec<yara::Diagnostic>,
    pub yara_rule_count: Option<usize>,
    pub peid: Vec<peid::PeidMatch>,
    pub analysis: Option<analysis::Analysis>,
    pub warnings: Vec<String>,
    pub disassembly: Vec<disassembly::Instruction>,
}

#[derive(Serialize)]
pub struct SignatureDiagnostics {
    pub attempted: usize,
    pub succeeded: usize,
    pub failures: Vec<signatures::RuleFailure>,
}

pub fn scan_file(path: &Path, options: &ScanOptions) -> Result<ScanReport, String> {
    scan_file_with_bytes(path, options).map(|(report, _)| report)
}

/// Inspect one bounded snapshot. Callers reporting archive/overlay/member findings
/// can reuse exactly the bytes used for format and signature detection.
pub fn scan_file_with_bytes(
    path: &Path,
    options: &ScanOptions,
) -> Result<(ScanReport, Vec<u8>), String> {
    let open = || -> std::io::Result<Vec<u8>> {
        let metadata = std::fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(std::io::Error::other("expected a regular file"));
        }
        if metadata.len() > options.max_bytes {
            return Err(std::io::Error::other(
                "file is larger than the configured scan limit",
            ));
        }
        let f = File::open(path)?;
        if !f.metadata()?.is_file() {
            return Err(std::io::Error::other("expected a regular file"));
        }
        let mut data = Vec::new();
        f.take(options.max_bytes.saturating_add(1))
            .read_to_end(&mut data)?;
        if data.len() as u64 > options.max_bytes {
            return Err(std::io::Error::other(
                "file grew beyond the configured scan limit",
            ));
        }
        Ok(data)
    };
    let data = open().map_err(|error| format!("{}: {error}", path.display()))?;
    let mut scoped = options.clone();
    scoped.signature_options.library_root = path.parent().map(|p| {
        if p.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            p.to_owned()
        }
    });
    let report = scan_data(path, &data, &scoped)?;
    Ok((report, data))
}

pub fn scan_data(path: &Path, data: &[u8], options: &ScanOptions) -> Result<ScanReport, String> {
    scan_data_as(path, data, options, None)
}

pub fn scan_data_as(
    path: &Path,
    data: &[u8],
    options: &ScanOptions,
    view: Option<formats::FileInfo>,
) -> Result<ScanReport, String> {
    if data.len() as u64 > options.max_bytes {
        return Err("buffer exceeds configured scan limit".into());
    }
    let check_cancel = || {
        if options
            .cancel
            .as_ref()
            .is_some_and(|signal| signal.load(std::sync::atomic::Ordering::Relaxed))
        {
            Err("scan cancelled".to_owned())
        } else {
            Ok(())
        }
    };
    check_cancel()?;
    let alternate = view.is_some();
    let mut format = view.unwrap_or_else(|| formats::inspect_path(data, path));
    if let Some(request) = options.force_file_type.as_deref().filter(|_| !alternate) {
        let known = [
            "Binary",
            "COM",
            "MSDOS",
            "NE",
            "LE",
            "LX",
            "PE",
            "PE32",
            "PE64",
            "ELF",
            "ELF32",
            "ELF64",
            "MACH",
            "Mach-O",
            "Mach-O32",
            "Mach-O64",
            "Mach-O FAT",
            "ZIP",
            "JAR",
            "APK",
            "DEX",
            "NPM",
            "PNG",
            "JPEG",
            "RAR",
            "CFBF",
            "PDF",
            "Archive",
            "DOS/16M",
            "DOS/4G",
            "Amiga Hunk",
        ];
        if known
            .iter()
            .any(|label| label.eq_ignore_ascii_case(request))
            && !format.format.eq_ignore_ascii_case(request)
            && !format.raw_label().eq_ignore_ascii_case(request)
            && !(request.eq_ignore_ascii_case("Mach-O") && format.format == "MACH")
        {
            format = formats::FileInfo {
                format: "Binary".into(),
                ..formats::FileInfo::default()
            };
        }
    }
    let want_nfd = options.nfd
        || options.auto_engine
            && matches!(
                format.format.as_str(),
                "DEX" | "MACH" | "MACHOFAT" | "JAR" | "APK" | "APKS" | "IPA"
            );
    let engine = if want_nfd {
        "NFD"
    } else if options.signatures {
        "DiE"
    } else if options.yara {
        "YARA"
    } else if options.peid {
        "PEiD"
    } else {
        "None"
    };
    let mut report = ScanReport {
        file: path.to_owned(),
        size: data.len(),
        archive: archive::inspect(data),
        content_hint: formats::content_hint(data),
        info: formats::native_info(data, path, &format),
        pe_metadata: (format.format == "PE")
            .then(|| formats::pe_metadata(data))
            .flatten(),
        format,
        signatures: Vec::new(),
        nfd: Vec::new(),
        engine,
        children: Vec::new(),
        alternates: Vec::new(),
        signature_diagnostics: None,
        yara: Vec::new(),
        yara_diagnostics: Vec::new(),
        yara_rule_count: None,
        peid: Vec::new(),
        analysis: options.analysis.then(|| analysis::analyze(data)),
        warnings: Vec::new(),
        disassembly: Vec::new(),
    };
    if options.disassembly_limit > 0 {
        let arch = report
            .format
            .architecture
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let x86 = ["x86", "i386", "i686", "amd64", "intel 386", "8086"]
            .iter()
            .any(|name| arch.contains(name))
            || report.format.format == "MSDOS";
        if let (true, Some(offset), Some(bits)) =
            (x86, report.format.entry_offset, report.format.bitness)
        {
            match disassembly::decode(
                data,
                offset,
                report.format.entry_address.unwrap_or(offset as u64),
                bits,
                options.disassembly_limit,
            ) {
                Ok(instructions) => report.disassembly = instructions,
                Err(error) => report.warnings.push(format!("Disassembly: {error}")),
            }
        } else {
            report
                .warnings
                .push("Disassembly requires a supported x86 family entry point".into());
        }
    }
    check_cancel()?;
    if want_nfd {
        let flags = &options.signature_options;
        let nfd_options = nfd::NfdOptions {
            verbose: flags.verbose,
            deep: flags.deep,
            heuristic: flags.heuristic,
            all_types: options.all_types,
            sort: options.nfd_sort,
            metadata: report.pe_metadata.as_ref(),
            file_info: Some(&report.info),
            cancel: options.cancel.as_deref(),
        };
        match nfd::scan_with_options(data, &report.format, &nfd_options) {
            Ok(matches) => report.nfd = matches,
            Err(error) => report.warnings.push(format!("NFD: {error}")),
        }
    } else if options.signatures {
        let mut signature_options = options.signature_options.clone();
        signature_options.cancel = options.cancel.clone();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let mut diagnostics = SignatureDiagnostics {
            attempted: 0,
            succeeded: 0,
            failures: Vec::new(),
        };
        let roots = [
            Some(&options.db_dir),
            options.custom_db.as_ref().filter(|p| p.is_dir()),
        ];
        for root in roots.into_iter().flatten() {
            match signatures::scan_named_with_options(
                data,
                &report.format,
                root,
                &name,
                &signature_options,
            ) {
                Ok(result) => {
                    diagnostics.attempted += result.attempted;
                    diagnostics.succeeded += result.succeeded;
                    diagnostics.failures.extend(result.failures);
                    for entry in result.matches {
                        if !report.signatures.iter().any(|e| {
                            e.kind == entry.kind
                                && e.name == entry.name
                                && e.version == entry.version
                                && e.options == entry.options
                        }) {
                            report.signatures.push(entry);
                        }
                    }
                }
                Err(error) => report.warnings.push(format!("DiE-JS: {error}")),
            }
        }
        if !diagnostics.failures.is_empty() {
            report.warnings.push(format!(
                "DiE-JS: {} of {} attempted rules returned an error; see signature_diagnostics",
                diagnostics.failures.len(),
                diagnostics.attempted
            ));
        }
        report.signature_diagnostics = Some(diagnostics);
    }
    check_cancel()?;
    if options.peid && report.format.format == "PE" {
        match peid::scan(data, report.format.entry_offset, &options.peid_db) {
            Ok(matches) => report.peid = matches,
            Err(error) => report.warnings.push(format!("PEiD: {error}")),
        }
    }
    check_cancel()?;
    if options.yara && options.yara_dialog {
        let o = yara::scan_dialog(data, &options.yara_dir);
        report.yara_diagnostics = o.diagnostics;
        report.yara_rule_count = Some(o.rule_count);
        report.yara = o.matches;
    } else if options.yara {
        match yara::scan(data, &options.yara_dir) {
            Ok(matches) => report.yara = matches,
            Err(error) => report.warnings.push(format!("YARA: {error}")),
        }
    }
    check_cancel()?;
    if options.nested {
        report.children = member_reports(&report, data, options);
    }
    if options.all_types {
        report.alternates = alternate_reports(&report, data, options);
    }
    check_cancel()?;
    Ok(report)
}

#[cfg(test)]
mod file_snapshot_tests {
    use super::*;

    #[test]
    fn retained_bytes_are_identical_and_the_scan_limit_still_applies() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let input = b"data-only snapshot\n";
        std::fs::write(file.path(), input).unwrap();
        let mut options = ScanOptions {
            yara: false,
            signatures: false,
            analysis: false,
            max_bytes: input.len() as u64,
            ..Default::default()
        };
        let (report, retained) = scan_file_with_bytes(file.path(), &options).unwrap();
        assert_eq!(report.size, input.len());
        assert_eq!(retained, input);
        assert_eq!(scan_file(file.path(), &options).unwrap().size, report.size);
        options.max_bytes -= 1;
        assert!(
            scan_file_with_bytes(file.path(), &options)
                .err()
                .expect("oversized file must fail")
                .contains("configured scan limit")
        );
    }
}
