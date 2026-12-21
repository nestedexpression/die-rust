//! Windows CLI compatibility with the pinned 4.1.0 console frontend.
use binaryfacet::{ScanOptions, ScanReport, formats, scan_file, scan_file_with_bytes};
use serde::Serialize;
use serde_json::{Value, json, ser::PrettyFormatter};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

const BRAND: &str = "BinaryFacet";
const HELP: &str = include_str!("compat_help.txt");
const HELP_ALL: &str = include_str!("compat_help_all.txt");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Text,
    Plain,
    Json,
    Xml,
    Csv,
    Tsv,
}

#[derive(Default)]
struct Arguments {
    set: BTreeSet<&'static str>,
    values: BTreeMap<&'static str, String>,
    files: Vec<PathBuf>,
}

impl Arguments {
    fn has(&self, key: &str) -> bool {
        self.set.contains(key)
    }
    fn value(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }
}

const FLAGS: &[(&str, &[&str])] = &[
    ("help", &["?", "h", "help"]),
    ("help-all", &["help-all"]),
    ("version", &["v", "version"]),
    ("recursivescan", &["r", "recursivescan"]),
    ("deepscan", &["d", "deepscan"]),
    ("heuristicscan", &["u", "heuristicscan"]),
    ("verbose", &["b", "verbose"]),
    ("aggressivecscan", &["g", "aggressivecscan"]),
    ("alltypes", &["a", "alltypes"]),
    ("profiling", &["profiling"]),
    ("messages", &["M", "messages"]),
    ("hideunknown", &["U", "hideunknown"]),
    ("entropy", &["e", "entropy"]),
    ("info", &["i", "info"]),
    ("xml", &["x", "xml"]),
    ("json", &["j", "json"]),
    ("csv", &["c", "csv"]),
    ("tsv", &["t", "tsv"]),
    ("plaintext", &["p", "plaintext"]),
    ("showdatabase", &["showdatabase"]),
    ("overlayscan", &["O", "overlayscan"]),
    ("resourcesscan", &["R", "resourcesscan"]),
    ("archivesscan", &["A", "archivesscan"]),
    ("firstwrapperonly", &["W", "firstwrapperonly"]),
    ("showstructs", &["w", "showstructs"]),
    ("nocolor", &["nocolor"]),
    ("update", &["update"]),
    ("checkupdate", &["checkupdate"]),
];
const VALUES: &[(&str, &[&str])] = &[
    ("struct", &["S", "struct"]),
    ("format", &["format"]),
    ("database", &["D", "database"]),
    ("customdatabase", &["C", "customdatabase"]),
    ("filetype", &["F", "filetype"]),
    ("includetags", &["includetags", "include-tags"]),
    ("excludetags", &["excludetags", "exclude-tags"]),
    ("test", &["test"]),
    ("createtest", &["createtest"]),
    ("createtar", &["createtar"]),
    ("extradatabase", &["E", "extradatabase"]),
];

fn lookup(name: &str) -> Option<(&'static str, bool)> {
    FLAGS
        .iter()
        .find(|(_, aliases)| aliases.contains(&name))
        .map(|(key, _)| (*key, false))
        .or_else(|| {
            VALUES
                .iter()
                .find(|(_, aliases)| aliases.contains(&name))
                .map(|(key, _)| (*key, true))
        })
}

fn parse<I>(argv: I) -> Result<Arguments, String>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let mut args = Arguments::default();
    let mut stream = argv.into_iter();
    let mut literal = false;
    let mut unknown = Vec::new();
    while let Some(arg) = stream.next() {
        let s = arg.to_string_lossy();
        if literal || !s.starts_with('-') || s == "-" {
            args.files.push(PathBuf::from(arg));
            continue;
        }
        if s == "--" {
            literal = true;
            continue;
        }
        if let Some(long) = s.strip_prefix("--") {
            let (name, inline) = long
                .split_once('=')
                .map_or((long, None), |(n, v)| (n, Some(v)));
            let Some((key, valued)) = lookup(name).filter(|_| name.chars().count() > 1) else {
                unknown.push(name.to_owned());
                continue;
            };
            args.set.insert(key);
            if valued {
                let v = inline
                    .map(str::to_owned)
                    .or_else(|| stream.next().map(|x| x.to_string_lossy().into_owned()))
                    .ok_or_else(|| format!("Missing value after '--{name}'."))?;
                args.values.insert(key, v);
            } else if inline.is_some() {
                return Err(format!("Unexpected value after '--{name}'."));
            }
            continue;
        }
        let short = &s[1..];
        for (off, ch) in short.char_indices() {
            let name = ch.to_string();
            let Some((key, valued)) = lookup(&name) else {
                unknown.push(name);
                continue;
            };
            args.set.insert(key);
            if valued {
                let rest = &short[off + ch.len_utf8()..];
                let v = if rest.is_empty() {
                    stream.next().map(|x| x.to_string_lossy().into_owned())
                } else {
                    Some(rest.strip_prefix('=').unwrap_or(rest).to_owned())
                };
                args.values.insert(
                    key,
                    v.ok_or_else(|| format!("Missing value after '-{ch}'."))?,
                );
                break;
            }
        }
    }
    match unknown.as_slice() {
        [] => Ok(args),
        [name] => Err(format!("Unknown option '{name}'.")),
        names => Err(format!("Unknown options: {}.", names.join(", "))),
    }
}

fn layout(args: &Arguments) -> Result<Layout, &'static str> {
    let mut choices = Vec::new();
    for (flag, mode) in [
        ("json", Layout::Json),
        ("xml", Layout::Xml),
        ("csv", Layout::Csv),
        ("tsv", Layout::Tsv),
        ("plaintext", Layout::Plain),
    ] {
        if args.has(flag) {
            choices.push(mode);
        }
    }
    if let Some(v) = args.value("format") {
        choices.push(match v {
            "text" => Layout::Text,
            "json" => Layout::Json,
            "xml" => Layout::Xml,
            "csv" => Layout::Csv,
            "tsv" => Layout::Tsv,
            _ => return Err("Error: --format requires text (default), json, xml, csv, or tsv\n"),
        });
    }
    match choices.as_slice() {
        [] => Ok(Layout::Text),
        [one] => Ok(*one),
        _ => Err("Error: select only one result format\n"),
    }
}

fn crlf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\n', "\r\n")
}

fn json_text<T: Serialize>(v: &T) -> io::Result<String> {
    let mut bytes = Vec::new();
    let mut serializer =
        serde_json::Serializer::with_formatter(&mut bytes, PrettyFormatter::with_indent(b"    "));
    v.serialize(&mut serializer)?;
    String::from_utf8(bytes).map_err(|e| io::Error::other(e.to_string()))
}

#[derive(Clone, Debug, Serialize)]
struct Detection {
    info: String,
    name: String,
    string: String,
    #[serde(rename = "type")]
    kind: String,
    version: String,
}

fn detection(kind: &str, name: &str, version: &str, info: &str) -> Detection {
    let mut letters = kind.trim_start_matches('~').chars();
    let prefix = letters
        .next()
        .map(|c| format!("{}{}", c.to_uppercase(), letters.as_str()))
        .unwrap_or_default();
    let mut label = if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}: {name}")
    };
    if kind.starts_with('~') {
        label.insert_str(0, "(Heur) ");
    }
    if !version.is_empty() {
        label.push_str(&format!(" ({version})"));
    }
    if !info.is_empty() {
        label.push_str(&format!(" [{info}]"));
    }
    Detection {
        info: info.into(),
        name: name.into(),
        string: label,
        kind: kind.into(),
        version: version.into(),
    }
}

#[derive(Serialize)]
struct Detects<T> {
    detects: Vec<T>,
}

#[derive(Serialize)]
struct Node {
    filetype: String,
    info: String,
    offset: String,
    parentfilepart: &'static str,
    size: String,
    values: Vec<Item>,
    #[serde(skip)]
    title: String,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Item {
    Detection(Detection),
    Node(Node),
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn children(node: &Node, depth: usize, mode: Layout, out: &mut String) {
    use std::fmt::Write as _;
    let indent = "    ".repeat(depth);
    if mode == Layout::Xml {
        writeln!(out,"{indent}<{} parentfilepart=\"{}\" filetype=\"{}\" info=\"{}\" offset=\"{}\" size=\"{}\">",
            node.title, node.parentfilepart, xml(&node.filetype), xml(&node.info), node.offset,node.size).unwrap();
    } else if matches!(mode, Layout::Text | Layout::Plain) {
        writeln!(out, "{indent}{}", node.title).unwrap();
    }
    for value in &node.values {
        match value {
            Item::Node(child) => children(child, depth + 1, mode, out),
            Item::Detection(v) => {
                match mode {
                    Layout::Text | Layout::Plain => writeln!(out,"{indent}    {}",v.string).unwrap(),
                    Layout::Xml => writeln!(out,"{indent}    <detect type=\"{}\" name=\"{}\" version=\"{}\" info=\"{}\">{}</detect>",
                        xml(&v.kind),xml(&v.name),xml(&v.version),xml(&v.info),xml(&v.string)).unwrap(),
                    Layout::Csv | Layout::Tsv => {
                        let sep=if mode==Layout::Csv {';'} else {'\t'};
                        writeln!(out,"{}{sep}{}{sep}{}{sep}{}{sep}{}",v.kind,v.name,v.version,v.info,v.string).unwrap();
                    }
                    Layout::Json => {}
                }
            }
        }
    }
    if mode == Layout::Xml {
        writeln!(out, "{indent}</{}>", node.title).unwrap();
    }
}

fn node(label: &str, size: usize, values: Vec<Detection>, hide: bool) -> Node {
    let mut values: Vec<_> = values.into_iter().map(Item::Detection).collect();
    if values.is_empty() && !hide {
        values.push(Item::Detection(detection("Unknown", "Unknown", "", "")));
    }
    Node {
        filetype: label.into(),
        info: String::new(),
        offset: "0".into(),
        parentfilepart: "Header",
        size: size.to_string(),
        values,
        title: label.into(),
    }
}

fn format_forest(nodes: Vec<Node>, mode: Layout) -> io::Result<String> {
    if mode == Layout::Json {
        let detects = nodes
            .into_iter()
            .map(|n| {
                if n.values.is_empty() {
                    Item::Detection(Detection {
                        string: n.title,
                        ..detection("", "", "", "")
                    })
                } else {
                    Item::Node(n)
                }
            })
            .collect();
        return Ok(format!("{}\n\n\n", json_text(&Detects { detects })?));
    }
    let mut out = String::new();
    if mode == Layout::Xml {
        use std::fmt::Write as _;
        out.push_str("\n<Result>\n");
        for node in &nodes {
            if node.values.is_empty() {
                writeln!(
                    out,
                    "    <detect type=\"\" name=\"\" version=\"\" info=\"\">{}</detect>",
                    xml(&node.title)
                )
                .unwrap();
            } else {
                children(node, 1, mode, &mut out);
            }
        }
        out.push_str("</Result>\n\n");
    } else {
        for node in &nodes {
            children(node, 0, mode, &mut out);
        }
        if matches!(mode, Layout::Plain | Layout::Csv | Layout::Tsv) {
            out.push_str("\n\n");
        } else {
            out.push('\n');
        }
    }
    Ok(out)
}

#[cfg(test)]
fn format_scan(
    label: &str,
    size: usize,
    values: Vec<Detection>,
    mode: Layout,
    hide: bool,
) -> io::Result<String> {
    format_forest(vec![node(label, size, values, hide)], mode)
}

fn hex_size(x: usize) -> String {
    let digits = format!("{x:x}");
    let width = digits.len().div_ceil(2).saturating_mul(2).max(4);
    format!("0x{x:0width$x}")
}

fn presentation(r: &ScanReport, hide: bool, children: &[binaryfacet::ScanChild]) -> Node {
    let values = r
        .signatures
        .iter()
        .map(|s| detection(&s.kind, &s.name, &s.version, &s.options))
        .collect();
    let mut n = node(&r.format.raw_label(), r.size, values, hide);
    for child in children {
        let mut tree = presentation(&child.report, hide, &child.report.children);
        tree.parentfilepart = child.part;
        tree.offset = child.offset.to_string();
        let method = if child.method.is_empty() {
            String::new()
        } else {
            format!(" [{}]", child.method)
        };
        let name = if child.name.is_empty() {
            String::new()
        } else {
            format!(" (\"{}\")", child.name)
        };
        tree.title = format!(
            "{}{}: {}{} [Offset = {}, Size = {}]",
            child.part,
            method,
            tree.filetype,
            name,
            hex_size(child.offset),
            hex_size(child.report.size)
        );
        if !tree.values.is_empty() {
            n.values.push(Item::Node(tree));
        }
    }
    n
}
fn scan_report(
    r: &ScanReport,
    data: &[u8],
    mode: Layout,
    args: &Arguments,
    options: &ScanOptions,
) -> io::Result<String> {
    let mut reports = Vec::new();
    let hide = args.has("hideunknown");
    if args.has("alltypes") {
        let mut opts = options.clone();
        opts.nested = true;
        for report in binaryfacet::alternate_reports(r, data, &opts) {
            reports.push(presentation(&report, hide, &report.children));
        }
    }
    let members = binaryfacet::member_reports(r, data, options);
    reports.push(presentation(r, hide, &members));
    format_forest(reports, mode)
}

fn struct_items<'a>(
    name: &str,
    map: &'a serde_json::Map<String, Value>,
) -> Vec<(&'a String, &'a Value)> {
    let basic: &[&str] = &[
        "File name",
        "Size",
        "File type",
        "String",
        "Extension",
        "Endianness",
        "Version",
        "Info",
        "MIME",
    ];
    let executable: &[&str] = &[
        "File name",
        "Size",
        "File type",
        "String",
        "Extension",
        "Version",
        "Info",
        "MIME",
        "Operation system",
        "Architecture",
        "Mode",
        "Type",
        "Endianness",
    ];
    let order = if map.contains_key("Architecture") {
        executable
    } else {
        basic
    };
    let mut items: Vec<_> = map.iter().collect();
    if name == "Info" {
        items.sort_by_key(|(key, _)| {
            order
                .iter()
                .position(|v| key.as_str() == *v)
                .unwrap_or(order.len())
        });
    }
    items
}

fn formatted_struct(name: &str, data: Value, mode: Layout) -> io::Result<String> {
    let result = if name.is_empty() {
        Value::String(String::new())
    } else {
        json!({name: data})
    };
    if mode == Layout::Json {
        return Ok(format!("{}\n\n", json_text(&json!({"data": result}))?));
    }
    fn scalar(v: &Value) -> String {
        v.as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| v.to_string())
    }
    let mut out = String::new();
    use std::fmt::Write as _;
    if mode == Layout::Xml {
        if name.is_empty() {
            return Ok("\n<data/>\n".into());
        }
        out.push_str("\n<data>\n");
        if let Some(map) = data.as_object() {
            writeln!(out, "    <record name=\"{}\">", xml(name)).unwrap();
            for (key, value) in struct_items(name, map) {
                writeln!(
                    out,
                    "        <record name=\"{}\" value=\"{}\"/>",
                    xml(key),
                    xml(&scalar(value))
                )
                .unwrap();
            }
            out.push_str("    </record>\n");
        } else {
            writeln!(
                out,
                "    <record name=\"{}\" value=\"{}\"/>",
                xml(name),
                xml(&scalar(&data))
            )
            .unwrap();
        }
        out.push_str("</data>\n");
        return Ok(out);
    }
    if matches!(mode, Layout::Csv | Layout::Tsv) {
        let sep = if mode == Layout::Csv { ';' } else { '\t' };
        if !name.is_empty() {
            if let Some(map) = data.as_object() {
                writeln!(out, "{name}{sep}").unwrap();
                for (key, value) in struct_items(name, map) {
                    writeln!(out, "{key}{sep}{}", scalar(value)).unwrap();
                }
            } else {
                writeln!(out, "{name}{sep}{}", scalar(&data)).unwrap();
            }
        }
        out.push('\n');
        return Ok(out);
    }
    if !name.is_empty() {
        if let Some(map) = data.as_object() {
            writeln!(out, "{name}: ").unwrap();
            for (key, value) in struct_items(name, map) {
                writeln!(out, "    {key}: {}", scalar(value)).unwrap();
            }
        } else {
            writeln!(out, "{name}: {}", scalar(&data)).unwrap();
        }
    }
    out.push('\n');
    Ok(out)
}

fn analyze_struct(path: &Path, spec: &str, mode: Layout) -> io::Result<String> {
    let (name, sub) = spec
        .split_once('#')
        .map_or((spec, None), |(name, sub)| (name, Some(sub)));
    let input = AnalysisInput::open(path)?;
    if name.eq_ignore_ascii_case("hash") {
        // Field selection is case-insensitive, but preserve canonical names.
        let data = input.full()?;
        return formatted_struct(
            "Hash",
            binaryfacet::analysis::native_hash_values(&data, sub),
            mode,
        );
    }
    let (name, value) = match name.to_ascii_lowercase().as_str() {
        "info" => {
            let input = input.for_info()?;
            let info = formats::inspect_path(&input.bytes, path);
            let mut fields = formats::native_info(&input.bytes, path, &info);
            if input.bytes.len() != input.len {
                fields.insert("Size".into(), input.len.to_string());
            }
            ("Info", json!(fields))
        }
        "entropy" => {
            let bits = binaryfacet::analysis::entropy_with_tail(&[], input.file, input.len)?;
            ("Entropy", json!(binaryfacet::analysis::qt_number(bits)))
        }
        _ => ("", Value::String(String::new())),
    };
    let value = match sub {
        Some(key) if value.is_object() => value
            .as_object()
            .and_then(|v| v.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)))
            .map(|(k, v)| json!({k:v}))
            .unwrap_or_else(|| Value::String(String::new())),
        _ => value,
    };
    formatted_struct(name, value, mode)
}

// Keep the same open handle throughout. Use a short prefix only when the
// format layer has ruled out every known layout requiring later bytes.
struct AnalysisInput {
    file: fs::File,
    len: usize,
    bytes: Vec<u8>,
}
impl AnalysisInput {
    fn open(path: &Path) -> io::Result<Self> {
        let file = fs::File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::other("expected regular file"));
        }
        if metadata.len() > binaryfacet::DEFAULT_LIMIT {
            return Err(io::Error::other("file exceeds scan limit"));
        }
        Ok(Self {
            file,
            len: metadata.len() as usize,
            bytes: Vec::new(),
        })
    }
    fn read_through(&mut self, end: usize) -> io::Result<()> {
        use std::io::Read;
        let start = self.bytes.len();
        self.bytes
            .try_reserve_exact(end - start)
            .map_err(io::Error::other)?;
        self.bytes.resize(end, 0);
        self.file.read_exact(&mut self.bytes[start..])?;
        Ok(())
    }
    fn full(mut self) -> io::Result<Vec<u8>> {
        self.read_through(self.len)?;
        Ok(self.bytes)
    }
    fn for_info(mut self) -> io::Result<Self> {
        self.read_through(self.len.min(formats::INFO_PREFIX))?;
        if self.bytes.len() != self.len && !formats::flat_info_prefix(&self.bytes) {
            self.read_through(self.len)?;
        }
        Ok(self)
    }
    fn entropy(mut self, path: &Path) -> io::Result<binaryfacet::analysis::NativeEntropy> {
        use binaryfacet::analysis::native_entropy;
        let info = formats::inspect_path(&self.bytes, path);
        let mut result = native_entropy(&self.bytes, &info);
        if self.bytes.len() == self.len {
            return Ok(result);
        }
        if result.complete_single_region(
            &self.bytes,
            &mut self.file,
            self.len - self.bytes.len(),
        )? {
            return Ok(result);
        }
        // A BOM splits the input into distinct regions. Keep the existing
        // byte-exact per-region implementation for that and future layouts.
        let data = self.full()?;
        Ok(native_entropy(&data, &info))
    }
}

fn entropy(path: &Path, mode: Layout) -> io::Result<String> {
    let result = AnalysisInput::open(path)?.for_info()?.entropy(path)?;
    match mode {
        Layout::Json => Ok(format!("{}\n", json_text(&result)?)),
        Layout::Xml => Ok(result.xml()),
        Layout::Csv => Ok(result.csv()),
        Layout::Tsv => Ok(result.tsv()),
        _ => Ok(result.text()),
    }
}

fn help(out: &mut impl Write, all: bool) -> io::Result<()> {
    let exe = std::env::args_os()
        .next()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    write!(
        out,
        "{}",
        crlf(&(if all { HELP_ALL } else { HELP }).replace("{{EXECUTABLE}}", &exe))
    )
}

fn filter_tags(v: Option<&str>) -> Vec<String> {
    v.into_iter()
        .flat_map(|x| x.split(';'))
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect()
}

fn database_table(out: &mut impl Write, options: &ScanOptions, args: &Arguments) -> io::Result<()> {
    const GROUPS: &[(&str, &str)] = &[
        ("Binary", "Binary"),
        ("COM", "COM"),
        ("MSDOS", "MSDOS"),
        ("NE", "NE"),
        ("LE", "LE"),
        ("LX", "LX"),
        ("PE", "PE"),
        ("ELF", "ELF"),
        ("MACH", "Mach-O"),
        ("PDF", "PDF"),
        ("CFBF", "CFBF"),
        ("Image", "Image"),
        ("JPEG", "JPEG"),
        ("PNG", "PNG"),
        ("RAR", "RAR"),
        ("ISO9660", "ISO 9660"),
        ("Archive", "Archive"),
        ("ZIP", "ZIP"),
        ("JAR", "JAR"),
        ("APK", "APK"),
        ("DEX", "DEX"),
        ("NPM", "NPM"),
        ("MACHOFAT", "Mach-O FAT"),
        ("Amiga", "Amiga Hunk"),
        ("GEMDOS", "GEMDOS"),
        ("FAT", "FAT"),
        ("MSA", "MSA"),
        ("DOS16M", "DOS/16M"),
        ("DOS4G", "DOS/4G"),
    ];
    let explicit = args
        .value("database")
        .map(str::to_owned)
        .unwrap_or_else(|| "$data/db".into());
    let custom = args.value("customdatabase").unwrap_or("$data/db_custom");
    write!(
        out,
        "Main database: {explicit}\r\nCustom database: {custom}\r\n"
    )?;
    for (dir, label) in GROUPS {
        let n = fs::read_dir(options.db_dir.join(dir))
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter(|v| {
                v.path()
                    .extension()
                    .is_some_and(|x| x.eq_ignore_ascii_case("sg"))
            })
            .count();
        if n > 0 {
            write!(out, "\t{label}: {n}\r\n")?;
        }
    }
    Ok(())
}

// Keep the formatter and scan errors identical across serial and parallel
// calls. Workers do not write to stdout or stderr; the caller commits in order.
struct FileOutput {
    report: io::Result<String>,
    warnings: Vec<String>,
}
fn inspect_file(
    file: &Path,
    mode: Layout,
    args: &Arguments,
    options: &ScanOptions,
    struct_spec: Option<&str>,
) -> io::Result<FileOutput> {
    let mut warnings = Vec::new();
    let report = if args.has("entropy") {
        entropy(file, mode)
    } else if let Some(spec) = struct_spec {
        analyze_struct(file, spec, mode)
    } else {
        let needs_members = [
            "archivesscan",
            "overlayscan",
            "resourcesscan",
            "alltypes",
            "deepscan",
        ]
        .into_iter()
        .any(|flag| args.has(flag));
        let scan = if needs_members {
            scan_file_with_bytes(file, options)
        } else {
            scan_file(file, options).map(|report| (report, Vec::new()))
        };
        match scan {
            Ok((r, bytes)) => {
                if args.has("messages") {
                    warnings.clone_from(&r.warnings);
                }
                scan_report(&r, &bytes, mode, args, options)
            }
            Err(e) => Err(io::Error::other(e)),
        }
    };
    Ok(FileOutput { report, warnings })
}

fn ordered_window(
    files: &[PathBuf],
    work: impl Fn(&Path) -> io::Result<FileOutput> + Sync,
) -> Vec<io::Result<FileOutput>> {
    std::thread::scope(|scope| {
        let work = &work;
        let mut jobs = Vec::with_capacity(files.len());
        for file in files.iter().skip(1) {
            let job = std::thread::Builder::new()
                .name("batch-scan".into())
                .stack_size(8 * 1024 * 1024)
                .spawn_scoped(scope, move || work(file));
            jobs.push((file, job));
        }
        let mut results = Vec::with_capacity(files.len());
        results.push(work(&files[0]));
        for (file, job) in jobs {
            let result = match job {
                Ok(thread) => thread
                    .join()
                    .unwrap_or_else(|_| Err(io::Error::other("scan worker stopped"))),
                // A failed worker creation doesn't drop a file from the batch.
                Err(_) => work(file),
            };
            results.push(result);
        }
        results
    })
}

pub fn run() -> io::Result<u8> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let stderr = io::stderr();
    let mut err = stderr.lock();
    let args = match parse(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            write!(err, "{BRAND}: {e}\r\n")?;
            return Ok(1);
        }
    };
    if args.has("help") || args.has("help-all") {
        help(&mut out, args.has("help-all"))?;
        return Ok(0);
    }
    if args.has("version") {
        write!(out, "{BRAND} 4.1.0\r\n")?;
        return Ok(0);
    }
    if args.has("extradatabase") {
        let spelling = if std::env::args_os().skip(1).any(|a| {
            let a = a.to_string_lossy();
            a == "--extradatabase" || a.starts_with("--extradatabase=")
        }) {
            "--extradatabase"
        } else {
            "-E"
        };
        write!(
            err,
            "{spelling} was removed: binaryfacet-cli uses only the main (-D) and custom (-C) databases\r\n"
        )?;
        return Ok(4);
    }
    if args.has("checkupdate") || args.has("update") {
        let check = args.has("checkupdate");
        if check && args.has("update") {
            write!(err, "--checkupdate and --update are mutually exclusive\r\n")?;
            return Ok(4);
        }
        if !args.files.is_empty()
            || [
                "test",
                "createtest",
                "createtar",
                "customdatabase",
                "showdatabase",
                "showstructs",
                "entropy",
                "info",
                "struct",
            ]
            .iter()
            .any(|key| args.has(key))
        {
            write!(
                err,
                "--checkupdate and --update take no target and no other mode\r\n"
            )?;
            return Ok(4);
        }
        let opts = binaryfacet::updater::Config {
            database: args
                .value("database")
                .map(PathBuf::from)
                .unwrap_or_else(|| ScanOptions::default().db_dir),
            source: std::env::var("BINARYFACET_UPDATE_URL").ok(),
        };
        let o = binaryfacet::updater::run(&opts, check, None);
        if args.has("json") || args.value("format") == Some("json") {
            write!(out, "{}\r\n", crlf(&json_text(&o.json(check))?))?;
        } else {
            let (stdout, stderr) = binaryfacet::updater::text(&o, None, false);
            write!(out, "{}", crlf(&stdout))?;
            write!(err, "{}", crlf(&stderr))?;
        }
        return Ok(o.code);
    }
    let mode = match layout(&args) {
        Ok(v) => v,
        Err(e) => {
            write!(out, "{}", crlf(e))?;
            return Ok(4);
        }
    };
    let mut options = ScanOptions {
        yara: false,
        analysis: false,
        ..ScanOptions::default()
    };
    if let Some(path) = args.value("database") {
        options.db_dir = PathBuf::from(path);
    }
    if let Some(path) = args.value("customdatabase") {
        options.custom_db = Some(PathBuf::from(path));
    }
    options.signature_options.verbose = args.has("verbose");
    options.force_file_type = args.value("filetype").map(str::to_owned);
    options.signature_options.first_wrapper = args.has("firstwrapperonly");
    options.signature_options.recursive = args.has("recursivescan");
    options.signature_options.archives = args.has("archivesscan");
    options.signature_options.resources = args.has("resourcesscan");
    options.signature_options.overlay = args.has("overlayscan");
    options.signature_options.deep = args.has("deepscan");
    options.signature_options.heuristic = args.has("heuristicscan");
    options.signature_options.aggressive = args.has("aggressivecscan");
    options.signature_options.include_tags = filter_tags(args.value("includetags"));
    options.signature_options.exclude_tags = filter_tags(args.value("excludetags"));

    if args.has("showstructs") {
        write!(
            out,
            "Structures:\r\n\tInfo\r\n\tHash\r\n\tEntropy\r\n\tCheck format\r\n"
        )?;
        return Ok(0);
    }
    if let Some(output) = args.value("createtar") {
        let result = super::compat_db::open(&options.db_dir)
            .and_then(|db| super::compat_db::create(db.path(), Path::new(output)));
        return if result.is_ok() {
            write!(out, "Successfully created TAR database: {output}\r\n")?;
            Ok(0)
        } else {
            let from = args
                .value("database")
                .map(str::to_owned)
                .unwrap_or_else(|| options.db_dir.display().to_string());
            write!(
                err,
                "Failed to create TAR database from '{from}' to '{output}'\r\n"
            )?;
            Ok(3)
        };
    }
    if args.has("createtest") && args.files.len() < 2 {
        write!(
            out,
            "Error: --addtest requires <filename> <detect_string> <directory>\r\n"
        )?;
        return Ok(4);
    }
    if let Some(file) = args.value("createtest") {
        write!(
            out,
            "Adding test for file '{file}' with detect string '{}' in directory '{}'\r\n",
            args.files[0].display(),
            args.files[1].display()
        )?;
        return Ok(0);
    }
    if args.has("test") {
        if !options.db_dir.is_dir() {
            write!(
                out,
                "Cannot load database: {}\r\n",
                args.value("database").unwrap_or("$data/db")
            )?;
            return Ok(3);
        }
        // The pinned console command reports no output and performs no scan in this mode.
        return Ok(0);
    }
    for feature in ["test", "createtest"] {
        if args.has(feature) {
            write!(
                err,
                "{BRAND}: --{feature} is not implemented in the Rust port.\r\n"
            )?;
            return Ok(4);
        }
    }
    if args.files.is_empty() && !args.has("showdatabase") {
        help(&mut out, args.has("help-all"))?;
        return Ok(0);
    }
    let struct_spec = args
        .value("struct")
        .or_else(|| args.has("info").then_some("Info"));
    let _database;
    let _custom;
    if args.has("showdatabase") || (struct_spec.is_none() && !args.has("entropy")) {
        _database = match super::compat_db::open(&options.db_dir) {
            Ok(valid) => valid,
            Err(_) => {
                write!(
                    out,
                    "Cannot load database: {}\r\n",
                    args.value("database").unwrap_or("$data/db")
                )?;
                return Ok(3);
            }
        };
        options.db_dir = _database.path().to_owned();
        _custom = options
            .custom_db
            .as_deref()
            .and_then(|path| super::compat_db::open(path).ok());
        options.custom_db = _custom.as_ref().map(|valid| valid.path().to_owned());
        if args.has("showdatabase") {
            database_table(&mut out, &options, &args)?;
            return Ok(0);
        }
    }
    let mut files = Vec::new();
    let mut code = 0;
    for path in &args.files {
        if !path.exists() {
            write!(out, "Cannot find: {}\r\n", path.display())?;
            code = 1;
            continue;
        }
        if let Err(e) = crate::walk(path, args.has("recursivescan"), &mut files, 0) {
            write!(err, "{BRAND}: {e}\r\n")?;
            code = 1;
        }
    }
    let show_path = files.len() > 1;
    let work = |file: &Path| inspect_file(file, mode, &args, &options, struct_spec);
    let mut emit = |file: &Path, result: io::Result<FileOutput>| -> io::Result<()> {
        if show_path {
            write!(out, "{}:\r\n", std::path::absolute(file)?.display())?;
        }
        let FileOutput { report, warnings } = result?;
        for warning in warnings {
            write!(err, "{}\r\n", crlf(&warning))?;
        }
        match report {
            Ok(report) => write!(out, "{}", crlf(&report))?,
            Err(e) => {
                write!(err, "{BRAND}: {e}\r\n")?;
                code = 1;
            }
        }
        Ok(())
    };
    // Small independent files can scan in parallel. Big inputs and recursive
    // member scans stay serial to avoid multiplying their expansion budget.
    let lightweight = struct_spec.is_none()
        && ![
            "entropy",
            "archivesscan",
            "overlayscan",
            "resourcesscan",
            "alltypes",
            "deepscan",
        ]
        .into_iter()
        .any(|flag| args.has(flag));
    let width = if lightweight && files.len() > 1 {
        std::thread::available_parallelism().map_or(1, |n| n.get().min(3))
    } else {
        1
    };
    let can_overlap =
        |file: &Path| fs::metadata(file).is_ok_and(|m| m.is_file() && m.len() <= 8 * 1024 * 1024);
    let mut start = 0;
    while start < files.len() {
        let end = if width > 1 {
            (start..(start + width).min(files.len()))
                .take_while(|&i| can_overlap(&files[i]))
                .last()
                .map_or(start + 1, |i| i + 1)
        } else {
            start + 1
        };
        let window = &files[start..end];
        if window.len() == 1 {
            emit(&window[0], work(&window[0]))?;
        } else {
            for (file, result) in window.iter().zip(ordered_window(window, work)) {
                emit(file, result)?;
            }
        }
        start = end;
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn workers_return_outputs_and_warnings_in_input_order() {
        let inputs = [
            PathBuf::from("first"),
            PathBuf::from("second"),
            PathBuf::from("third"),
        ];
        let results = ordered_window(&inputs, |path| {
            let name = path.to_str().unwrap();
            if name == "first" {
                std::thread::sleep(std::time::Duration::from_millis(12));
            }
            Ok(FileOutput {
                report: Ok(name.to_owned()),
                warnings: vec![name.to_owned()],
            })
        });
        for (file, result) in inputs.iter().zip(results) {
            let data = result.unwrap();
            assert_eq!(data.report.unwrap(), file.to_str().unwrap());
            assert_eq!(data.warnings, vec![file.to_str().unwrap()]);
        }
    }

    #[test]
    fn original_console_text_and_structures() {
        let values = vec![detection("format", "Plain text", "", "LF")];
        assert_eq!(
            format_scan("Binary", 3, values.clone(), Layout::Text, false).unwrap(),
            "Binary\n    Format: Plain text [LF]\n\n"
        );
        assert_eq!(
            format_scan("Binary", 3, values, Layout::Csv, false).unwrap(),
            "format;Plain text;;LF;Format: Plain text [LF]\n\n\n"
        );
        let s = format_scan("ZIP", 4, vec![], Layout::Json, true).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&s).unwrap(),
            json!({"detects":[{"info":"","name":"","string":"ZIP","type":"","version":""}]})
        );
        assert!(s.ends_with("\n\n\n"));
    }

    #[test]
    fn accepts_qt_flags_and_rejects_conflicting_layouts() {
        let a = parse(
            ["-jU", "--database=db", "--", "-not-an-option"]
                .into_iter()
                .map(Into::into),
        )
        .unwrap();
        assert!(a.has("json") && a.has("hideunknown"));
        assert_eq!(a.value("database"), Some("db"));
        assert_eq!(a.files, vec![PathBuf::from("-not-an-option")]);
        let a = parse(
            ["-j", "--format", "text", "data"]
                .into_iter()
                .map(Into::into),
        )
        .unwrap();
        assert!(layout(&a).is_err());
    }
}
