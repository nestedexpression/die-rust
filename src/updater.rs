//! Native port of the main database check and staged replacement. The caller
//! must explicitly request a network check or install. No signature is run here.
use reqwest::{Url, blocking::Client};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Cursor, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zip::{CompressionMethod, ZipArchive};

pub const DEFAULT_URL: &str =
    "https://github.com/horsicq/Detect-It-Easy/releases/tag/current-database";
const STAMP: &str = "die-update.ini";
const MAX_ARCHIVE: u64 = 256 * 1024 * 1024;
const MAX_MEMBER: u64 = 64 * 1024 * 1024;
const MAX_TOTAL: u64 = 1024 * 1024 * 1024;
const MAX_MEMBERS: usize = 200_000;
const GROUPS: &[&str] = &[
    "Binary",
    "COM",
    "Archive",
    "ZIP",
    "JAR",
    "APK",
    "IPA",
    "NPM",
    "MACHOFAT",
    "DEX",
    "MSDOS",
    "LE",
    "LX",
    "NE",
    "PE",
    "PE/DOTNET",
    "ELF",
    "MACH",
    "DOS16M",
    "DOS4G",
    "Amiga",
    "AtariST",
    "JavaClass",
    "PYC",
    "PDF",
    "CFBF",
    "Image",
    "JPEG",
    "PNG",
    "RAR",
    "ISO9660",
    "FAT",
    "MSA",
    "GEMDOS",
];

#[derive(Clone, Debug)]
pub struct Config {
    pub database: PathBuf,
    pub source: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub code: u8,
    pub message: String,
    pub available: bool,
    pub installed: bool,
    pub database: PathBuf,
    pub source: String,
    pub release: Option<String>,
    pub release_name: Option<String>,
    pub archive: Option<String>,
    pub archive_name: Option<String>,
    pub archive_size: Option<u64>,
    pub archive_time: Option<String>,
    pub remote_md5: Option<String>,
    pub installed_md5: Option<String>,
    pub installed_at: Option<String>,
    pub signatures: usize,
    pub has_database: bool,
}
impl Outcome {
    pub fn status(&self) -> &'static str {
        [
            "ok",
            "update-available",
            "network-error",
            "database-error",
            "invalid-argument",
            "verification-failed",
            "cancelled",
            "busy",
        ]
        .get(self.code as usize)
        .copied()
        .unwrap_or("unknown")
    }
    pub fn json(&self, check: bool) -> Value {
        let path = (!self.database.as_os_str().is_empty()).then(|| display_path(&self.database));
        let source = (!self.source.is_empty()).then_some(self.source.as_str());
        json!({"operation":if check{"check"}else{"update"},"status":self.status(),"updateAvailable":self.available,
            "installed":self.installed,"userFolder":false,"database":path,"source":source,
            "release":self.release,"archive":self.archive,"archiveSize":self.archive_size.map(|x|x.to_string()),
            "archiveTime":self.archive_time,"remoteMd5":self.remote_md5,"installedMd5":self.installed_md5,
            "installedAt":self.installed_at,"signatures":self.signatures,"message":self.message})
    }
}
#[derive(Debug)]
struct Failure(u8, String);
type Result<T> = std::result::Result<T, Failure>;
fn fail(code: u8, msg: impl Into<String>) -> Failure {
    Failure(code, msg.into())
}
fn io_error(code: u8, what: &str) -> impl FnOnce(io::Error) -> Failure + '_ {
    move |e| fail(code, format!("{what}: {e}"))
}
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}
fn display_path(p: &Path) -> String {
    let v = p.to_string_lossy();
    if let Some(rest) = v.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else {
        v.strip_prefix(r"\\?\").unwrap_or(&v).to_owned()
    }
}
fn cancelled(flag: Option<&AtomicBool>) -> Result<()> {
    if flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
        Err(fail(6, "Cancelled"))
    } else {
        Ok(())
    }
}
fn is_redirect(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        m.file_type().is_symlink()
    }
}
fn path_key(path: &Path) -> String {
    let v = display_path(path).replace('\\', "/");
    if cfg!(windows) { v.to_lowercase() } else { v }
}
fn contains(parent: &Path, nested: &Path) -> bool {
    let parent = path_key(parent);
    let nested = path_key(nested);
    nested == parent || nested.starts_with(&format!("{}/", parent.trim_end_matches('/')))
}
fn validate_target(path: &Path) -> Result<PathBuf> {
    let path = std::path::absolute(path).map_err(io_error(4, "Cannot resolve database folder"))?;
    let Some(name) = path.file_name() else {
        return Err(fail(4, "Refusing to replace the root of a drive"));
    };
    if ["db_extra", "db_custom"]
        .iter()
        .any(|key| name.eq_ignore_ascii_case(key))
    {
        return Err(fail(
            4,
            format!(
                "Refusing to replace {}: only the main database can be updated",
                display_path(&path)
            ),
        ));
    }
    let protected = [
        std::env::current_dir().ok(),
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_owned)),
        std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from),
    ];
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .and_then(|p| p.canonicalize().ok());
    if let Some(home) = home
        && path_key(&path) == path_key(&home)
    {
        return Err(fail(4, "Refusing to replace the home folder"));
    }
    for p in protected.into_iter().take(2).flatten() {
        let p = p.canonicalize().unwrap_or(p);
        if contains(&path, &p) {
            return Err(fail(
                4,
                format!(
                    "Refusing to replace {}: it contains the application or current folder",
                    display_path(&path)
                ),
            ));
        }
    }
    for p in path.ancestors() {
        match fs::symlink_metadata(p) {
            Ok(m) if is_redirect(&m) || !m.is_dir() => {
                return Err(fail(
                    4,
                    format!(
                        "Refusing redirected or non-directory target {}",
                        display_path(p)
                    ),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(io_error(4, "Cannot inspect database path")(e));
            }
        }
    }
    if path.exists() {
        let mut entries =
            fs::read_dir(&path).map_err(io_error(4, "Cannot inspect database directory"))?;
        let mut saw = false;
        let mut recognized = false;
        for entry in &mut entries {
            let e = entry.map_err(io_error(4, "Cannot inspect database entry"))?;
            saw = true;
            let name = e.file_name();
            let name = name.to_string_lossy();
            let ty = e
                .file_type()
                .map_err(io_error(4, "Cannot inspect database entry type"))?;
            if !ty.is_symlink()
                && ((ty.is_dir() && GROUPS.contains(&name.as_ref()))
                    || (ty.is_file()
                        && (name == STAMP || name == "_init" || name.ends_with(".sg"))))
            {
                recognized = true;
            }
        }
        if saw && !recognized {
            return Err(fail(
                4,
                format!(
                    "Refusing to replace {}: it does not look like a signature database",
                    display_path(&path)
                ),
            ));
        }
    }
    Ok(path)
}

fn md5_word(bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?.split_whitespace().next()?;
    (s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_lowercase())
}

fn visible_url(url: &Url) -> String {
    let mut address = url.clone();
    let _ = address.set_username("");
    let _ = address.set_password(None);
    clean(address.as_str())
}
fn allowed(url: &Url, allow_http: bool) -> bool {
    let local = url
        .host_str()
        .is_some_and(|v| matches!(v, "127.0.0.1" | "localhost" | "[::1]" | "::1"));
    (url.scheme() == "https" || (allow_http && url.scheme() == "http" && local))
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
}
struct Transport {
    client: Client,
    allow_http: bool,
}
struct Reply {
    status: u16,
    data: Vec<u8>,
}
impl Transport {
    fn new(allow_http: bool) -> Result<Self> {
        let mut builder = Client::builder()
            .user_agent("BinaryFacet/4.1")
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none());
        if allow_http {
            builder = builder.no_proxy();
        }
        let client = builder
            .build()
            .map_err(|_| fail(2, "Cannot initialize HTTPS client"))?;
        Ok(Self { client, allow_http })
    }
    fn fetch(&self, url: &Url, max: u64, flag: Option<&AtomicBool>) -> Result<Reply> {
        let mut url = url.clone();
        for _ in 0..=7 {
            cancelled(flag)?;
            if !allowed(&url, self.allow_http) {
                return Err(fail(
                    4,
                    format!("Not a permitted HTTPS address: {}", visible_url(&url)),
                ));
            }
            let mut response = self
                .client
                .get(url.clone())
                .send()
                .map_err(|_| fail(2, "Cannot reach the update server"))?;
            let status = response.status();
            if status.is_redirection() {
                let next = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|x| x.to_str().ok())
                    .ok_or_else(|| fail(2, "Invalid download redirect"))?;
                let joined = url
                    .join(next)
                    .map_err(|_| fail(2, "Invalid download redirect"))?;
                if url.scheme() == "https" && joined.scheme() != "https" {
                    return Err(fail(2, "Refusing an insecure download redirect"));
                }
                url = joined;
                continue;
            }
            if !status.is_success() {
                return Ok(Reply {
                    status: status.as_u16(),
                    data: Vec::new(),
                });
            }
            if response.content_length().is_some_and(|n| n > max) {
                return Err(fail(5, "The archive exceeds the permitted size"));
            }
            let mut block = [0u8; 65536];
            let mut data = Vec::new();
            loop {
                cancelled(flag)?;
                let n = response
                    .read(&mut block)
                    .map_err(|_| fail(2, "Cannot read the update download"))?;
                if n == 0 {
                    break;
                }
                if data.len() as u64 + n as u64 > max {
                    return Err(fail(5, "The archive exceeds the permitted size"));
                }
                data.extend_from_slice(&block[..n]);
            }
            return Ok(Reply {
                status: status.as_u16(),
                data,
            });
        }
        Err(fail(2, "Too many download redirects"))
    }
}
fn http_check(r: Reply) -> Result<Vec<u8>> {
    if (200..300).contains(&r.status) {
        Ok(r.data)
    } else {
        Err(fail(
            2,
            format!("The update server returned HTTP {}", r.status),
        ))
    }
}
#[derive(Default)]
struct Remote {
    md5: Option<String>,
    id: Option<String>,
}
fn checksum(
    t: &Transport,
    url: Url,
    listed: bool,
    flag: Option<&AtomicBool>,
) -> Result<Option<String>> {
    let r = t.fetch(&url, 1024 * 1024, flag)?;
    if matches!(r.status, 401 | 403 | 404) {
        return Ok(None);
    }
    let bytes = http_check(r)?;
    let v = md5_word(&bytes);
    if listed && v.is_none() {
        Err(fail(
            5,
            format!("{} does not hold an MD5 checksum", visible_url(&url)),
        ))
    } else {
        Ok(v)
    }
}
fn iso_utc(s: &str) -> Option<(String, i64)> {
    let dt = OffsetDateTime::parse(s, &Rfc3339)
        .ok()?
        .to_offset(time::UtcOffset::UTC)
        .replace_nanosecond(0)
        .ok()?;
    Some((dt.format(&Rfc3339).ok()?, dt.unix_timestamp()))
}
fn query(t: &Transport, url: &Url, o: &mut Outcome, flag: Option<&AtomicBool>) -> Result<Remote> {
    let parts: Vec<_> = url
        .path_segments()
        .into_iter()
        .flatten()
        .filter(|x| !x.is_empty())
        .collect();
    if let [owner, repo, "releases", tail @ ..] = &parts[..] {
        let (tag, asset) = match tail {
            [] | ["latest"] => (None, "db.zip"),
            ["tag", tag] => (Some(*tag), "db.zip"),
            ["download", tag, asset] => (Some(*tag), *asset),
            _ => return Err(fail(4, "Invalid release URL")),
        };
        let latest = tag.unwrap_or("latest");
        let suffix = if tag.is_some() {
            format!("tags/{latest}")
        } else {
            "latest".into()
        };
        let base = if url.host_str() == Some("github.com") {
            "https://api.github.com".to_owned()
        } else {
            format!("{}/api/v3", url.origin().ascii_serialization())
        };
        let endpoint = Url::parse(&format!("{base}/repos/{owner}/{repo}/releases/{suffix}"))
            .map_err(|_| fail(4, "Invalid release URL"))?;
        let reply = t.fetch(&endpoint, 16 * 1024 * 1024, flag)?;
        let metadata = serde_json::from_slice::<Value>(&reply.data).ok();
        o.archive_name = Some(asset.to_owned());
        if let Some(root) = metadata.as_ref()
            && let Some(entries) = root["assets"].as_array()
        {
            o.release = root["tag_name"].as_str().map(clean);
            o.release_name = root["name"].as_str().map(clean);
            let name_digest = format!("{asset}.md5");
            let release = o.release.as_deref().unwrap_or(latest);
            let fallback = |name: &str| {
                format!(
                    "{}/{owner}/{repo}/releases/download/{release}/{name}",
                    url.origin().ascii_serialization()
                )
            };
            let item = entries
                .iter()
                .find(|x| x["name"].as_str() == Some(asset))
                .ok_or_else(|| fail(2, format!("The release {release} has no {asset}")))?;
            o.archive = Some(
                item["browser_download_url"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| fallback(asset)),
            );
            o.archive_size = item["size"].as_u64();
            let time = item["updated_at"].as_str().and_then(iso_utc);
            o.archive_time = time.as_ref().map(|x| x.0.clone());
            let id = Some(format!(
                "{}:{}:{}",
                item["id"].as_u64().unwrap_or(0),
                o.archive_size.map_or(-1, |x| x as i64),
                time.map_or(0, |x| x.1)
            ));
            let md5 = if let Some(digest) = entries
                .iter()
                .find(|x| x["name"].as_str() == Some(name_digest.as_str()))
            {
                let address = digest["browser_download_url"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| fallback(&name_digest));
                checksum(
                    t,
                    Url::parse(&address).map_err(|_| fail(4, "Invalid checksum URL"))?,
                    true,
                    flag,
                )?
            } else {
                None
            };
            return Ok(Remote { md5, id });
        }
        if tag.is_some()
            && (matches!(reply.status, 401 | 403 | 429 | 500..=599 | 200)
                || matches!(tail, ["download", _, _]))
        {
            o.release = tag.map(clean);
            let address = format!(
                "{}/{owner}/{repo}/releases/download/{latest}/{asset}",
                url.origin().ascii_serialization()
            );
            o.archive = Some(address.clone());
            let u = Url::parse(&format!("{address}.md5"))
                .map_err(|_| fail(4, "Invalid checksum URL"))?;
            return Ok(Remote {
                md5: checksum(t, u, false, flag)?,
                id: None,
            });
        }
        return Err(fail(
            2,
            if reply.status == 200 {
                "Cannot read the release".into()
            } else {
                format!("The update server returned HTTP {}", reply.status)
            },
        ));
    }
    o.archive = Some(visible_url(url));
    o.archive_name = Some(parts.last().copied().unwrap_or("db.zip").to_owned());
    let md5 = if url.query().is_some() || url.fragment().is_some() {
        None
    } else {
        let u = Url::parse(&format!("{}.md5", url.as_str()))
            .map_err(|_| fail(4, "Invalid checksum URL"))?;
        checksum(t, u, false, flag)?
    };
    Ok(Remote { md5, id: None })
}

fn valid_part(s: &str) -> bool {
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.ends_with(['.', ' '])
        || s.len() > 255
        || s.chars()
            .any(|c| c.is_control() || matches!(c, '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return false;
    }
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|n| n.chars().count() == 1 && "123456789¹²³".contains(n))
}
fn extraction(input: &[u8], stage: &Path, flag: Option<&AtomicBool>) -> Result<usize> {
    let mut archive = ZipArchive::new(Cursor::new(input))
        .map_err(|e| fail(5, format!("Invalid database ZIP: {e}")))?;
    if archive.is_empty() || archive.len() > MAX_MEMBERS {
        return Err(fail(
            5,
            "ZIP central directory has invalid bounds or too many members.",
        ));
    }
    let mut explicit = BTreeSet::new();
    let mut keys = BTreeMap::<String, (String, bool)>::new();
    let mut count = 0usize;
    let mut total = 0u64;
    let mut block = [0u8; 65536];
    for index in 0..archive.len() {
        cancelled(flag)?;
        let mut file = archive
            .by_index(index)
            .map_err(|e| fail(5, format!("Invalid ZIP member: {e}")))?;
        let dir = file.is_dir();
        let raw_name = file
            .name()
            .map_err(|e| fail(5, format!("Invalid ZIP member name: {e}")))?;
        let name = raw_name.strip_suffix('/').unwrap_or(&raw_name).to_owned();
        if name.len() > 4096
            || !name.split('/').all(valid_part)
            || !name.starts_with("db/") && !(name == "db" && dir)
            || file.is_symlink()
            || file.encrypted()
            || !matches!(
                file.compression(),
                CompressionMethod::Stored | CompressionMethod::Deflated
            )
            || file
                .unix_mode()
                .is_some_and(|m| !matches!(m & 0o170000, 0 | 0o040000 | 0o100000))
        {
            return Err(fail(5, "Unsafe database member path or type."));
        }
        if !explicit.insert(name.to_lowercase()) {
            return Err(fail(
                5,
                "Database archive has duplicate or conflicting member paths.",
            ));
        }
        let parts: Vec<_> = name.split('/').collect();
        let mut running = String::new();
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                running.push('/');
            }
            running.push_str(p);
            let is_dir = i + 1 < parts.len() || dir;
            let key = running.to_lowercase();
            if let Some(record) = keys.get(&key) {
                if record != &(running.clone(), is_dir) {
                    return Err(fail(
                        5,
                        "Database archive has duplicate or conflicting member paths.",
                    ));
                }
            } else {
                keys.insert(key, (running.clone(), is_dir));
            }
        }
        let size = file.size();
        if size > MAX_MEMBER || total.saturating_add(size) > MAX_TOTAL {
            return Err(fail(5, "Database ZIP member exceeds permitted size."));
        }
        total += size;
        let target = stage.join(&name);
        if dir {
            if size != 0 {
                return Err(fail(5, "Invalid ZIP directory member."));
            }
            fs::create_dir_all(&target)
                .map_err(io_error(3, "Cannot create a staged database directory"))?;
            continue;
        }
        let parent = target
            .parent()
            .ok_or_else(|| fail(5, "Unsafe database member path."))?;
        fs::create_dir_all(parent)
            .map_err(io_error(3, "Cannot create a staged database directory"))?;
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(io_error(3, "Cannot create a staged database file"))?;
        let expected = file.crc32();
        let mut hash = crc32fast::Hasher::new();
        let mut written = 0u64;
        loop {
            cancelled(flag)?;
            let n = file
                .read(&mut block)
                .map_err(|_| fail(5, "ZIP member size or checksum verification failed."))?;
            if n == 0 {
                break;
            }
            written += n as u64;
            if written > size {
                return Err(fail(5, "ZIP member size or checksum verification failed."));
            }
            hash.update(&block[..n]);
            out.write_all(&block[..n])
                .map_err(io_error(3, "Cannot write a staged database file"))?;
        }
        if written != size || hash.finalize() != expected {
            return Err(fail(5, "ZIP member size or checksum verification failed."));
        }
        out.sync_all()
            .map_err(io_error(3, "Cannot finish writing a staged database file"))?;
        let relative = name.strip_prefix("db/").unwrap_or("");
        let (group, leaf) = relative.rsplit_once('/').unwrap_or(("", relative));
        if (group.is_empty() || GROUPS.contains(&group))
            && (leaf.rsplit_once('.').is_none() || leaf.to_ascii_lowercase().ends_with(".sg"))
        {
            count += 1;
        }
    }
    if count == 0 {
        Err(fail(
            5,
            "The staged database contains no usable signatures.",
        ))
    } else {
        Ok(count)
    }
}

fn read_stamp(path: &Path) -> BTreeMap<String, String> {
    let stamp = path.join(STAMP);
    let Ok(meta) = fs::symlink_metadata(&stamp) else {
        return BTreeMap::new();
    };
    if is_redirect(&meta) || !meta.is_file() || meta.len() > 64 * 1024 {
        return BTreeMap::new();
    }
    fs::read_to_string(stamp)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let (k, v) = line.trim().split_once('=')?;
            Some((k.to_owned(), clean(v)))
        })
        .collect()
}
fn write_stamp(dir: &Path, o: &Outcome, remote: &Remote, md5: &str, now: &str) -> Result<()> {
    let path = dir.join(STAMP);
    if let Ok(meta) = fs::symlink_metadata(&path)
        && (is_redirect(&meta) || !meta.is_file())
    {
        return Err(fail(5, "Invalid update stamp in archive"));
    }
    let mut f = tempfile::NamedTempFile::new_in(dir)
        .map_err(io_error(3, "Cannot write database update stamp"))?;
    writeln!(f,"; Written by die-update. Identifies the archive this database came from.\n[Update]\nSource={}\nArchive={}",o.source,o.archive.as_deref().unwrap_or_default()).map_err(io_error(3,"Cannot write database update stamp"))?;
    if let Some(release) = &o.release {
        writeln!(f, "Release={release}")
            .map_err(io_error(3, "Cannot write database update stamp"))?;
    }
    writeln!(f, "Md5={md5}").map_err(io_error(3, "Cannot write database update stamp"))?;
    if let Some(id) = &remote.id {
        writeln!(f, "Asset={id}").map_err(io_error(3, "Cannot write database update stamp"))?;
    }
    writeln!(f, "Installed={now}").map_err(io_error(3, "Cannot write database update stamp"))?;
    f.as_file()
        .sync_all()
        .map_err(io_error(3, "Cannot flush database update stamp"))?;
    f.persist(path)
        .map_err(|_| fail(3, "Cannot install database update stamp"))?;
    Ok(())
}
fn recover_target(parent: &Path, dest: &Path) -> Result<()> {
    if dest.exists() {
        return Ok(());
    }
    let canon_parent = parent
        .canonicalize()
        .map_err(io_error(3, "Cannot resolve database parent"))?;
    let mut candidates = Vec::new();
    for entry in
        fs::read_dir(parent).map_err(io_error(3, "Cannot look for database recovery records"))?
    {
        let entry = entry.map_err(io_error(3, "Cannot inspect database recovery record"))?;
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(".binaryfacet-db-update-")
        {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_redirect(&meta) || !meta.is_dir() {
            continue;
        }
        let Ok(stage) = path.canonicalize() else {
            continue;
        };
        if stage.parent() != Some(canon_parent.as_path()) {
            continue;
        }
        let journal = stage.join("targets.ini");
        let Ok(j) = fs::symlink_metadata(&journal) else {
            continue;
        };
        if is_redirect(&j) || !j.is_file() || j.len() > 4096 {
            continue;
        }
        let Ok(record) = fs::read_to_string(journal) else {
            continue;
        };
        let Some(recorded) = record
            .lines()
            .find_map(|x| x.strip_prefix("old-db="))
            .map(PathBuf::from)
        else {
            continue;
        };
        if !recorded.is_absolute() || path_key(&recorded) != path_key(dest) {
            continue;
        }
        let backup = stage.join("old-db");
        let Ok(meta) = fs::symlink_metadata(&backup) else {
            continue;
        };
        if is_redirect(&meta) || !meta.is_dir() {
            continue;
        }
        candidates.push(backup);
    }
    if candidates.len() > 1 {
        return Err(fail(
            3,
            "Multiple prior database backups match the missing target; manual recovery is needed",
        ));
    }
    if let Some(backup) = candidates.first() {
        fs::rename(backup, dest).map_err(io_error(3, "Cannot restore the previous database"))?;
    }
    Ok(())
}

fn install(
    t: &Transport,
    o: &mut Outcome,
    remote: &Remote,
    flag: Option<&AtomicBool>,
    force: bool,
) -> Result<()> {
    let address = o
        .archive
        .as_deref()
        .ok_or_else(|| fail(2, "The release has no database archive"))?;
    let url = Url::parse(address).map_err(|_| fail(4, "Invalid archive URL"))?;
    if o.archive_size.is_some_and(|n| n > MAX_ARCHIVE) {
        return Err(fail(5, "The archive exceeds the permitted size"));
    }
    let data = http_check(t.fetch(&url, MAX_ARCHIVE, flag)?)?;
    if o.archive_size.is_some_and(|n| n != data.len() as u64) {
        return Err(fail(5, "The downloaded size does not match the release"));
    }
    let digest = crate::analysis::md5(&data);
    if let Some(expected) = &remote.md5
        && expected != &digest
    {
        return Err(fail(
            5,
            format!("MD5 mismatch: expected {expected}, got {digest}"),
        ));
    }
    let dest = validate_target(&o.database)?;
    let parent = dest
        .parent()
        .ok_or_else(|| fail(4, "Unsafe database path"))?;
    fs::create_dir_all(parent).map_err(io_error(3, "Cannot write to the database folder"))?;
    validate_target(&dest)?;
    let lock_path = parent.join(".binaryfacet-db-update-lock");
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && (is_redirect(&meta) || !meta.is_file())
    {
        return Err(fail(3, "Unsafe updater lock path"));
    }
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .map_err(io_error(3, "Cannot open the update lock"))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            return Err(fail(
                7,
                format!(
                    "Another database update is running in {}",
                    display_path(parent)
                ),
            ));
        }
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(io_error(3, "Cannot lock database folder")(e));
        }
    }
    recover_target(parent, &dest)?;
    let installed = read_stamp(&dest);
    if !force
        && installed
            .get("Md5")
            .and_then(|v| md5_word(v.as_bytes()))
            .as_deref()
            == Some(&digest)
    {
        o.available = false;
        o.has_database = true;
        o.installed_at = installed.get("Installed").cloned();
        if remote.id.is_some() && remote.id.as_ref() != installed.get("Asset") {
            let time = OffsetDateTime::now_utc()
                .replace_nanosecond(0)
                .ok()
                .and_then(|date| date.format(&Rfc3339).ok())
                .unwrap_or_default();
            if write_stamp(&dest, o, remote, &digest, &time).is_ok() {
                o.installed_at = Some(time);
            }
        }
        o.installed_md5 = Some(digest);
        o.message = "The database is up to date".into();
        return Ok(());
    }
    let stage = tempfile::Builder::new()
        .prefix(".binaryfacet-db-update-")
        .tempdir_in(parent)
        .map_err(io_error(3, "Cannot create database staging folder"))?;
    let canon_parent = parent
        .canonicalize()
        .map_err(io_error(3, "Cannot resolve database parent"))?;
    let canon_stage = stage
        .path()
        .canonicalize()
        .map_err(io_error(3, "Cannot resolve database staging folder"))?;
    if canon_stage.parent() != Some(canon_parent.as_path()) {
        return Err(fail(3, "Unsafe database staging directory"));
    }
    o.signatures = extraction(&data, stage.path(), flag)?;
    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .ok()
        .and_then(|x| x.format(&Rfc3339).ok())
        .unwrap_or_default();
    let fresh = stage.path().join("db");
    write_stamp(&fresh, o, remote, &digest, &now)?;
    cancelled(flag)?;
    validate_target(&dest)?;
    let old = stage.path().join("old-db");
    let had = dest.exists();
    if had {
        fs::write(
            stage.path().join("targets.ini"),
            format!("old-db={}\n", display_path(&dest)),
        )
        .map_err(io_error(3, "Cannot record database replacement"))?;
        fs::rename(&dest, &old).map_err(io_error(
            3,
            "Cannot replace the database; close programs that use it and try again",
        ))?;
    }
    if let Err(error) = fs::rename(&fresh, &dest) {
        if had && fs::rename(&old, &dest).is_err() {
            let retained = stage.keep();
            return Err(fail(
                3,
                format!(
                    "Cannot install database; previous database retained at {}: {error}",
                    display_path(&retained.join("old-db"))
                ),
            ));
        }
        return Err(io_error(3, "Cannot move the new database")(error));
    }
    o.installed = true;
    o.available = false;
    o.has_database = true;
    o.installed_md5 = Some(digest);
    o.installed_at = Some(now);
    o.message = format!(
        "Installed {} signatures in {}",
        o.signatures,
        display_path(&dest)
    );
    Ok(())
}
fn operation(
    config: &Config,
    check: bool,
    force: bool,
    flag: Option<&AtomicBool>,
    o: &mut Outcome,
) -> Result<()> {
    cancelled(flag)?;
    o.database = validate_target(&config.database)?;
    let raw = config
        .source
        .as_deref()
        .filter(|x| {
            !x.is_empty() && *x != "https://github.com/horsicq/Detect-It-Easy/releases/tag/db"
        })
        .unwrap_or(DEFAULT_URL);
    let url = Url::parse(raw).map_err(|_| fail(4, "Not a valid HTTP or HTTPS address"))?;
    o.source = visible_url(&url);
    let t = Transport::new(url.scheme() == "http")?;
    if !allowed(&url, t.allow_http) {
        return Err(fail(
            4,
            format!("Not a permitted HTTPS address: {}", o.source),
        ));
    }
    o.has_database = o.database.is_dir();
    let stamp = read_stamp(&o.database);
    o.installed_md5 = stamp.get("Md5").and_then(|v| md5_word(v.as_bytes()));
    o.installed_at = stamp.get("Installed").cloned();
    let remote = query(&t, &url, o, flag)?;
    o.remote_md5 = remote.md5.clone();
    o.available = !o.has_database
        || match (&remote.md5, &o.installed_md5) {
            (Some(a), Some(b)) => a != b,
            _ => match (&remote.id, stamp.get("Asset")) {
                (Some(a), Some(b)) => a != b,
                _ => true,
            },
        };
    o.message = if o.available {
        "An update is available"
    } else {
        "The database is up to date"
    }
    .into();
    if check {
        o.code = u8::from(o.available);
        return Ok(());
    }
    if !o.available && !force {
        return Ok(());
    }
    install(&t, o, &remote, flag, force)
}
pub fn run(config: &Config, check_only: bool, cancel: Option<&AtomicBool>) -> Outcome {
    run_force(config, check_only, false, cancel)
}
pub fn run_force(
    config: &Config,
    check_only: bool,
    force: bool,
    cancel: Option<&AtomicBool>,
) -> Outcome {
    let mut o = Outcome {
        database: config.database.clone(),
        source: Url::parse(config.source.as_deref().unwrap_or(DEFAULT_URL))
            .map(|address| visible_url(&address))
            .unwrap_or_else(|_| "<invalid URL>".to_owned()),
        ..Outcome::default()
    };
    if let Err(Failure(code, message)) = operation(config, check_only, force, cancel, &mut o) {
        o.code = code;
        o.message = clean(&message);
    }
    o
}

pub fn text(outcome: &Outcome, settings: Option<&str>, quiet: bool) -> (String, String) {
    use std::fmt::Write as _;
    let mut out = String::new();
    if !quiet {
        if !outcome.database.as_os_str().is_empty() {
            writeln!(out, "Database:   {}", display_path(&outcome.database)).unwrap();
        }
        if let Some(settings) = settings {
            writeln!(out, "Settings:   {settings}").unwrap();
        }
        writeln!(out, "Source:     {}", outcome.source).unwrap();
        if let Some(tag) = &outcome.release {
            if let Some(name) = &outcome.release_name {
                writeln!(out, "Release:    {name} ({tag})").unwrap();
            } else {
                writeln!(out, "Release:    {tag}").unwrap();
            }
        }
        if outcome.archive.is_some() {
            write!(
                out,
                "Archive:    {}",
                outcome.archive_name.as_deref().unwrap_or("db.zip")
            )
            .unwrap();
            if let Some(n) = outcome.archive_size {
                write!(out, ", {n} bytes").unwrap();
            }
            if let Some(date) = &outcome.archive_time {
                write!(out, ", {date}").unwrap();
            }
            out.push('\n');
        }
        if let Some(md5) = &outcome.remote_md5 {
            writeln!(out, "MD5:        {md5}").unwrap();
        }
        if matches!(outcome.code, 0 | 1) {
            let mut s = outcome.installed_md5.clone().unwrap_or_else(|| {
                if outcome.has_database {
                    "no update record"
                } else {
                    "none"
                }
                .into()
            });
            if outcome.installed_md5.is_some()
                && let Some(at) = &outcome.installed_at
            {
                write!(s, " ({at})").unwrap();
            }
            writeln!(out, "Installed:  {s}").unwrap();
        }
        if outcome.code == 1 {
            out.push_str("An update is available. Run binaryfacet-update to install it.\n");
        } else if outcome.code == 0 {
            writeln!(out, "{}.", outcome.message).unwrap();
        }
    }
    let err = if outcome.code > 1 {
        format!("binaryfacet-update: {}\n", outcome.message)
    } else {
        String::new()
    };
    (out, err)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, sync::mpsc, thread};
    fn zip(path: &str, body: &[u8]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        w.start_file(
            path,
            zip::write::SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated),
        )
        .unwrap();
        w.write_all(body).unwrap();
        w.finish().unwrap().into_inner()
    }
    fn server(
        data: Vec<u8>,
        checksum: Option<String>,
    ) -> (String, mpsc::Receiver<String>, impl FnOnce()) {
        let s = TcpListener::bind("127.0.0.1:0").unwrap();
        s.set_nonblocking(true).unwrap();
        let address = s.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        let (stop, finished) = mpsc::channel();
        let h = thread::spawn(move || {
            // The test owns the fixture lifetime; a busy machine can take
            // longer than a fixed startup deadline between transactions.
            loop {
                let Ok((mut stream, _)) = s.accept() else {
                    match finished.recv_timeout(Duration::from_millis(5)) {
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        _ => break,
                    }
                };
                // Accepted sockets can inherit the listener's non-blocking
                // mode on Windows. The request need not have arrived yet.
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut rst = [0; 4096];
                let mut used = 0;
                while used < rst.len() && !rst[..used].ends_with(b"\r\n\r\n") {
                    let n = stream.read(&mut rst[used..]).unwrap_or_default();
                    if n == 0 {
                        break;
                    }
                    used += n;
                }
                let req = String::from_utf8_lossy(&rst[..used]);
                let path = req.split_whitespace().nth(1).unwrap_or_default();
                let _ = tx.send(path.to_owned());
                let (status, body) = if path == "/db.zip.md5" {
                    checksum
                        .as_deref()
                        .map_or(("404 Not Found", &[][..]), |s| ("200 OK", s.as_bytes()))
                } else {
                    ("200 OK", data.as_slice())
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(body);
            }
        });
        let finish = move || {
            let _ = stop.send(());
            h.join().unwrap();
        };
        (format!("http://{address}/db.zip"), rx, finish)
    }
    #[test]
    fn check_only_install_and_current_preserve_custom_database() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("db");
        fs::create_dir(&db).unwrap();
        fs::write(db.join("_init"), "existing").unwrap();
        let custom = tmp.path().join("db_custom");
        fs::create_dir(&custom).unwrap();
        fs::write(custom.join("_init"), "custom").unwrap();
        let bytes = zip("db/Binary/example.sg", b"// fixture");
        let digest = format!("{}  db.zip", crate::analysis::md5(&bytes));
        let (url, requests, finish) = server(bytes, Some(digest));
        let cfg = Config {
            database: db.clone(),
            source: Some(url),
        };
        assert_eq!(run(&cfg, true, None).code, 1);
        assert_eq!(requests.recv().unwrap(), "/db.zip.md5");
        assert!(requests.try_recv().is_err());
        assert_eq!(fs::read_to_string(db.join("_init")).unwrap(), "existing");
        assert!(!db.join(STAMP).exists());
        let installed = run(&cfg, false, None);
        assert_eq!(installed.code, 0, "{}", installed.message);
        assert!(installed.installed);
        assert_eq!(
            fs::read_to_string(db.join("Binary/example.sg")).unwrap(),
            "// fixture"
        );
        assert_eq!(fs::read_to_string(custom.join("_init")).unwrap(), "custom");
        let current = run(&cfg, true, None);
        assert_eq!(current.code, 0, "{}", current.message);
        finish();
    }
    #[test]
    fn invalid_zip_and_bad_checksum_do_not_replace_database() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("db");
        fs::create_dir(&db).unwrap();
        fs::write(db.join("_init"), "existing").unwrap();
        let bytes = zip("db/../escaped.sg", b"// fixture");
        let digest = crate::analysis::md5(&bytes);
        let (url, _, finish) = server(bytes, Some(digest));
        let cfg = Config {
            database: db.clone(),
            source: Some(url),
        };
        assert_eq!(run(&cfg, false, None).code, 5);
        assert_eq!(fs::read_to_string(db.join("_init")).unwrap(), "existing");
        assert!(!tmp.path().join("escaped.sg").exists());
        finish();
        let bytes = zip("db/Binary/example.sg", b"// fixture");
        let (url, _, finish) = server(bytes, Some("00000000000000000000000000000000".into()));
        let o = run(
            &Config {
                database: db.clone(),
                source: Some(url),
            },
            false,
            None,
        );
        assert_eq!(o.code, 5, "{}", o.message);
        assert!(o.message.contains("MD5 mismatch"));
        assert!(db.join("_init").is_file());
        finish();
    }
    #[test]
    fn protects_custom_and_respects_cancellation() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Config {
            database: tmp.path().join("db_custom"),
            source: None,
        };
        assert_eq!(run(&cfg, false, None).code, 4);
        let flag = AtomicBool::new(true);
        assert_eq!(run(&cfg, false, Some(&flag)).code, 6);
    }
}
