//! Collection storage. The scanner only reads originals; destructive operations
//! require a second, explicitly confirmed pass with the original identity.
use sha2::{Digest, Sha256};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

pub(super) fn check(stop: &AtomicBool) -> io::Result<()> {
    if stop.load(Ordering::Relaxed) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
    }
    Ok(())
}

pub(super) fn plain(md: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Never follow a junction, cloud placeholder or other reparse point.
        if md.file_attributes() & (0x400 | 0x1000) != 0 {
            return false;
        }
    }
    !md.is_symlink() && (md.is_file() || md.is_dir())
}

pub(super) fn valid_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    !(name.is_empty()
        || name.ends_with(['.', ' '])
        || name.encode_utf16().count() > 255
        || name.chars().any(|c| {
            c.is_control()
                || r#"/\:?*<>|""#.contains(c)
                || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        || matches!(
            stem.as_str(),
            "AUX" | "CON" | "NUL" | "PRN" | "CONIN$" | "CONOUT$" | "CLOCK$"
        )
        || (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(
                stem.get(3..),
                Some("0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
            ))
}

fn validate(path: &Path) -> io::Result<()> {
    if !path.is_absolute() || path.parent().is_none() {
        return Err(io::Error::other("choose a local folder below a drive root"));
    }
    for c in path.components() {
        match c {
            Component::Normal(s) if s.to_str().is_some_and(valid_name) => (),
            Component::RootDir => (),
            #[cfg(windows)]
            Component::Prefix(prefix) => match prefix.kind() {
                std::path::Prefix::Disk(disk)
                    if strata_winui::file_identity::is_local_drive(disk) =>
                {
                    ()
                }
                _ => return Err(io::Error::other("only local drive paths are allowed")),
            },
            _ => return Err(io::Error::other("unsafe or unsupported path component")),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn hold(dir: &Path, handles: &mut Vec<File>) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    // Keep ancestors pinned against deletion/rename until the I/O completes.
    // FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
    // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT.
    let f = OpenOptions::new()
        .read(true)
        .access_mode(0x80)
        .share_mode(3)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(dir)?;
    let md = f.metadata()?;
    if !plain(&md) || !md.is_dir() {
        return Err(io::Error::other("reparse point or non-folder rejected"));
    }
    handles.push(f);
    Ok(())
}

// Resolve one component at a time: never create_dir_all through an untrusted
// existing hierarchy. The caller retains the handles through the transaction.
pub(super) fn guard(dir: &Path, create: bool) -> io::Result<Vec<File>> {
    validate(dir)?;
    let mut current = PathBuf::new();
    #[cfg(windows)]
    let mut handles = Vec::new();
    #[cfg(not(windows))]
    let handles = Vec::new();
    for c in dir.components() {
        current.push(c);
        if !matches!(c, Component::Normal(_)) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(md) if md.is_dir() && plain(&md) => (),
            Ok(_) => {
                return Err(io::Error::other(
                    "linked, offline or non-directory path rejected",
                ));
            }
            Err(e) if create && e.kind() == io::ErrorKind::NotFound => fs::create_dir(&current)?,
            Err(e) => return Err(e),
        }
        #[cfg(windows)]
        hold(&current, &mut handles)?;
        #[cfg(not(windows))]
        if !plain(&fs::symlink_metadata(&current)?) || fs::canonicalize(&current)? != current {
            return Err(io::Error::other("folder identity changed"));
        }
    }
    Ok(handles)
}

pub(super) fn key(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(path.to_string_lossy().replace('/', "\\").to_lowercase())
    }
    #[cfg(not(windows))]
    {
        path.to_owned()
    }
}

pub(super) fn roots(source: &Path, result: &Path, writing: bool) -> io::Result<PathBuf> {
    let _src = guard(source, false)?;
    let output = if result.as_os_str().is_empty() {
        source.join("collection")
    } else if result.is_absolute() {
        result.to_owned()
    } else {
        if result
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(io::Error::other(
                "relative result must stay under the source folder",
            ));
        }
        source.join(result)
    };
    validate(&output)?;
    if key(source).starts_with(key(&output)) {
        return Err(io::Error::other(
            "choose a distinct result directory, not the source or its parent",
        ));
    }
    if writing {
        let _dst = guard(&output, true)?;
        if key(&fs::canonicalize(source)?).starts_with(key(&fs::canonicalize(&output)?)) {
            return Err(io::Error::other(
                "result resolves to the source or its parent",
            ));
        }
    }
    Ok(output)
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Buffers {
    pub read: usize,
    pub file: usize,
    pub sse2: bool,
    pub avx2: bool,
}
impl Default for Buffers {
    fn default() -> Self {
        let (sse2, avx2) = Self::available();
        Self {
            read: 8192,
            file: 2 * 1024 * 1024,
            sse2,
            avx2,
        }
    }
}
impl Buffers {
    pub fn available() -> (bool, bool) {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            (
                std::is_x86_feature_detected!("sse2"),
                std::is_x86_feature_detected!("avx2"),
            )
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        {
            (false, false)
        }
    }
    pub fn chunk(self) -> usize {
        if self.read == 0 {
            8192
        } else {
            self.read.clamp(512, 1024 * 1024)
        }
    }
    fn same(self, a: &[u8], b: &[u8]) -> bool {
        // Safe, fixed-width block comparisons; no unsupported CPU intrinsics.
        fn blocks<const W: usize>(a: &[u8], b: &[u8]) -> bool {
            let (full_a, tail_a) = a.as_chunks::<W>();
            let (full_b, tail_b) = b.as_chunks::<W>();
            full_a == full_b && tail_a == tail_b
        }
        if self.avx2 {
            blocks::<32>(a, b)
        } else if self.sse2 {
            blocks::<16>(a, b)
        } else {
            a.iter().eq(b)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Stamp {
    pub path: PathBuf,
    id: (u64, u64),
    links: u64,
    modified: SystemTime,
    length: u64,
    digest: Option<[u8; 32]>,
}
impl Stamp {
    pub fn unique(&self) -> bool {
        self.links == 1 && self.id.1 != 0
    }
}

#[derive(Debug)]
pub(super) struct Pending {
    pub source: Stamp,
    pub copies: Vec<Stamp>,
}

fn stamp(f: &File, path: &Path, digest: Option<[u8; 32]>) -> io::Result<Stamp> {
    let md = f.metadata()?;
    if !plain(&md) || !md.is_file() {
        return Err(io::Error::other("expected an ordinary local file"));
    }
    #[cfg(windows)]
    let (id, links) = {
        let i = winapi_util::file::information(f)?;
        (
            (i.volume_serial_number(), i.file_index()),
            i.number_of_links(),
        )
    };
    #[cfg(unix)]
    let (id, links) = {
        use std::os::unix::fs::MetadataExt;
        ((md.dev(), md.ino()), md.nlink())
    };
    #[cfg(not(any(windows, unix)))]
    let (id, links) = ((0, 0), 0);
    Ok(Stamp {
        path: path.to_owned(),
        id,
        links,
        modified: md.modified()?,
        length: md.len(),
        digest,
    })
}

fn open(path: &Path, removal: bool) -> io::Result<(File, Vec<File>)> {
    validate(path)?;
    let guards = guard(
        path.parent().ok_or_else(|| io::Error::other("no parent"))?,
        false,
    )?;
    let md = fs::symlink_metadata(path)?;
    if !plain(&md) || !md.is_file() {
        return Err(io::Error::other("linked or non-file source rejected"));
    }
    #[cfg(windows)]
    let f = {
        use std::os::windows::fs::OpenOptionsExt;
        if removal {
            strata_winui::file_identity::open_for_verified_removal(path)?
        } else {
            OpenOptions::new()
                .read(true)
                .share_mode(1)
                .custom_flags(0x0020_0000)
                .open(path)?
        }
    };
    #[cfg(not(windows))]
    let f = {
        if removal {
            return Err(io::Error::other("verified removal requires Windows"));
        }
        OpenOptions::new().read(true).open(path)?
    };
    let opened = f.metadata()?;
    if !plain(&opened) || !opened.is_file() {
        return Err(io::Error::other("source changed while opening"));
    }
    Ok((f, guards))
}

pub(super) fn load(
    path: &Path,
    limit: u64,
    buffers: Buffers,
    fingerprint: bool,
    stop: &AtomicBool,
) -> io::Result<(Vec<u8>, Stamp)> {
    check(stop)?;
    let (mut f, _guard) = open(path, false)?;
    let mut initial = stamp(&f, path, None)?;
    if initial.length > limit {
        return Err(io::Error::other("file exceeds the configured scan limit"));
    }
    let size = usize::try_from(initial.length).map_err(|_| io::Error::other("file too large"))?;
    let mut data = Vec::new();
    data.try_reserve_exact(size.min(buffers.file))
        .map_err(io::Error::other)?;
    let mut buf = vec![0; buffers.chunk()];
    let mut hash = fingerprint.then(Sha256::new);
    loop {
        check(stop)?;
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if n > size.saturating_sub(data.len()) {
            return Err(io::Error::other("file grew during scan"));
        }
        data.try_reserve(n).map_err(io::Error::other)?;
        data.extend_from_slice(&buf[..n]);
        if let Some(h) = &mut hash {
            h.update(&buf[..n]);
        }
    }
    if data.len() != size || stamp(&f, path, None)? != initial {
        return Err(io::Error::other("source changed while reading"));
    }
    initial.digest = hash.map(|h| h.finalize().into());
    Ok((data, initial))
}

fn verify(
    f: &mut File,
    path: &Path,
    expected: Option<&[u8]>,
    cfg: Buffers,
    stop: &AtomicBool,
) -> io::Result<Stamp> {
    let mut hash = Sha256::new();
    let mut buf = vec![0; cfg.chunk()];
    let mut offset = 0usize;
    loop {
        check(stop)?;
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let end = offset
            .checked_add(n)
            .ok_or_else(|| io::Error::other("size overflow"))?;
        if expected.is_some_and(|bytes| {
            !bytes
                .get(offset..end)
                .is_some_and(|want| cfg.same(want, &buf[..n]))
        }) {
            return Err(io::Error::other("copy failed byte verification"));
        }
        hash.update(&buf[..n]);
        offset = end;
    }
    if expected.is_some_and(|bytes| bytes.len() != offset) {
        return Err(io::Error::other("copy length changed"));
    }
    stamp(f, path, Some(hash.finalize().into()))
}

pub(super) fn publish(
    root: &Path,
    rel: &Path,
    data: &[u8],
    cfg: Buffers,
    stop: &AtomicBool,
) -> io::Result<Stamp> {
    check(stop)?;
    if rel.components().any(|c| !matches!(c, Component::Normal(_))) || rel.as_os_str().is_empty() {
        return Err(io::Error::other("unsafe output path"));
    }
    let path = root.join(rel);
    validate(&path)?;
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("no destination folder"))?;
    let _dir = guard(parent, true)?;
    if !key(&fs::canonicalize(parent)?).starts_with(key(&fs::canonicalize(root)?)) {
        return Err(io::Error::other("destination escaped result folder"));
    }
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("already exists, not overwritten: {}", path.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut out = tempfile::Builder::new()
        .prefix(".collection-")
        .tempfile_in(parent)?;
    for chunk in data.chunks(cfg.chunk()) {
        check(stop)?;
        out.write_all(chunk)?;
    }
    out.as_file().sync_all()?;
    check(stop)?;
    let created = stamp(out.as_file(), &path, None)?.id;
    let published = out.persist_noclobber(&path).map_err(|e| e.error)?;
    drop(published);
    let (mut f, _locked) = open(&path, false)?;
    let result = verify(&mut f, &path, Some(data), cfg, stop)?;
    if result.id != created {
        return Err(io::Error::other("published file was replaced"));
    }
    Ok(result)
}

#[cfg(windows)]
pub(super) fn commit(item: Pending, cfg: Buffers, stop: &AtomicBool) -> io::Result<()> {
    check(stop)?;
    if !item.source.unique() || item.source.digest.is_none() || item.copies.is_empty() {
        return Err(io::Error::other("verified copy and unique source required"));
    }
    // Hold each destination deny-write/deny-delete until after the source has
    // closed. Removal is by the same exclusive handle used for re-verification.
    let mut locks = Vec::new();
    for target in &item.copies {
        check(stop)?;
        if !target.unique()
            || target.id == item.source.id
            || target.digest != item.source.digest
            || target.length != item.source.length
        {
            return Err(io::Error::other("copy is not a distinct, identical file"));
        }
        let (mut f, guards) = open(&target.path, false)?;
        if stamp(&f, &target.path, target.digest)? != *target
            || verify(&mut f, &target.path, None, cfg, stop)? != *target
        {
            return Err(io::Error::other("destination changed; original kept"));
        }
        locks.push((f, guards));
    }
    let (mut f, _guards) = open(&item.source.path, true)?;
    if stamp(&f, &item.source.path, item.source.digest)? != item.source
        || verify(&mut f, &item.source.path, None, cfg, stop)? != item.source
    {
        return Err(io::Error::other("source changed; original kept"));
    }
    check(stop)?;
    strata_winui::file_identity::remove_verified(f)?;
    drop(locks);
    Ok(())
}

#[cfg(not(windows))]
pub(super) fn commit(_item: Pending, _cfg: Buffers, _stop: &AtomicBool) -> io::Result<()> {
    Err(io::Error::other(
        "verified removal requires Windows; original kept",
    ))
}
