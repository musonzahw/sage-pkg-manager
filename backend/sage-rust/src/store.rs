use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha512};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Cursor, Read, Write};
use std::ops::AddAssign;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tar::{Archive, Builder, EntryType};

pub struct StoreStats {
    pub path: PathBuf,
    pub package_count: usize,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    CowReflink,
    Hardlink,
    Copy,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinkStats {
    pub cow_reflinks: usize,
    pub hardlinks: usize,
    pub copies: usize,
}

impl LinkStats {
    pub fn total(&self) -> usize {
        self.cow_reflinks + self.hardlinks + self.copies
    }

    pub fn record(&mut self, kind: LinkKind) {
        match kind {
            LinkKind::CowReflink => self.cow_reflinks += 1,
            LinkKind::Hardlink => self.hardlinks += 1,
            LinkKind::Copy => self.copies += 1,
        }
    }
}

impl AddAssign for LinkStats {
    fn add_assign(&mut self, rhs: Self) {
        self.cow_reflinks += rhs.cow_reflinks;
        self.hardlinks += rhs.hardlinks;
        self.copies += rhs.copies;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PartialDownloadMeta {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
}

pub struct StoreLock {
    lock_path: PathBuf,
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

pub fn acquire_store_lock() -> Result<StoreLock> {
    let lock_path = store_root()?.join(".sage-store.lock");
    let deadline = SystemTime::now() + Duration::from_secs(30);

    loop {
        match OpenOptions::new().create_new(true).write(true).open(&lock_path) {
            Ok(mut f) => {
                let _ = writeln!(f, "{}", std::process::id());
                return Ok(StoreLock { lock_path });
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = fs::metadata(&lock_path) {
                    if let Ok(modified) = meta.modified() {
                        if modified.elapsed().unwrap_or_default() > Duration::from_secs(120) {
                            let _ = fs::remove_file(&lock_path);
                            continue;
                        }
                    }
                }
                if SystemTime::now() >= deadline {
                    anyhow::bail!(
                        "Timed out waiting for Sage global store lock at {}",
                        lock_path.display()
                    );
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => return Err(err.into()),
        }
    }
}

pub fn store_root() -> Result<PathBuf> {
    let home = dirs::home_dir().context("Could not resolve home directory")?;
    let root = home.join(".sage").join("store").join("v1");
    fs::create_dir_all(&root)?;
    Ok(root)
}

pub fn metadata_cache_dir() -> Result<PathBuf> {
    let home = dirs::home_dir().context("Could not resolve home directory")?;
    let dir = home.join(".sage").join("cache").join("metadata");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn partial_root() -> Result<PathBuf> {
    let dir = store_root()?.join(".partial");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn partial_tarball_paths(name: &str, version: &str) -> Result<(PathBuf, PathBuf)> {
    let safe_name = name.replace('/', "+");
    let root = partial_root()?;
    let part = root.join(format!("{}@{}.tgz.part", safe_name, version));
    let meta = root.join(format!("{}@{}.tgz.part.json", safe_name, version));
    Ok((part, meta))
}

pub fn cleanup_partial(part_path: &Path, meta_path: &Path) {
    let _ = fs::remove_file(part_path);
    let _ = fs::remove_file(meta_path);
}

pub fn package_store_dir(name: &str, version: &str) -> Result<PathBuf> {
    let safe_name = name.replace('/', "+");
    Ok(store_root()?.join(format!("{}@{}", safe_name, version)))
}

pub fn global_root() -> Result<PathBuf> {
    let home = dirs::home_dir().context("Could not resolve home directory")?;
    let dir = home.join(".sage").join("global");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn global_bin_dir() -> Result<PathBuf> {
    let home = dirs::home_dir().context("Could not resolve home directory")?;
    let dir = home.join(".sage").join("bin");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn projects_index_path() -> Result<PathBuf> {
    let home = dirs::home_dir().context("Could not resolve home directory")?;
    let dir = home.join(".sage").join("store");
    fs::create_dir_all(&dir)?;
    Ok(dir.join("projects.json"))
}

pub fn register_project_usage(project_dir: &Path) -> Result<()> {
    let index_path = projects_index_path()?;
    let canon = fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
    let mut projects: Vec<String> = fs::read_to_string(&index_path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();

    let entry = canon.to_string_lossy().to_string();
    if !projects.contains(&entry) {
        projects.push(entry);
    }
    projects.retain(|p| Path::new(p).join("sage.lock").exists());
    fs::write(&index_path, serde_json::to_string_pretty(&projects)?)?;
    Ok(())
}

pub fn gc_store(current_project: &Path) -> Result<(usize, u64, usize)> {
    let _lock = acquire_store_lock()?;
    let _ = register_project_usage(current_project);

    let index_path = projects_index_path()?;
    let mut projects: Vec<String> = fs::read_to_string(&index_path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let cur_str = fs::canonicalize(current_project)
        .unwrap_or_else(|_| current_project.to_path_buf())
        .to_string_lossy()
        .to_string();
    if !projects.contains(&cur_str) && current_project.join("sage.lock").exists() {
        projects.push(cur_str);
    }

    let mut referenced_ids = HashSet::new();
    let mut active_projects = Vec::new();
    for proj in projects {
        let p = PathBuf::from(&proj);
        if let Ok(lock) = crate::lockfile::read_lockfile(&p) {
            active_projects.push(proj);
            for pkg in lock.packages.values() {
                if !pkg.is_workspace && !pkg.is_local_link {
                    referenced_ids.insert(format!("{}@{}", pkg.name.replace('/', "+"), pkg.version));
                }
            }
        }
    }
    if let Ok(groot) = global_root() {
        if let Ok(lock) = crate::lockfile::read_lockfile(&groot) {
            for pkg in lock.packages.values() {
                referenced_ids.insert(format!("{}@{}", pkg.name.replace('/', "+"), pkg.version));
            }
        }
    }
    let _ = fs::write(&index_path, serde_json::to_string_pretty(&active_projects)?);

    let root = store_root()?;
    let mut removed = 0usize;
    let mut freed_bytes = 0u64;
    if root.exists() {
        for entry in fs::read_dir(&root)?.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) && !referenced_ids.contains(&name)
            {
                freed_bytes += dir_size(&entry.path()).unwrap_or(0);
                fs::remove_dir_all(entry.path())?;
                removed += 1;
            }
        }
    }

    Ok((removed, freed_bytes, referenced_ids.len()))
}

pub fn compute_sha512_sri(bytes: &[u8]) -> String {
    let mut hasher = Sha512::new();
    hasher.update(bytes);
    format!("sha512-{}", BASE64.encode(hasher.finalize()))
}

pub fn read_package_json_from_tgz_reader<R: Read>(
    reader: R,
) -> Result<crate::manifest::PackageJson> {
    let gz = GzDecoder::new(reader);
    let mut archive = Archive::new(gz);
    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.header().entry_type().is_file() {
            let rel_path = entry.path()?.into_owned();
            if let Some(stripped) = strip_first_component_safe(&rel_path) {
                if stripped == Path::new("package.json") {
                    let mut buf = String::new();
                    entry.read_to_string(&mut buf)?;
                    let parsed: crate::manifest::PackageJson =
                        serde_json::from_str(&buf).context("Invalid package.json inside tarball")?;
                    return Ok(parsed);
                }
            }
        }
    }
    anyhow::bail!("Tarball does not contain a root package.json")
}

pub fn read_package_json_from_tgz(bytes: &[u8]) -> Result<crate::manifest::PackageJson> {
    read_package_json_from_tgz_reader(Cursor::new(bytes))
}

pub fn read_package_json_from_tgz_file(path: &Path) -> Result<crate::manifest::PackageJson> {
    let file = File::open(path)
        .with_context(|| format!("Failed opening tarball {}", path.display()))?;
    read_package_json_from_tgz_reader(BufReader::new(file))
}

pub fn create_tgz_from_dir(source_dir: &Path) -> Result<Vec<u8>> {
    let (bytes, _) = create_filtered_tgz_from_dir(source_dir, &[])?;
    Ok(bytes)
}

pub fn create_filtered_tgz_from_dir(
    source_dir: &Path,
    files_whitelist: &[String],
) -> Result<(Vec<u8>, Vec<String>)> {
    let ignore_patterns = load_ignore_patterns(source_dir);
    let mut tar_buf = Vec::new();
    let mut included_files = Vec::new();

    {
        let enc = GzEncoder::new(&mut tar_buf, Compression::default());
        let mut builder = Builder::new(enc);
        append_dir_filtered(
            &mut builder,
            source_dir,
            source_dir,
            files_whitelist,
            &ignore_patterns,
            &mut included_files,
        )?;
        let enc = builder.into_inner()?;
        enc.finish()?;
    }

    Ok((tar_buf, included_files))
}

fn load_ignore_patterns(root: &Path) -> Vec<String> {
    let ignore_path = if root.join(".npmignore").exists() {
        Some(root.join(".npmignore"))
    } else if root.join(".gitignore").exists() {
        Some(root.join(".gitignore"))
    } else {
        None
    };

    let mut patterns = Vec::new();
    if let Some(path) = ignore_path {
        if let Ok(raw) = fs::read_to_string(path) {
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                patterns.push(t.trim_start_matches("./").trim_end_matches('/').to_string());
            }
        }
    }
    patterns
}

fn is_always_included(rel_posix: &str) -> bool {
    let lower = rel_posix.to_lowercase();
    lower == "package.json"
        || lower.starts_with("readme")
        || lower.starts_with("license")
        || lower.starts_with("licence")
        || lower.starts_with("changelog")
}

fn matches_ignore_rule(rel_posix: &str, name: &str, patterns: &[String]) -> bool {
    if matches!(
        name,
        ".git" | "node_modules" | ".DS_Store" | ".sage" | ".npmignore" | ".gitignore"
    ) || name.starts_with(".env")
        || name.ends_with(".tgz")
    {
        return true;
    }
    for pat in patterns {
        if pat.starts_with('!') {
            continue;
        }
        if rel_posix == pat
            || name == pat
            || rel_posix.starts_with(&format!("{}/", pat))
            || (pat.starts_with("*.") && name.ends_with(&pat[1..]))
        {
            return true;
        }
    }
    false
}

fn matches_files_whitelist(rel_posix: &str, whitelist: &[String]) -> bool {
    if whitelist.is_empty() || is_always_included(rel_posix) {
        return true;
    }
    for raw in whitelist {
        let entry = raw.trim().trim_start_matches("./").trim_end_matches('/');
        if entry.is_empty() {
            continue;
        }
        let clean = entry.trim_end_matches("/**").trim_end_matches("/*");
        if rel_posix == clean || rel_posix.starts_with(&format!("{}/", clean)) {
            return true;
        }
        if let Some(ext) = clean.strip_prefix("*.") {
            if rel_posix.ends_with(&format!(".{}", ext)) {
                return true;
            }
        }
    }
    false
}

fn append_dir_filtered<W: Write>(
    builder: &mut Builder<W>,
    root: &Path,
    current: &Path,
    files_whitelist: &[String],
    ignore_patterns: &[String],
    included_files: &mut Vec<String>,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(current)?.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let full = entry.path();
        let rel = full.strip_prefix(root).unwrap_or(&full);
        let rel_posix = rel.to_string_lossy().replace('\\', "/");

        if matches_ignore_rule(&rel_posix, &name_str, ignore_patterns) && !is_always_included(&rel_posix) {
            continue;
        }

        let ft = entry.file_type()?;
        if ft.is_dir() {
            append_dir_filtered(
                builder,
                root,
                &full,
                files_whitelist,
                ignore_patterns,
                included_files,
            )?;
        } else if ft.is_file() && matches_files_whitelist(&rel_posix, files_whitelist) {
            let archived = Path::new("package").join(rel);
            builder.append_path_with_name(&full, &archived)?;
            included_files.push(rel_posix);
        }
    }
    Ok(())
}

pub fn compute_file_sha512_sri(path: &Path) -> Result<String> {
    let file = File::open(path)
        .with_context(|| format!("Failed opening {} for hashing", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha512::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("sha512-{}", BASE64.encode(hasher.finalize())))
}

pub fn verify_reader_integrity<R: Read>(
    mut reader: R,
    integrity: Option<&str>,
    shasum: Option<&str>,
) -> Result<()> {
    let mut expected_sha512: Option<&str> = None;
    let mut expected_sha256: Option<&str> = None;
    let mut expected_sha1_b64: Option<&str> = None;

    if let Some(sri) = integrity {
        for token in sri.split_whitespace() {
            if let Some(b64) = token.strip_prefix("sha512-") {
                expected_sha512 = Some(b64);
            } else if let Some(b64) = token.strip_prefix("sha256-") {
                expected_sha256 = Some(b64);
            } else if let Some(b64) = token.strip_prefix("sha1-") {
                expected_sha1_b64 = Some(b64);
            }
        }
    }

    let need_sha512 = expected_sha512.is_some();
    let need_sha256 = expected_sha256.is_some();
    let need_sha1 = expected_sha1_b64.is_some() || (integrity.is_none() && shasum.is_some());

    if !need_sha512 && !need_sha256 && !need_sha1 {
        return Ok(());
    }

    let mut h512 = need_sha512.then(Sha512::new);
    let mut h256 = need_sha256.then(Sha256::new);
    let mut h1 = need_sha1.then(Sha1::new);

    let mut buf = [0u8; 65536];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if let Some(ref mut h) = h512 {
            h.update(chunk);
        }
        if let Some(ref mut h) = h256 {
            h.update(chunk);
        }
        if let Some(ref mut h) = h1 {
            h.update(chunk);
        }
    }

    if let (Some(expected_b64), Some(h)) = (expected_sha512, h512) {
        if BASE64.encode(h.finalize()) != expected_b64 {
            anyhow::bail!("SHA-512 integrity mismatch");
        }
        return Ok(());
    }
    if let (Some(expected_b64), Some(h)) = (expected_sha256, h256) {
        if BASE64.encode(h.finalize()) != expected_b64 {
            anyhow::bail!("SHA-256 integrity mismatch");
        }
        return Ok(());
    }
    if let Some(h) = h1 {
        let digest = h.finalize();
        if let Some(expected_b64) = expected_sha1_b64 {
            if BASE64.encode(digest) != expected_b64 {
                anyhow::bail!("SHA-1 integrity mismatch");
            }
            return Ok(());
        }
        if let Some(expected_hex) = shasum {
            if hex::encode(digest) != expected_hex.to_lowercase() {
                anyhow::bail!("SHA-1 shasum mismatch");
            }
        }
    }

    Ok(())
}

pub fn verify_integrity(
    bytes: &[u8],
    integrity: Option<&str>,
    shasum: Option<&str>,
) -> Result<()> {
    verify_reader_integrity(Cursor::new(bytes), integrity, shasum)
}

pub fn verify_file_integrity(
    path: &Path,
    integrity: Option<&str>,
    shasum: Option<&str>,
) -> Result<()> {
    let file = File::open(path)
        .with_context(|| format!("Failed opening {} for integrity check", path.display()))?;
    verify_reader_integrity(BufReader::new(file), integrity, shasum)
}

pub fn extract_tgz_to_store(bytes: &[u8], target_dir: &Path) -> Result<usize> {
    extract_tgz_reader_to_store(Cursor::new(bytes), target_dir)
}

pub fn extract_tgz_file_to_store(tgz_path: &Path, target_dir: &Path) -> Result<usize> {
    if target_dir.exists() {
        return Ok(0);
    }
    let file = File::open(tgz_path)
        .with_context(|| format!("Failed opening tarball {}", tgz_path.display()))?;
    extract_tgz_reader_to_store(BufReader::new(file), target_dir)
}

pub fn extract_tgz_reader_to_store<R: Read>(reader: R, target_dir: &Path) -> Result<usize> {
    if target_dir.exists() {
        return Ok(0);
    }

    if let Some(parent) = target_dir.parent() {
        fs::create_dir_all(parent)?;
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        "{}.tmp-{}-{}",
        target_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("pkg"),
        std::process::id(),
        nanos
    );
    let tmp_dir = target_dir
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(tmp_name);

    if tmp_dir.exists() {
        fs::remove_dir_all(&tmp_dir)?;
    }
    fs::create_dir_all(&tmp_dir)?;

    let extract_res = (|| -> Result<usize> {
        let gz = GzDecoder::new(reader);
        let mut archive = Archive::new(gz);
        let mut unpacked_files = 0usize;

        for entry in archive.entries()? {
            let mut entry = entry?;
            let kind = entry.header().entry_type();
            if matches!(kind, EntryType::Symlink | EntryType::Link) {
                continue;
            }

            let rel_path = entry.path()?.into_owned();
            let Some(stripped) = strip_first_component_safe(&rel_path) else {
                anyhow::bail!("Unsafe path in tarball: {}", rel_path.display());
            };
            if stripped.as_os_str().is_empty() {
                continue;
            }
            let dest = tmp_dir.join(&stripped);
            if kind.is_dir() {
                fs::create_dir_all(&dest)?;
                continue;
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            entry.unpack(&dest)?;
            sanitize_file_permissions(&dest);
            if dest.is_file() {
                unpacked_files += 1;
            }
        }
        Ok(unpacked_files)
    })();

    let unpacked_files = match extract_res {
        Ok(count) => count,
        Err(err) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(err);
        }
    };

    if target_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Ok(0);
    }

    if let Err(err) = fs::rename(&tmp_dir, target_dir) {
        let _ = fs::remove_dir_all(&tmp_dir);
        if target_dir.exists() {
            return Ok(0);
        }
        return Err(err.into());
    }

    Ok(unpacked_files)
}

#[cfg(unix)]
fn sanitize_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        if meta.is_file() {
            let mut perms = meta.permissions();
            let mode = perms.mode();
            let clean = mode & 0o777;
            if clean != mode {
                perms.set_mode(clean);
                let _ = fs::set_permissions(path, perms);
            }
        }
    }
}

#[cfg(not(unix))]
fn sanitize_file_permissions(_path: &Path) {}

fn strip_first_component_safe(path: &Path) -> Option<PathBuf> {
    let mut components = path.components();
    let first = components.next()?;
    if matches!(first, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
        return None;
    }

    let mut clean = PathBuf::new();
    for comp in components {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(clean)
}

#[cfg(target_os = "macos")]
fn try_cow_clone(src: &Path, dst: &Path) -> bool {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int};
    use std::os::unix::ffi::OsStrExt;

    extern "C" {
        fn clonefile(src: *const c_char, dst: *const c_char, flags: u32) -> c_int;
    }

    let Ok(c_src) = CString::new(src.as_os_str().as_bytes()) else {
        return false;
    };
    let Ok(c_dst) = CString::new(dst.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) == 0 }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn try_cow_clone(src: &Path, dst: &Path) -> bool {
    use std::os::raw::{c_int, c_ulong};
    use std::os::unix::io::AsRawFd;

    const FICLONE: c_ulong = 0x4004_9409;
    extern "C" {
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    }

    let Ok(src_file) = File::open(src) else {
        return false;
    };
    let Ok(dst_file) = OpenOptions::new().create_new(true).write(true).open(dst) else {
        return false;
    };
    let rc = unsafe { ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
    if rc == 0 {
        if let Ok(meta) = src_file.metadata() {
            let _ = dst_file.set_permissions(meta.permissions());
        }
        true
    } else {
        drop(dst_file);
        let _ = fs::remove_file(dst);
        false
    }
}

#[cfg(not(any(target_os = "macos", all(target_os = "linux", target_env = "gnu"))))]
fn try_cow_clone(_src: &Path, _dst: &Path) -> bool {
    false
}

pub fn cow_or_hardlink_file(src: &Path, dst: &Path) -> Result<LinkKind> {
    if let Ok(meta) = fs::symlink_metadata(dst) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(dst, perms);
        }
        fs::remove_file(dst)?;
    }
    if try_cow_clone(src, dst) {
        return Ok(LinkKind::CowReflink);
    }
    if fs::hard_link(src, dst).is_ok() {
        return Ok(LinkKind::Hardlink);
    }
    fs::copy(src, dst)?;
    Ok(LinkKind::Copy)
}

pub fn cow_reflink_or_hardlink_tree(src: &Path, dst: &Path) -> Result<LinkStats> {
    fs::create_dir_all(dst)?;
    let mut stats = LinkStats::default();
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());

        if file_type.is_dir() {
            stats += cow_reflink_or_hardlink_tree(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            stats.record(cow_or_hardlink_file(&src_path, &dst_path)?);
        }
    }
    Ok(stats)
}

pub fn hardlink_tree(src: &Path, dst: &Path) -> Result<usize> {
    Ok(cow_reflink_or_hardlink_tree(src, dst)?.total())
}

pub fn store_stats() -> Result<StoreStats> {
    let root = store_root()?;
    let mut count = 0usize;
    let mut total_bytes = 0u64;

    if root.exists() {
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if entry.file_type()?.is_dir() {
                total_bytes += dir_size(&entry.path())?;
                if !name_str.starts_with('.') {
                    count += 1;
                }
            }
        }
    }

    Ok(StoreStats {
        path: root,
        package_count: count,
        total_bytes,
    })
}

pub fn prune_store() -> Result<usize> {
    let _lock = acquire_store_lock()?;
    let root = store_root()?;
    let mut removed = 0usize;
    if root.exists() {
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                let is_internal = entry.file_name().to_string_lossy().starts_with('.');
                fs::remove_dir_all(entry.path())?;
                if !is_internal {
                    removed += 1;
                }
            }
        }
    }
    Ok(removed)
}

pub fn dir_size(path: &Path) -> Result<u64> {
    let mut size = 0u64;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_dir() {
            size += dir_size(&entry.path())?;
        } else {
            size += meta.len();
        }
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_sha512_and_sha256_sri() {
        let data = b"sage-package-manager";
        let sha512 = BASE64.encode(Sha512::digest(data));
        let sha256 = BASE64.encode(Sha256::digest(data));
        let multi = format!("sha256-{} sha512-{}", sha256, sha512);
        assert!(verify_integrity(data, Some(&multi), None).is_ok());
        assert!(verify_integrity(data, Some("sha512-invalid"), None).is_err());
    }

    #[test]
    fn rejects_path_traversal_components() {
        assert!(strip_first_component_safe(Path::new("package/../../etc/passwd")).is_none());
        assert!(strip_first_component_safe(Path::new("/etc/passwd")).is_none());
        assert_eq!(
            strip_first_component_safe(Path::new("package/dist/index.js")),
            Some(PathBuf::from("dist/index.js"))
        );
    }

    #[test]
    fn pack_respects_files_whitelist_and_npmignore() {
        let tmp = std::env::temp_dir().join("sage-pack-filter-test");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("dist")).unwrap();
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::write(tmp.join("package.json"), r#"{"name":"demo","version":"1.0.0"}"#).unwrap();
        fs::write(tmp.join("README.md"), "hi").unwrap();
        fs::write(tmp.join("dist/index.js"), "export {}").unwrap();
        fs::write(tmp.join("src/secret.ts"), "internal").unwrap();
        fs::write(tmp.join(".npmignore"), "dist/ignored.map\n").unwrap();
        fs::write(tmp.join("dist/ignored.map"), "map").unwrap();

        let (_, included) = create_filtered_tgz_from_dir(&tmp, &["dist".to_string()]).unwrap();
        assert!(included.contains(&"package.json".to_string()));
        assert!(included.contains(&"README.md".to_string()));
        assert!(included.contains(&"dist/index.js".to_string()));
        assert!(!included.contains(&"src/secret.ts".to_string()));
        assert!(!included.contains(&"dist/ignored.map".to_string()));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn streams_tgz_integrity_and_extracts_without_buffering() {
        let tmp = std::env::temp_dir().join("sage-stream-store-test");
        let _ = fs::remove_dir_all(&tmp);
        let src = tmp.join("src");
        let dst = tmp.join("store");
        let nm = tmp.join("nm");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("package.json"), r#"{"name":"stream-pkg","version":"1.0.0"}"#).unwrap();
        fs::write(src.join("index.js"), "module.exports = 42;\n").unwrap();

        let tgz_bytes = create_tgz_from_dir(&src).unwrap();
        let tgz_path = tmp.join("pkg.tgz");
        fs::write(&tgz_path, &tgz_bytes).unwrap();
        let sri = compute_file_sha512_sri(&tgz_path).unwrap();

        verify_file_integrity(&tgz_path, Some(&sri), None).unwrap();
        assert!(verify_file_integrity(&tgz_path, Some("sha512-bad=="), None).is_err());

        let count = extract_tgz_file_to_store(&tgz_path, &dst).unwrap();
        assert_eq!(count, 2);
        let link_stats = cow_reflink_or_hardlink_tree(&dst, &nm).unwrap();
        assert_eq!(link_stats.total(), 2);
        assert!(nm.join("index.js").exists());

        // Verify re-materializing over an existing target succeeds cleanly
        let link_stats_again = cow_reflink_or_hardlink_tree(&dst, &nm).unwrap();
        assert_eq!(link_stats_again.total(), 2);

        let _ = fs::remove_dir_all(&tmp);
    }
}
