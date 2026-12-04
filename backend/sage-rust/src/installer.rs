use crate::lockfile::{ImporterLock, LockedPackage, SageLock};
use crate::manifest::PackageJson;
use crate::npmrc::NpmrcConfig;
use crate::registry::RegistryClient;
use crate::resolver::{find_matching_locked_with_context, npm_range_matches};
use crate::store;
use anyhow::{Context, Result};
use colored::Colorize;
use futures::stream::{self, StreamExt};
use indicatif::{ProgressBar, ProgressStyle};
use semver::Version;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

pub async fn install_from_lockfile(
    project_dir: &Path,
    pkg_json: &PackageJson,
    lock: &SageLock,
) -> Result<()> {
    install_from_lockfile_with_full_options(project_dir, pkg_json, lock, false, false, false).await
}

pub async fn install_from_lockfile_with_options(
    project_dir: &Path,
    pkg_json: &PackageJson,
    lock: &SageLock,
    offline: bool,
    prod_only: bool,
) -> Result<()> {
    install_from_lockfile_with_full_options(project_dir, pkg_json, lock, offline, prod_only, false)
        .await
}

pub async fn install_from_lockfile_with_full_options(
    project_dir: &Path,
    pkg_json: &PackageJson,
    lock: &SageLock,
    offline: bool,
    prod_only: bool,
    shamefully_hoist: bool,
) -> Result<()> {
    let npmrc_cfg = NpmrcConfig::load(project_dir);
    let client = RegistryClient::with_npmrc(npmrc_cfg.clone())?;
    let packages: Vec<&LockedPackage> = lock
        .packages
        .values()
        .filter(|p| !(prod_only && p.is_dev))
        .collect();
    let total = packages.len();

    let reused = Arc::new(AtomicUsize::new(0));
    let downloaded = Arc::new(AtomicUsize::new(0));
    let resumed_pkgs = Arc::new(AtomicUsize::new(0));
    let downloaded_bytes = Arc::new(AtomicU64::new(0));
    let resumed_bytes = Arc::new(AtomicU64::new(0));

    let pb = ProgressBar::new(total as u64);
    pb.set_style(
        ProgressStyle::with_template(
            "Progress: resolved {len}, {msg} [{bar:24.green/dim}] {pos}/{len}",
        )
        .unwrap()
        .progress_chars("=> "),
    );

    let concurrency = 4usize;
    let project_root = project_dir.to_path_buf();
    let results = stream::iter(packages.into_iter().map(|pkg| {
        let client = client.clone();
        let pb = pb.clone();
        let project_root = project_root.clone();
        let reused = Arc::clone(&reused);
        let downloaded = Arc::clone(&downloaded);
        let resumed_pkgs = Arc::clone(&resumed_pkgs);
        let downloaded_bytes = Arc::clone(&downloaded_bytes);
        let resumed_bytes = Arc::clone(&resumed_bytes);

        async move {
            let source_kind = pkg.source_kind.as_deref().unwrap_or("registry");
            if pkg.is_workspace
                || pkg.is_local_link
                || matches!(source_kind, "workspace" | "link" | "portal" | "file")
            {
                reused.fetch_add(1, Ordering::Relaxed);
                pb.inc(1);
                return Ok::<_, anyhow::Error>(());
            }

            let store_dir = store::package_store_dir(&pkg.name, &pkg.version)?;
            if store_dir.exists() {
                reused.fetch_add(1, Ordering::Relaxed);
            } else if offline {
                anyhow::bail!(
                    "Offline cache miss: {}@{} not present in ~/.sage/store/v1",
                    pkg.name,
                    pkg.version
                );
            } else if source_kind == "tarball" {
                let rel = pkg.tarball.strip_prefix("file:").unwrap_or(&pkg.tarball).trim();
                let abs = project_root.join(rel);
                store::verify_file_integrity(&abs, pkg.integrity.as_deref(), pkg.shasum.as_deref())?;
                let _lock = store::acquire_store_lock()?;
                store::extract_tgz_file_to_store(&abs, &store_dir)?;
                reused.fetch_add(1, Ordering::Relaxed);
            } else if source_kind == "git" {
                let bytes = client.fetch_git_tarball(&pkg.tarball).await?;
                store::verify_integrity(&bytes, pkg.integrity.as_deref(), pkg.shasum.as_deref())?;
                let _lock = store::acquire_store_lock()?;
                store::extract_tgz_to_store(&bytes, &store_dir)?;
                downloaded.fetch_add(1, Ordering::Relaxed);
                downloaded_bytes.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            } else {
                let (part_path, meta_path) = store::partial_tarball_paths(&pkg.name, &pkg.version)?;
                let mut dl = client
                    .download_tarball_resumable_to_path(&pkg.tarball, &part_path, &meta_path)
                    .await?;

                if store::verify_file_integrity(
                    &dl.path,
                    pkg.integrity.as_deref(),
                    pkg.shasum.as_deref(),
                )
                .is_err()
                {
                    store::cleanup_partial(&part_path, &meta_path);
                    if dl.resumed_from_bytes > 0 {
                        dl = client
                            .download_tarball_resumable_to_path(&pkg.tarball, &part_path, &meta_path)
                            .await?;
                        store::verify_file_integrity(
                            &dl.path,
                            pkg.integrity.as_deref(),
                            pkg.shasum.as_deref(),
                        )?;
                    } else {
                        anyhow::bail!("Integrity verification failed for {}@{}", pkg.name, pkg.version);
                    }
                }

                {
                    let _lock = store::acquire_store_lock()?;
                    store::extract_tgz_file_to_store(&dl.path, &store_dir)?;
                }
                store::cleanup_partial(&part_path, &meta_path);

                downloaded.fetch_add(1, Ordering::Relaxed);
                downloaded_bytes.fetch_add(dl.downloaded_now_bytes, Ordering::Relaxed);
                if dl.resumed_from_bytes > 0 {
                    resumed_pkgs.fetch_add(1, Ordering::Relaxed);
                    resumed_bytes.fetch_add(dl.resumed_from_bytes, Ordering::Relaxed);
                }
            }

            let r = reused.load(Ordering::Relaxed);
            let d = downloaded.load(Ordering::Relaxed);
            let mb = downloaded_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0);
            // Show registry host so user knows where packages come from
            let host = pkg.tarball
                .strip_prefix("https://")
                .or_else(|| pkg.tarball.strip_prefix("http://"))
                .and_then(|s| s.split('/').next())
                .unwrap_or("registry.npmjs.org");
            pb.set_message(format!(
                "reused {r}, downloaded {d} ({mb:.1} MB) from {host}"
            ));
            pb.inc(1);
            Ok::<_, anyhow::Error>(())
        }
    }))
    .buffer_unordered(concurrency)
    .collect::<Vec<_>>()
    .await;

    pb.finish_and_clear();
    for res in results {
        res?;
    }

    let _ = store::register_project_usage(project_dir);

    let (link_stats, symlinks_created, bins_linked, ignored_builds) = link_node_modules(
        project_dir,
        pkg_json,
        lock,
        prod_only,
        shamefully_hoist,
        &npmrc_cfg,
    )?;
    let r = reused.load(Ordering::Relaxed);
    let d = downloaded.load(Ordering::Relaxed);
    let res_cnt = resumed_pkgs.load(Ordering::Relaxed);
    let mb = downloaded_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0);
    let res_mb = resumed_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0);

    let dot_bar = "•".repeat(total.min(48));
    println!(
        "Progress: resolved {}, reused {}, downloaded {}, added {} ({} cow-reflinks, {} hardlinks, {} copies, {} symlinks, {} bins)",
        total,
        r,
        d,
        total,
        link_stats.cow_reflinks,
        link_stats.hardlinks,
        link_stats.copies,
        symlinks_created,
        bins_linked
    );
    println!("Packages: {}", format!("+{}", total).green().bold());
    println!("{}", dot_bar.green());
    if res_cnt > 0 {
        println!(
            "{}",
            format!(
                "Downloaded {:.2} MB ({:.2} MB resumed across {} partial chunks) into ~/.sage/store/v1",
                mb, res_mb, res_cnt
            )
            .dimmed()
        );
    } else {
        println!(
            "{}",
            format!("Downloaded {:.2} MB into ~/.sage/store/v1", mb).dimmed()
        );
    }

    if !ignored_builds.is_empty() {
        println!(
            "{} Ignored build scripts for {} untrusted package(s): {}. Run `sage approve-builds` to trust.",
            "WARN builds".yellow().bold(),
            ignored_builds.len(),
            ignored_builds.join(", ")
        );
    }

    let ws_cfg = crate::workspace::SageWorkspaceConfig::load(project_dir);
    warn_unmet_peers(lock, prod_only, ws_cfg.strict_peer_dependencies)?;

    Ok(())
}

fn warn_unmet_peers(lock: &SageLock, prod_only: bool, strict_peers: bool) -> Result<()> {
    let mut warnings = Vec::new();
    for (pkg_key, pkg) in &lock.packages {
        if prod_only && pkg.is_dev {
            continue;
        }
        for (peer_name, peer_range) in &pkg.peer_dependencies {
            let matching = lock.packages.values().find(|cand| {
                cand.name == *peer_name
                    && Version::parse(&cand.version)
                        .map(|v| npm_range_matches(peer_range, &v))
                        .unwrap_or(false)
            });
            if matching.is_none() {
                let installed = lock
                    .packages
                    .values()
                    .find(|cand| cand.name == *peer_name)
                    .map(|cand| cand.version.as_str());
                match installed {
                    Some(ver) => warnings.push(format!(
                        "{} requires peer {}@{} (found {})",
                        pkg_key, peer_name, peer_range, ver
                    )),
                    None => warnings.push(format!(
                        "{} requires unmet peer {}@{}",
                        pkg_key, peer_name, peer_range
                    )),
                }
            }
        }
    }

    if !warnings.is_empty() {
        for msg in warnings.iter().take(6) {
            println!("{} {}", "WARN peer".yellow().bold(), msg);
        }
        if warnings.len() > 6 {
            println!(
                "{} ... and {} more peer warnings (run `sage peer-audit` for full report)",
                "WARN peer".yellow().bold(),
                warnings.len() - 6
            );
        }
        if strict_peers {
            anyhow::bail!(
                "Strict peerDependencies check failed ({} conflict(s)): {}",
                warnings.len(),
                warnings.join("; ")
            );
        }
    }

    Ok(())
}

pub fn safe_sage_id(key: &str) -> String {
    key.replace('/', "+")
}

pub fn resolve_target_pkg_dir(sage_dir: &Path, key: &str, pkg: &LockedPackage) -> PathBuf {
    let safe_id = safe_sage_id(key);
    sage_dir
        .join(safe_id)
        .join("node_modules")
        .join(&pkg.name)
}

fn resolve_exact_or_fallback<'a>(
    lock: &'a SageLock,
    exact_key: Option<&String>,
    name: &str,
    range: &str,
    context_deps: &BTreeMap<String, String>,
) -> Option<(String, &'a LockedPackage)> {
    if let Some(k) = exact_key {
        if let Some(pkg) = lock.packages.get(k) {
            return Some((k.clone(), pkg));
        }
    }
    find_matching_locked_with_context(lock, name, range, context_deps)
}

fn link_node_modules(
    project_dir: &Path,
    pkg_json: &PackageJson,
    lock: &SageLock,
    prod_only: bool,
    shamefully_hoist: bool,
    npmrc_cfg: &NpmrcConfig,
) -> Result<(store::LinkStats, usize, usize, Vec<String>)> {
    let nm_dir = project_dir.join("node_modules");
    let sage_dir = nm_dir.join(".sage");
    let bin_dir = nm_dir.join(".bin");
    let ws_cfg = crate::workspace::SageWorkspaceConfig::load(project_dir);

    fs::create_dir_all(&sage_dir)?;
    fs::create_dir_all(&bin_dir)?;

    let mut total_link_stats = store::LinkStats::default();
    let mut symlinks_created = 0usize;
    let mut bins_linked = 0usize;

    let active_pkgs: Vec<(&String, &LockedPackage)> = lock
        .packages
        .iter()
        .filter(|(_, p)| !(prod_only && p.is_dev))
        .collect();

    let expected_sage_ids: HashSet<String> = active_pkgs
        .iter()
        .map(|(k, _)| safe_sage_id(k))
        .collect();

    if let Ok(entries) = fs::read_dir(&sage_dir) {
        for entry in entries.flatten() {
            let dir_name = entry.file_name().to_string_lossy().to_string();
            if dir_name == "patches-work" {
                continue;
            }
            if !expected_sage_ids.contains(&dir_name) {
                let p = entry.path();
                if p.is_dir() {
                    let _ = fs::remove_dir_all(p);
                } else {
                    let _ = fs::remove_file(p);
                }
            }
        }
    }

    let mut pending_hooks: Vec<(PathBuf, &LockedPackage)> = Vec::new();
    let mut ignored_builds: Vec<String> = Vec::new();

    // 1. Incrementally CoW-reflink/hardlink (or symlink local workspaces/links) into node_modules/.sage/<id>/node_modules/<name>
    for (key, pkg) in &active_pkgs {
        let target_pkg_dir = resolve_target_pkg_dir(&sage_dir, key, pkg);
        let source_kind = pkg.source_kind.as_deref().unwrap_or("registry");

        let pkg_key = format!("{}@{}", pkg.name, pkg.version);
        let patch_rel = ws_cfg
            .patch_for(pkg_json, *key, &pkg_key, &pkg.name)
            .or(pkg.patch_path.as_deref());
        let is_trusted = ws_cfg.is_trusted_build(&pkg.name, pkg_json);

        if pkg.is_workspace
            || pkg.is_local_link
            || matches!(source_kind, "link" | "portal" | "workspace")
        {
            if let Some(ws_rel) = &pkg.workspace_path {
                let raw_path = Path::new(ws_rel);
                let joined = if raw_path.is_absolute() {
                    raw_path.to_path_buf()
                } else {
                    project_dir.join(raw_path)
                };
                let ws_abs = fs::canonicalize(&joined).unwrap_or(joined);
                if let Some(parent) = target_pkg_dir.parent() {
                    fs::create_dir_all(parent)?;
                }
                if ensure_dir_symlink(&ws_abs, &target_pkg_dir)? {
                    symlinks_created += 1;
                }
            }
            continue;
        }

        let source_tree_dir = if source_kind == "file" {
            let Some(rel) = &pkg.workspace_path else {
                continue;
            };
            project_dir.join(rel)
        } else {
            store::package_store_dir(&pkg.name, &pkg.version)?
        };

        let has_install_script = pkg.has_install_script || source_tree_dir.join("binding.gyp").exists();
        if has_install_script && !is_trusted && !ignored_builds.contains(&pkg.name) {
            ignored_builds.push(pkg.name.clone());
        }
        let needs_hook = has_install_script && is_trusted;

        let already_materialized = target_pkg_dir.join("package.json").exists()
            && patch_rel.is_none()
            && !needs_hook;

        if !already_materialized {
            if target_pkg_dir.exists() {
                let _ = fs::remove_dir_all(&target_pkg_dir);
            }
            if source_tree_dir.is_dir() {
                total_link_stats +=
                    store::cow_reflink_or_hardlink_tree(&source_tree_dir, &target_pkg_dir)?;
            }

            if let Some(patch_rel) = patch_rel {
                let canon_root =
                    fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
                let patch_candidate = project_dir.join(patch_rel);
                let canon_patch = fs::canonicalize(&patch_candidate).with_context(|| {
                    format!("Declared patch file '{}' for {} not found", patch_rel, pkg_key)
                })?;
                if !canon_patch.starts_with(&canon_root) {
                    anyhow::bail!(
                        "Unsafe patch path '{}' for {} escapes project directory",
                        patch_rel,
                        pkg_key
                    );
                }
                crate::enterprise::apply_unified_patch(&target_pkg_dir, &canon_patch)?;
            }

            if needs_hook {
                pending_hooks.push((target_pkg_dir, pkg));
            }
        }
    }

    // 2. Incrementally link transitive dependencies inside each isolated .sage/<id>/node_modules/
    for (key, pkg) in &active_pkgs {
        let safe_id = safe_sage_id(key);
        let isolated_nm = sage_dir.join(&safe_id).join("node_modules");
        fs::create_dir_all(&isolated_nm)?;

        let mut expected_isolated = HashSet::new();
        expected_isolated.insert(pkg.name.clone());

        let mut context_deps = BTreeMap::new();
        for (dn, dr) in pkg
            .dependencies
            .iter()
            .chain(pkg.optional_dependencies.iter())
            .chain(pkg.peer_dependencies.iter())
        {
            context_deps.insert(dn.clone(), dr.clone());
        }

        for (dep_name, dep_range) in pkg
            .dependencies
            .iter()
            .chain(pkg.optional_dependencies.iter())
            .chain(pkg.peer_dependencies.iter())
        {
            let exact_key = pkg
                .resolved_dependencies
                .get(dep_name)
                .or_else(|| pkg.resolved_optional_dependencies.get(dep_name))
                .or_else(|| pkg.resolved_peer_dependencies.get(dep_name));
            if let Some((dep_key, dep_pkg)) =
                resolve_exact_or_fallback(lock, exact_key, dep_name, dep_range, &context_deps)
            {
                if prod_only && dep_pkg.is_dev {
                    continue;
                }
                if dep_name == &pkg.name {
                    continue;
                }
                expected_isolated.insert(dep_name.clone());
                let src_dir = resolve_target_pkg_dir(&sage_dir, &dep_key, dep_pkg);
                let link_path = isolated_nm.join(dep_name);
                if let Some(parent) = link_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                if ensure_dir_symlink(&src_dir, &link_path)? {
                    symlinks_created += 1;
                }
            }
        }

        prune_stale_nm_entries(&isolated_nm, &expected_isolated);
    }

    // 3. Reconcile root node_modules/<name>, hoisted packages, and .bin executables
    let mut root_roots: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in pkg_json
        .dependencies
        .iter()
        .chain(pkg_json.optional_dependencies.iter())
    {
        root_roots.insert(k.clone(), v.clone());
    }
    if !prod_only {
        for (k, v) in &pkg_json.dev_dependencies {
            root_roots.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    let mut extra_hoists: Vec<(&String, &LockedPackage)> = Vec::new();
    let mut hoisted_names: HashSet<String> = root_roots.keys().cloned().collect();
    for (key, pkg) in &active_pkgs {
        if hoisted_names.contains(&pkg.name) {
            continue;
        }
        if shamefully_hoist
            || npmrc_cfg.should_public_hoist(&pkg.name)
            || ws_cfg.should_public_hoist(&pkg.name)
        {
            hoisted_names.insert(pkg.name.clone());
            extra_hoists.push((key, pkg));
        }
    }

    let root_exact = lock
        .importers
        .get(".")
        .map(|i| &i.resolved_dependencies)
        .filter(|m| !m.is_empty())
        .unwrap_or(&lock.resolved_root_dependencies);

    let (root_syms, root_bins) = reconcile_importer_nm(
        &nm_dir,
        &sage_dir,
        &bin_dir,
        &root_roots,
        root_exact,
        &extra_hoists,
        lock,
        prod_only,
        true,
    )?;
    symlinks_created += root_syms;
    bins_linked += root_bins;

    // 4. Link per-workspace node_modules/ for every workspace importer in lock.importers
    for (importer_rel, imp) in &lock.importers {
        if importer_rel == "." {
            continue;
        }
        let ws_dir = project_dir.join(importer_rel);
        if !ws_dir.is_dir() {
            continue;
        }
        let ws_nm_dir = ws_dir.join("node_modules");
        let ws_bin_dir = ws_nm_dir.join(".bin");
        fs::create_dir_all(&ws_nm_dir)?;
        fs::create_dir_all(&ws_bin_dir)?;

        let ws_roots = collect_importer_roots(imp, prod_only);
        let (ws_syms, ws_bins) = reconcile_importer_nm(
            &ws_nm_dir,
            &sage_dir,
            &ws_bin_dir,
            &ws_roots,
            &imp.resolved_dependencies,
            &[],
            lock,
            prod_only,
            false,
        )?;
        symlinks_created += ws_syms;
        bins_linked += ws_bins;
    }

    // 5. Run trusted lifecycle scripts AFTER transitive node_modules and .bin links are ready
    for (target_pkg_dir, pkg) in pending_hooks {
        crate::enterprise::run_trusted_lifecycle_with_options(
            &target_pkg_dir,
            &bin_dir,
            Some(project_dir),
            pkg.source_kind.as_deref(),
        )?;
    }

    Ok((total_link_stats, symlinks_created, bins_linked, ignored_builds))
}

fn collect_importer_roots(imp: &ImporterLock, prod_only: bool) -> BTreeMap<String, String> {
    let mut roots = BTreeMap::new();
    for (k, v) in imp
        .dependencies
        .iter()
        .chain(imp.optional_dependencies.iter())
    {
        roots.insert(k.clone(), v.clone());
    }
    if !prod_only {
        for (k, v) in &imp.dev_dependencies {
            roots.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    roots
}

#[allow(clippy::too_many_arguments)]
fn reconcile_importer_nm(
    nm_dir: &Path,
    sage_dir: &Path,
    bin_dir: &Path,
    roots: &BTreeMap<String, String>,
    exact_edges: &BTreeMap<String, String>,
    extra_hoists: &[(&String, &LockedPackage)],
    lock: &SageLock,
    prod_only: bool,
    preserve_sage_dir: bool,
) -> Result<(usize, usize)> {
    let mut symlinks_created = 0usize;
    let mut bins_linked = 0usize;
    let mut expected_names: HashSet<String> = HashSet::new();
    let mut expected_bins: HashSet<String> = HashSet::new();
    if preserve_sage_dir {
        expected_names.insert(".sage".to_string());
    }
    expected_names.insert(".bin".to_string());

    for (name, range) in roots {
        if let Some((match_key, pkg)) =
            resolve_exact_or_fallback(lock, exact_edges.get(name), name, range, roots)
        {
            if prod_only && pkg.is_dev {
                continue;
            }
            expected_names.insert(name.clone());
            let src_dir = resolve_target_pkg_dir(sage_dir, &match_key, pkg);
            let dst_link = nm_dir.join(name);
            if let Some(parent) = dst_link.parent() {
                fs::create_dir_all(parent)?;
            }
            if ensure_dir_symlink(&src_dir, &dst_link)? {
                symlinks_created += 1;
            }

            for (bin_name, rel_bin) in &pkg.bin {
                let clean_rel = rel_bin.trim_start_matches("./");
                let bin_target = src_dir.join(clean_rel);
                if bin_target.exists() {
                    expected_bins.insert(bin_name.clone());
                    let bin_link = bin_dir.join(bin_name);
                    if ensure_file_symlink(&bin_target, &bin_link)? {
                        set_executable(&bin_target)?;
                        write_windows_bin_shims(bin_dir, bin_name, &bin_target)?;
                        bins_linked += 1;
                    }
                }
            }
        }
    }

    for (match_key, pkg) in extra_hoists {
        if prod_only && pkg.is_dev {
            continue;
        }
        expected_names.insert(pkg.name.clone());
        let src_dir = resolve_target_pkg_dir(sage_dir, match_key, pkg);
        let dst_link = nm_dir.join(&pkg.name);
        if let Some(parent) = dst_link.parent() {
            fs::create_dir_all(parent)?;
        }
        if ensure_dir_symlink(&src_dir, &dst_link)? {
            symlinks_created += 1;
        }
        for (bin_name, rel_bin) in &pkg.bin {
            let clean_rel = rel_bin.trim_start_matches("./");
            let bin_target = src_dir.join(clean_rel);
            if bin_target.exists() && !expected_bins.contains(bin_name) {
                expected_bins.insert(bin_name.clone());
                let bin_link = bin_dir.join(bin_name);
                if ensure_file_symlink(&bin_target, &bin_link)? {
                    set_executable(&bin_target)?;
                    write_windows_bin_shims(bin_dir, bin_name, &bin_target)?;
                    bins_linked += 1;
                }
            }
        }
    }

    prune_stale_nm_entries(nm_dir, &expected_names);
    prune_stale_bins(bin_dir, &expected_bins);
    Ok((symlinks_created, bins_linked))
}

fn prune_stale_nm_entries(nm_dir: &Path, expected_names: &HashSet<String>) {
    let Ok(entries) = fs::read_dir(nm_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name().to_string_lossy().to_string();
        if file_name == ".sage" || file_name == ".bin" {
            if !expected_names.contains(&file_name) {
                let _ = fs::remove_dir_all(entry.path());
            }
            continue;
        }
        let path = entry.path();
        if file_name.starts_with('@') {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                if let Ok(sub_entries) = fs::read_dir(&path) {
                    let mut remaining = 0usize;
                    for sub in sub_entries.flatten() {
                        let scoped_name = format!("{}/{}", file_name, sub.file_name().to_string_lossy());
                        if !expected_names.contains(&scoped_name) {
                            remove_entry_path(&sub.path());
                        } else {
                            remaining += 1;
                        }
                    }
                    if remaining == 0 {
                        let _ = fs::remove_dir(&path);
                    }
                }
                continue;
            }
        }
        if !expected_names.contains(&file_name) {
            remove_entry_path(&path);
        }
    }
}

fn prune_stale_bins(bin_dir: &Path, expected_bins: &HashSet<String>) {
    let Ok(entries) = fs::read_dir(bin_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let base = name
            .strip_suffix(".cmd")
            .or_else(|| name.strip_suffix(".ps1"))
            .unwrap_or(&name);
        if !expected_bins.contains(base) {
            remove_entry_path(&entry.path());
        }
    }
}

fn remove_entry_path(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            let _ = fs::remove_dir_all(path);
        } else {
            let _ = fs::remove_file(path);
            #[cfg(windows)]
            let _ = fs::remove_dir(path);
        }
    }
}

fn link_already_points_to(dst: &Path, expected_src: &Path) -> bool {
    let Ok(existing_target) = fs::read_link(dst) else {
        return false;
    };
    if existing_target == expected_src {
        return true;
    }
    match (fs::canonicalize(&existing_target), fs::canonicalize(expected_src)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

#[cfg(unix)]
fn ensure_dir_symlink(src: &Path, dst: &Path) -> Result<bool> {
    if fs::symlink_metadata(dst).is_ok() {
        if link_already_points_to(dst, src) {
            return Ok(false);
        }
        remove_entry_path(dst);
    }
    std::os::unix::fs::symlink(src, dst)?;
    Ok(true)
}

#[cfg(unix)]
fn ensure_file_symlink(src: &Path, dst: &Path) -> Result<bool> {
    ensure_dir_symlink(src, dst)
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(perms.mode() | 0o755);
    fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(unix)]
fn write_windows_bin_shims(_bin_dir: &Path, _bin_name: &str, _bin_target: &Path) -> Result<()> {
    Ok(())
}

#[cfg(windows)]
fn ensure_dir_symlink(src: &Path, dst: &Path) -> Result<bool> {
    if fs::symlink_metadata(dst).is_ok() {
        if link_already_points_to(dst, src) {
            return Ok(false);
        }
        remove_entry_path(dst);
    }
    if std::os::windows::fs::symlink_dir(src, dst).is_ok() {
        return Ok(true);
    }
    // Fallback for unprivileged Windows environments: NTFS directory junction via mklink /J
    let junction = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(dst)
        .arg(src)
        .output();
    if let Ok(out) = junction {
        if out.status.success() {
            return Ok(true);
        }
    }
    // Last-resort CoW/hardlink/copy tree so installs never fail on non-NTFS volumes
    store::cow_reflink_or_hardlink_tree(src, dst)?;
    Ok(true)
}

#[cfg(windows)]
fn ensure_file_symlink(src: &Path, dst: &Path) -> Result<bool> {
    if fs::symlink_metadata(dst).is_ok() {
        if link_already_points_to(dst, src) {
            return Ok(false);
        }
        remove_entry_path(dst);
    }
    if std::os::windows::fs::symlink_file(src, dst).is_ok() {
        return Ok(true);
    }
    if fs::hard_link(src, dst).is_ok() {
        return Ok(true);
    }
    fs::copy(src, dst)?;
    Ok(true)
}

#[cfg(windows)]
fn set_executable(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(windows)]
fn write_windows_bin_shims(bin_dir: &Path, bin_name: &str, bin_target: &Path) -> Result<()> {
    let target_str = bin_target.to_string_lossy();
    let cmd_body = format!(
        "@ECHO off\r\nGOTO :start\r\n:find_dp0\r\nSET dp0=%~dp0\r\nEXIT /b\r\n:start\r\nSETLOCAL\r\nCALL :find_dp0\r\nnode \"{}\" %*\r\n",
        target_str
    );
    let ps1_body = format!(
        "#!/usr/bin/env pwsh\n& node \"{}\" $args\nexit $LASTEXITCODE\n",
        target_str
    );
    fs::write(bin_dir.join(format!("{}.cmd", bin_name)), cmd_body)?;
    fs::write(bin_dir.join(format!("{}.ps1", bin_name)), ps1_body)?;
    Ok(())
}
