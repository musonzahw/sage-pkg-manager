use crate::enterprise::discover_workspaces;
use crate::lockfile::{ImporterLock, LockedPackage, SageLock};
use crate::manifest::{self, PackageJson};
use crate::registry::{
    is_git_spec, is_version_older_than_cooldown, RegistryClient, RegistryPackage,
};
use crate::store;
use crate::workspace::SageWorkspaceConfig;
use anyhow::Result;
use colored::Colorize;
use futures::stream::{self, StreamExt};
use indicatif::{ProgressBar, ProgressStyle};
use semver::{Comparator, Op, Prerelease, Version, VersionReq};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const MAX_RESOLVED_PACKAGES: usize = 5000;

#[derive(Clone, Hash, Eq, PartialEq)]
struct ResolveTask {
    name: String,
    range: String,
    optional: bool,
    is_dev: bool,
    base_dir: PathBuf,
    peer_scope: BTreeMap<String, String>,
}

pub fn pick_best_version(
    meta: &RegistryPackage,
    range: &str,
    min_age_minutes: u64,
) -> Option<String> {
    let trimmed = range.trim();
    if let Some(tag_ver) = meta.dist_tags.get(trimmed) {
        if is_version_older_than_cooldown(meta, tag_ver, min_age_minutes, None) {
            return Some(tag_ver.clone());
        }
    }
    let effective_range = if trimmed == "latest" { "*" } else { trimmed };
    meta.versions
        .keys()
        .filter_map(|v| Version::parse(v).ok().map(|parsed| (v, parsed)))
        .filter(|(raw, parsed)| {
            npm_range_matches(effective_range, parsed)
                && is_version_older_than_cooldown(meta, raw, min_age_minutes, None)
        })
        .max_by(|a, b| a.1.cmp(&b.1))
        .map(|(raw, _)| raw.clone())
}

pub fn is_bare_protocol_or_path_spec(spec: &str) -> bool {
    let t = spec.trim();
    t.starts_with("./")
        || t.starts_with("../")
        || t.starts_with('/')
        || t.starts_with("file:")
        || t.starts_with("link:")
        || t.starts_with("portal:")
        || t.starts_with("patch:")
        || t.starts_with("npm:")
        || t.starts_with("workspace:")
        || t.starts_with("github:")
        || t.starts_with("gitlab:")
        || t.starts_with("bitbucket:")
        || t.starts_with("git+")
        || t.starts_with("ssh://")
        || t.starts_with("git://")
        || t.starts_with("https://")
        || t.starts_with("http://")
        || t.ends_with(".tgz")
        || t.ends_with(".tar.gz")
}

pub fn parse_package_spec(spec: &str) -> (String, Option<String>) {
    let t = spec.trim();
    if is_bare_protocol_or_path_spec(t) {
        return (t.to_string(), None);
    }

    if let Some(stripped) = t.strip_prefix('@') {
        if let Some(idx) = stripped.find('@') {
            let split_at = idx + 1;
            return (
                t[..split_at].to_string(),
                Some(t[split_at + 1..].to_string()),
            );
        }
        return (t.to_string(), None);
    }

    if let Some((name, range)) = t.split_once('@') {
        (name.to_string(), Some(range.to_string()))
    } else {
        (t.to_string(), None)
    }
}

pub fn parse_patch_protocol(spec: &str) -> Option<(String, String, Option<String>)> {
    let rest = spec.trim().strip_prefix("patch:")?.trim();
    let (locator, patch_path) = match rest.rsplit_once('#') {
        Some((loc, p)) if !p.trim().is_empty() => (loc.trim(), Some(p.trim().to_string())),
        _ => (rest, None),
    };
    let decoded_locator = locator.replace("%3A", ":").replace("%3a", ":");
    let (raw_name, raw_range) = if let Some(after_at) = decoded_locator.strip_prefix('@') {
        if let Some(idx) = after_at.find('@') {
            let split_at = idx + 1;
            (
                decoded_locator[..split_at].to_string(),
                decoded_locator[split_at + 1..].to_string(),
            )
        } else {
            (decoded_locator, "*".to_string())
        }
    } else if let Some((n, r)) = decoded_locator.split_once('@') {
        (n.to_string(), r.to_string())
    } else {
        (decoded_locator, "*".to_string())
    };
    let clean_range = raw_range
        .strip_prefix("npm:")
        .unwrap_or(&raw_range)
        .trim()
        .to_string();
    let effective_range = if clean_range.is_empty() {
        "*".to_string()
    } else {
        clean_range
    };
    Some((raw_name, effective_range, patch_path))
}

fn resolve_npm_alias(name: &str, range: &str) -> (String, String) {
    if let Some(rest) = range.strip_prefix("npm:") {
        let (target_name, target_range) = parse_package_spec(rest);
        return (target_name, target_range.unwrap_or_else(|| "*".to_string()));
    }
    (name.to_string(), range.to_string())
}

fn resolve_catalog_range(
    pkg_json: &PackageJson,
    ws_cfg: &SageWorkspaceConfig,
    pkg_name: &str,
    range: &str,
) -> String {
    if let Some(cat_name) = range.strip_prefix("catalog:") {
        let trimmed = cat_name.trim();
        if trimmed.is_empty() || trimmed == "default" {
            if let Some(v) = pkg_json
                .catalog
                .get(pkg_name)
                .or_else(|| ws_cfg.catalog.get(pkg_name))
            {
                return v.clone();
            }
        }
        if let Some(group) = pkg_json.catalogs.get(trimmed) {
            if let Some(v) = group.get(pkg_name) {
                return v.clone();
            }
        }
        if let Some(group) = ws_cfg.catalogs.get(trimmed) {
            if let Some(v) = group.get(pkg_name) {
                return v.clone();
            }
        }
    }
    range.to_string()
}

fn host_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    }
}

fn host_cpu() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "x86" => "ia32",
        other => other,
    }
}

fn is_platform_compatible(allowed_os: &[String], allowed_cpu: &[String]) -> bool {
    let os_ok = matches_platform_list(allowed_os, host_os());
    let cpu_ok = matches_platform_list(allowed_cpu, host_cpu());
    os_ok && cpu_ok
}

fn matches_platform_list(list: &[String], current: &str) -> bool {
    if list.is_empty() {
        return true;
    }
    let has_positive = list.iter().any(|x| !x.starts_with('!'));
    let blocked = list
        .iter()
        .any(|x| x.strip_prefix('!').is_some_and(|v| v == current));
    if blocked {
        return false;
    }
    if !has_positive {
        return true;
    }
    list.iter().any(|x| x == current)
}

fn extract_bin_map(pkg_name: &str, bin_val: &Option<serde_json::Value>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    match bin_val {
        Some(serde_json::Value::String(path)) => {
            let cmd = pkg_name.rsplit('/').next().unwrap_or(pkg_name);
            map.insert(cmd.to_string(), path.clone());
        }
        Some(serde_json::Value::Object(obj)) => {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    map.insert(k.clone(), s.to_string());
                }
            }
        }
        _ => {}
    }
    map
}

fn extract_license(val: &Option<serde_json::Value>) -> Option<String> {
    match val {
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(serde_json::Value::Object(obj)) => obj
            .get("type")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        _ => None,
    }
}

fn apply_override(
    pkg_json: &PackageJson,
    ws_cfg: &SageWorkspaceConfig,
    parent: Option<&str>,
    name: &str,
    range: &str,
) -> String {
    if let Some(p) = parent {
        let scoped_key = format!("{}>{}", p, name);
        if let Some(ov) = pkg_json
            .overrides
            .get(&scoped_key)
            .or_else(|| pkg_json.resolutions.get(&scoped_key))
            .or_else(|| ws_cfg.overrides.get(&scoped_key))
        {
            return ov.clone();
        }
    }
    if let Some(ov) = pkg_json
        .overrides
        .get(name)
        .or_else(|| pkg_json.resolutions.get(name))
        .or_else(|| ws_cfg.overrides.get(name))
    {
        return ov.clone();
    }
    range.to_string()
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResolveStats {
    pub total_packages: usize,
    pub reused_from_lockfile: usize,
    pub newly_resolved: usize,
}

fn looks_like_semver_range(range: &str) -> bool {
    let t = range.trim();
    if t.is_empty() || t == "*" || t == "x" || t == "X" {
        return true;
    }
    t.chars().any(|c| c.is_ascii_digit())
}

fn compute_peer_id_from_map(
    pkg_json: &PackageJson,
    ws_cfg: &SageWorkspaceConfig,
    pkg_name: &str,
    peer_deps: &BTreeMap<String, String>,
    peer_scope: &BTreeMap<String, String>,
) -> Option<String> {
    let mut parts = Vec::new();
    for (peer_name, _peer_range) in peer_deps {
        let (real_name, _) = resolve_npm_alias(peer_name, _peer_range);
        if let Some(scoped_range) = peer_scope.get(&real_name) {
            let final_range =
                apply_override(pkg_json, ws_cfg, Some(pkg_name), &real_name, scoped_range);
            parts.push(format!("{}@{}", real_name, final_range.replace(' ', "")));
        }
    }
    parts.sort();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(","))
    }
}

fn find_reusable_locked_node<'a>(
    prev_lock: &'a SageLock,
    pkg_json: &PackageJson,
    ws_cfg: &SageWorkspaceConfig,
    task: &ResolveTask,
) -> Option<(String, &'a LockedPackage)> {
    if !looks_like_semver_range(&task.range) {
        return None;
    }
    let mut candidates: Vec<(&String, &LockedPackage, Version)> = prev_lock
        .packages
        .iter()
        .filter(|(_, p)| {
            p.source_kind.as_deref().unwrap_or("registry") == "registry"
                && p.name == task.name
                && !p.tarball.is_empty()
        })
        .filter_map(|(k, p)| Version::parse(&p.version).ok().map(|v| (k, p, v)))
        .filter(|(_, p, v)| {
            if !npm_range_matches(&task.range, v) {
                return false;
            }
            if p.peer_dependencies.is_empty() && p.peer_id.is_none() {
                return true;
            }
            let expected_peer_id = compute_peer_id_from_map(
                pkg_json,
                ws_cfg,
                &p.name,
                &p.peer_dependencies,
                &task.peer_scope,
            );
            p.peer_id == expected_peer_id || (p.peer_id.is_none() && expected_peer_id.is_none())
        })
        .collect();

    candidates.sort_by(|a, b| b.2.cmp(&a.2));
    candidates
        .into_iter()
        .next()
        .map(|(k, p, _)| (k.clone(), p))
}

pub async fn resolve_graph(
    project_dir: &Path,
    pkg_json: &PackageJson,
    client: &RegistryClient,
) -> Result<SageLock> {
    resolve_graph_with_options(project_dir, pkg_json, client, false).await
}

fn format_recorded_range(declared_name: &str, real_name: &str, final_range: &str) -> String {
    if declared_name != real_name && !final_range.starts_with("npm:") {
        format!("npm:{}@{}", real_name, final_range)
    } else {
        final_range.to_string()
    }
}

fn format_local_relative(project_dir: &Path, target: &Path) -> String {
    let canon_root = fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
    let canon_target = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    canon_target
        .strip_prefix(&canon_root)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| canon_target.to_string_lossy().to_string())
}

pub async fn resolve_graph_with_options(
    project_dir: &Path,
    pkg_json: &PackageJson,
    client: &RegistryClient,
    prod_only: bool,
) -> Result<SageLock> {
    let (lock, _) =
        resolve_graph_with_lockfile(project_dir, pkg_json, client, prod_only, None, false).await?;
    Ok(lock)
}

pub async fn resolve_graph_with_lockfile(
    project_dir: &Path,
    pkg_json: &PackageJson,
    client: &RegistryClient,
    prod_only: bool,
    existing_lock: Option<&SageLock>,
    refresh: bool,
) -> Result<(SageLock, ResolveStats)> {
    let ws_cfg = SageWorkspaceConfig::load(project_dir);
    let workspaces = discover_workspaces(project_dir, pkg_json);
    let mut stats = ResolveStats::default();
    let prev_lock = if refresh { None } else { existing_lock };

    let mut importers: BTreeMap<String, ImporterLock> = BTreeMap::new();
    let mut root_importer = ImporterLock::default();

    let mut root_peer_scope: BTreeMap<String, String> = BTreeMap::new();
    for (name, range) in pkg_json
        .dependencies
        .iter()
        .chain(if prod_only { None } else { Some(&pkg_json.dev_dependencies) }.into_iter().flatten())
        .chain(pkg_json.optional_dependencies.iter())
    {
        let (real_name, real_range) = resolve_npm_alias(name, range);
        let cat_range = resolve_catalog_range(pkg_json, &ws_cfg, &real_name, &real_range);
        let final_range = apply_override(pkg_json, &ws_cfg, None, &real_name, &cat_range);
        root_peer_scope.insert(real_name, final_range);
    }

    let mut frontier: Vec<ResolveTask> = Vec::new();
    for (name, range) in &pkg_json.dependencies {
        let (real_name, real_range) = resolve_npm_alias(name, range);
        let cat_range = resolve_catalog_range(pkg_json, &ws_cfg, &real_name, &real_range);
        let final_range = apply_override(pkg_json, &ws_cfg, None, &real_name, &cat_range);
        root_importer.dependencies.insert(name.clone(), range.clone());
        frontier.push(ResolveTask {
            name: real_name,
            range: final_range,
            optional: false,
            is_dev: false,
            base_dir: project_dir.to_path_buf(),
            peer_scope: root_peer_scope.clone(),
        });
    }
    if !prod_only {
        for (name, range) in &pkg_json.dev_dependencies {
            let (real_name, real_range) = resolve_npm_alias(name, range);
            let cat_range = resolve_catalog_range(pkg_json, &ws_cfg, &real_name, &real_range);
            let final_range = apply_override(pkg_json, &ws_cfg, None, &real_name, &cat_range);
            root_importer.dev_dependencies.insert(name.clone(), range.clone());
            frontier.push(ResolveTask {
                name: real_name,
                range: final_range,
                optional: false,
                is_dev: true,
                base_dir: project_dir.to_path_buf(),
                peer_scope: root_peer_scope.clone(),
            });
        }
    }
    for (name, range) in &pkg_json.optional_dependencies {
        let (real_name, real_range) = resolve_npm_alias(name, range);
        let cat_range = resolve_catalog_range(pkg_json, &ws_cfg, &real_name, &real_range);
        let final_range = apply_override(pkg_json, &ws_cfg, None, &real_name, &cat_range);
        root_importer
            .optional_dependencies
            .insert(name.clone(), range.clone());
        frontier.push(ResolveTask {
            name: real_name,
            range: final_range,
            optional: true,
            is_dev: false,
            base_dir: project_dir.to_path_buf(),
            peer_scope: root_peer_scope.clone(),
        });
    }
    importers.insert(".".to_string(), root_importer);

    // Record and enqueue every monorepo workspace package as an importer
    let mut ws_list: Vec<_> = workspaces.values().cloned().collect();
    ws_list.sort_by(|a, b| a.name.cmp(&b.name));
    for ws in &ws_list {
        let rel_path = ws
            .dir
            .strip_prefix(project_dir)
            .unwrap_or(&ws.dir)
            .to_string_lossy()
            .to_string();

        let mut ws_peer_scope = root_peer_scope.clone();
        for (dep_name, dep_range) in ws
            .manifest
            .dependencies
            .iter()
            .chain(if prod_only { None } else { Some(&ws.manifest.dev_dependencies) }.into_iter().flatten())
            .chain(ws.manifest.optional_dependencies.iter())
        {
            let (real_name, real_range) = resolve_npm_alias(dep_name, dep_range);
            let cat_range = resolve_catalog_range(pkg_json, &ws_cfg, &real_name, &real_range);
            let final_range =
                apply_override(pkg_json, &ws_cfg, Some(&ws.name), &real_name, &cat_range);
            ws_peer_scope.insert(real_name, final_range);
        }

        let mut ws_importer = ImporterLock::default();
        for (dep_name, dep_range) in &ws.manifest.dependencies {
            ws_importer
                .dependencies
                .insert(dep_name.clone(), dep_range.clone());
            let (real_name, real_range) = resolve_npm_alias(dep_name, dep_range);
            let cat_range = resolve_catalog_range(pkg_json, &ws_cfg, &real_name, &real_range);
            let final_range =
                apply_override(pkg_json, &ws_cfg, Some(&ws.name), &real_name, &cat_range);
            frontier.push(ResolveTask {
                name: real_name,
                range: final_range,
                optional: false,
                is_dev: false,
                base_dir: ws.dir.clone(),
                peer_scope: ws_peer_scope.clone(),
            });
        }
        if !prod_only {
            for (dep_name, dep_range) in &ws.manifest.dev_dependencies {
                ws_importer
                    .dev_dependencies
                    .insert(dep_name.clone(), dep_range.clone());
                let (real_name, real_range) = resolve_npm_alias(dep_name, dep_range);
                let cat_range = resolve_catalog_range(pkg_json, &ws_cfg, &real_name, &real_range);
                let final_range =
                    apply_override(pkg_json, &ws_cfg, Some(&ws.name), &real_name, &cat_range);
                frontier.push(ResolveTask {
                    name: real_name,
                    range: final_range,
                    optional: false,
                    is_dev: true,
                    base_dir: ws.dir.clone(),
                    peer_scope: ws_peer_scope.clone(),
                });
            }
        }
        for (dep_name, dep_range) in &ws.manifest.optional_dependencies {
            ws_importer
                .optional_dependencies
                .insert(dep_name.clone(), dep_range.clone());
            let (real_name, real_range) = resolve_npm_alias(dep_name, dep_range);
            let cat_range = resolve_catalog_range(pkg_json, &ws_cfg, &real_name, &real_range);
            let final_range =
                apply_override(pkg_json, &ws_cfg, Some(&ws.name), &real_name, &cat_range);
            frontier.push(ResolveTask {
                name: real_name,
                range: final_range,
                optional: true,
                is_dev: false,
                base_dir: ws.dir.clone(),
                peer_scope: ws_peer_scope.clone(),
            });
        }
        importers.insert(rel_path, ws_importer);
    }

    let mut merged_overrides = ws_cfg.overrides.clone();
    merged_overrides.extend(pkg_json.overrides.clone());

    let mut lock = SageLock {
        lockfile_version: 2,
        root_dependencies: pkg_json
            .dependencies
            .iter()
            .chain(if prod_only { None } else { Some(&pkg_json.dev_dependencies) }.into_iter().flatten())
            .chain(pkg_json.optional_dependencies.iter())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        resolved_root_dependencies: BTreeMap::new(),
        importers,
        overrides: merged_overrides,
        packages: BTreeMap::new(),
    };

    let mut visited_specs: HashSet<(String, String, bool, BTreeMap<String, String>)> = HashSet::new();
    let mut inline_patches: BTreeMap<(String, String), String> = BTreeMap::new();

    // Live resolve progress — pnpm-style "resolved N, reused N, downloaded N"
    let resolved_count = Arc::new(AtomicUsize::new(0));
    let reused_count   = Arc::new(AtomicUsize::new(stats.reused_from_lockfile));

    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template("{spinner:.green} {msg}")
            .unwrap()
            .tick_strings(&["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]),
    );
    pb.enable_steady_tick(std::time::Duration::from_millis(100));
    pb.set_message(format!(
        "Resolving packages: resolved 0, reused {}, downloaded 0, added 0",
        stats.reused_from_lockfile
    ));

    // Concurrent frontier wave resolution (4 parallel requests per wave)
    while !frontier.is_empty() {
        let mut remote_wave = Vec::new();
        let wave = std::mem::take(&mut frontier);
        for mut task in wave {
            if lock.packages.len() >= MAX_RESOLVED_PACKAGES {
                pb.finish_and_clear();
                anyhow::bail!(
                    "Dependency graph exceeded maximum of {} packages",
                    MAX_RESOLVED_PACKAGES
                );
            }
            if let Some((_patched_name, inner_range, maybe_patch)) = parse_patch_protocol(&task.range) {
                if let Some(pp) = maybe_patch {
                    inline_patches.insert((task.name.clone(), inner_range.clone()), pp);
                }
                task.range = inner_range;
            }
            if !visited_specs.insert((
                task.name.clone(),
                task.range.clone(),
                task.is_dev,
                task.peer_scope.clone(),
            )) {
                continue;
            }
            let inline_patch_path = inline_patches.get(&(task.name.clone(), task.range.clone())).cloned();

            // 1. Local file:/link:/portal: directory or local .tgz tarball specs
            if task.range.starts_with("link:")
                || task.range.starts_with("portal:")
                || task.range.starts_with("file:")
                || task.range.starts_with("./")
                || task.range.starts_with("../")
                || task.range.starts_with('/')
                || task.range.ends_with(".tgz")
                || task.range.ends_with(".tar.gz")
            {
                let is_link = task.range.starts_with("link:");
                let is_portal = task.range.starts_with("portal:");
                let rel_spec = task
                    .range
                    .strip_prefix("link:")
                    .or_else(|| task.range.strip_prefix("portal:"))
                    .or_else(|| task.range.strip_prefix("file:"))
                    .unwrap_or(&task.range)
                    .trim();
                let target_path = task.base_dir.join(rel_spec);
                if target_path.is_dir() && target_path.join("package.json").exists() {
                    let local_pkg = manifest::read_manifest(&target_path)?;
                    let pkg_name = if local_pkg.name.is_empty() {
                        task.name.clone()
                    } else {
                        local_pkg.name.clone()
                    };
                    let version = if local_pkg.version.is_empty() {
                        "0.0.0".to_string()
                    } else {
                        local_pkg.version.clone()
                    };
                    let key = format!("{}@{}", pkg_name, version);
                    if let Some(existing) = lock.packages.get_mut(&key) {
                        if !task.is_dev && existing.is_dev {
                            existing.is_dev = false;
                        }
                        if inline_patch_path.is_some() && existing.patch_path.is_none() {
                            existing.patched = true;
                            existing.patch_path = inline_patch_path.clone();
                        }
                        continue;
                    }
                    let mut resolved_deps = BTreeMap::new();
                    for (dep_name, dep_range) in &local_pkg.dependencies {
                        let (real_name, real_range) = resolve_npm_alias(dep_name, dep_range);
                        let cat_range =
                            resolve_catalog_range(pkg_json, &ws_cfg, &real_name, &real_range);
                        let final_range = apply_override(
                            pkg_json,
                            &ws_cfg,
                            Some(&pkg_name),
                            &real_name,
                            &cat_range,
                        );
                        resolved_deps.insert(
                            dep_name.clone(),
                            format_recorded_range(dep_name, &real_name, &final_range),
                        );
                        frontier.push(ResolveTask {
                            name: real_name,
                            range: final_range,
                            optional: task.optional,
                            is_dev: task.is_dev,
                            base_dir: target_path.clone(),
                            peer_scope: task.peer_scope.clone(),
                        });
                    }
                    let mut resolved_opt = BTreeMap::new();
                    for (opt_name, opt_range) in &local_pkg.optional_dependencies {
                        let (real_name, opt_inner) = resolve_npm_alias(opt_name, opt_range);
                        let final_range = apply_override(
                            pkg_json,
                            &ws_cfg,
                            Some(&pkg_name),
                            &real_name,
                            &opt_inner,
                        );
                        resolved_opt.insert(
                            opt_name.clone(),
                            format_recorded_range(opt_name, &real_name, &final_range),
                        );
                        frontier.push(ResolveTask {
                            name: real_name,
                            range: final_range,
                            optional: true,
                            is_dev: task.is_dev,
                            base_dir: target_path.clone(),
                            peer_scope: task.peer_scope.clone(),
                        });
                    }
                    for (peer_name, peer_range) in &local_pkg.peer_dependencies {
                        let (real_name, real_range) = resolve_npm_alias(peer_name, peer_range);
                        if ws_cfg.auto_install_peers || task.peer_scope.contains_key(&real_name) {
                            let final_range = task
                                .peer_scope
                                .get(&real_name)
                                .cloned()
                                .unwrap_or(real_range);
                            frontier.push(ResolveTask {
                                name: real_name,
                                range: final_range,
                                optional: task.optional,
                                is_dev: task.is_dev,
                                base_dir: target_path.clone(),
                                peer_scope: task.peer_scope.clone(),
                            });
                        }
                    }
                    let has_install_script = local_pkg.scripts.contains_key("preinstall")
                        || local_pkg.scripts.contains_key("install")
                        || local_pkg.scripts.contains_key("postinstall")
                        || target_path.join("binding.gyp").exists();
                    let source_kind = if is_portal {
                        "portal"
                    } else if is_link {
                        "link"
                    } else {
                        "file"
                    };
                    let ws_patch = ws_cfg.patch_for(pkg_json, &key, &key, &pkg_name).is_some();
                    lock.packages.insert(
                        key,
                        LockedPackage {
                            name: pkg_name,
                            version,
                            tarball: task.range.clone(),
                            license: local_pkg.license.clone(),
                            source_kind: Some(source_kind.to_string()),
                            has_install_script,
                            patched: inline_patch_path.is_some() || ws_patch,
                            patch_path: inline_patch_path,
                            is_dev: task.is_dev,
                            is_local_link: is_link || is_portal,
                            workspace_path: Some(format_local_relative(project_dir, &target_path)),
                            bin: extract_bin_map(&task.name, &local_pkg.bin),
                            dependencies: resolved_deps,
                            optional_dependencies: resolved_opt,
                            peer_dependencies: local_pkg.peer_dependencies.clone(),
                            ..Default::default()
                        },
                    );
                    stats.newly_resolved += 1;
                    continue;
                } else if target_path.is_file() {
                    let tgz_pkg = store::read_package_json_from_tgz_file(&target_path)?;
                    let pkg_name = if tgz_pkg.name.is_empty() {
                        task.name.clone()
                    } else {
                        tgz_pkg.name.clone()
                    };
                    let version = if tgz_pkg.version.is_empty() {
                        "0.0.0".to_string()
                    } else {
                        tgz_pkg.version.clone()
                    };
                    let integrity = store::compute_file_sha512_sri(&target_path)?;
                    let store_dir = store::package_store_dir(&pkg_name, &version)?;
                    if !store_dir.exists() {
                        store::extract_tgz_file_to_store(&target_path, &store_dir)?;
                    }
                    let key = format!("{}@{}", pkg_name, version);
                    if let Some(existing) = lock.packages.get_mut(&key) {
                        if !task.is_dev && existing.is_dev {
                            existing.is_dev = false;
                        }
                        if inline_patch_path.is_some() && existing.patch_path.is_none() {
                            existing.patched = true;
                            existing.patch_path = inline_patch_path.clone();
                        }
                        continue;
                    }
                    let mut resolved_deps = BTreeMap::new();
                    for (dep_name, dep_range) in &tgz_pkg.dependencies {
                        let (real_name, real_range) = resolve_npm_alias(dep_name, dep_range);
                        let final_range = apply_override(
                            pkg_json,
                            &ws_cfg,
                            Some(&pkg_name),
                            &real_name,
                            &real_range,
                        );
                        resolved_deps.insert(
                            dep_name.clone(),
                            format_recorded_range(dep_name, &real_name, &final_range),
                        );
                        frontier.push(ResolveTask {
                            name: real_name,
                            range: final_range,
                            optional: task.optional,
                            is_dev: task.is_dev,
                            base_dir: project_dir.to_path_buf(),
                            peer_scope: task.peer_scope.clone(),
                        });
                    }
                    let mut resolved_opt = BTreeMap::new();
                    for (opt_name, opt_range) in &tgz_pkg.optional_dependencies {
                        let (real_name, real_range) = resolve_npm_alias(opt_name, opt_range);
                        let final_range = apply_override(
                            pkg_json,
                            &ws_cfg,
                            Some(&pkg_name),
                            &real_name,
                            &real_range,
                        );
                        resolved_opt.insert(
                            opt_name.clone(),
                            format_recorded_range(opt_name, &real_name, &final_range),
                        );
                        frontier.push(ResolveTask {
                            name: real_name,
                            range: final_range,
                            optional: true,
                            is_dev: task.is_dev,
                            base_dir: project_dir.to_path_buf(),
                            peer_scope: task.peer_scope.clone(),
                        });
                    }
                    for (peer_name, peer_range) in &tgz_pkg.peer_dependencies {
                        let (real_name, real_range) = resolve_npm_alias(peer_name, peer_range);
                        if ws_cfg.auto_install_peers || task.peer_scope.contains_key(&real_name) {
                            let final_range = task
                                .peer_scope
                                .get(&real_name)
                                .cloned()
                                .unwrap_or(real_range);
                            frontier.push(ResolveTask {
                                name: real_name,
                                range: final_range,
                                optional: task.optional,
                                is_dev: task.is_dev,
                                base_dir: project_dir.to_path_buf(),
                                peer_scope: task.peer_scope.clone(),
                            });
                        }
                    }
                    let has_install_script = tgz_pkg.scripts.contains_key("preinstall")
                        || tgz_pkg.scripts.contains_key("install")
                        || tgz_pkg.scripts.contains_key("postinstall")
                        || store_dir.join("binding.gyp").exists();
                    let ws_patch = ws_cfg.patch_for(pkg_json, &key, &key, &pkg_name).is_some();
                    lock.packages.insert(
                        key,
                        LockedPackage {
                            name: pkg_name.clone(),
                            version,
                            tarball: task.range.clone(),
                            integrity: Some(integrity),
                            license: tgz_pkg.license.clone(),
                            source_kind: Some("tarball".to_string()),
                            has_install_script,
                            patched: inline_patch_path.is_some() || ws_patch,
                            patch_path: inline_patch_path,
                            is_dev: task.is_dev,
                            bin: extract_bin_map(&pkg_name, &tgz_pkg.bin),
                            dependencies: resolved_deps,
                            optional_dependencies: resolved_opt,
                            peer_dependencies: tgz_pkg.peer_dependencies.clone(),
                            ..Default::default()
                        },
                    );
                    stats.newly_resolved += 1;
                    continue;
                } else if !task.optional {
                    anyhow::bail!(
                        "Local dependency path '{}' for {} does not exist",
                        target_path.display(),
                        task.name
                    );
                } else {
                    continue;
                }
            }

            // 2. Git / GitHub / GitLab / Bitbucket / SSH / file:// VCS dependency specs
            if is_git_spec(&task.range) {
                match client.fetch_git_tarball(&task.range).await {
                    Ok(bytes) => {
                        let git_pkg = store::read_package_json_from_tgz(&bytes)?;
                        let pkg_name = if git_pkg.name.is_empty() {
                            task.name.clone()
                        } else {
                            git_pkg.name.clone()
                        };
                        let base_ver = if git_pkg.version.is_empty() {
                            "0.0.0".to_string()
                        } else {
                            git_pkg.version.clone()
                        };
                        let integrity = store::compute_sha512_sri(&bytes);
                        let short_hash = integrity
                            .strip_prefix("sha512-")
                            .unwrap_or(&integrity)
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric())
                            .take(8)
                            .collect::<String>();
                        let version = format!("{}+git.{}", base_ver, short_hash);
                        let store_dir = store::package_store_dir(&pkg_name, &version)?;
                        if !store_dir.exists() {
                            store::extract_tgz_to_store(&bytes, &store_dir)?;
                        }
                        let key = format!("{}@{}", pkg_name, version);
                        if let Some(existing) = lock.packages.get_mut(&key) {
                            if !task.is_dev && existing.is_dev {
                                existing.is_dev = false;
                            }
                            if inline_patch_path.is_some() && existing.patch_path.is_none() {
                                existing.patched = true;
                                existing.patch_path = inline_patch_path.clone();
                            }
                            continue;
                        }
                        let mut resolved_deps = BTreeMap::new();
                        for (dep_name, dep_range) in &git_pkg.dependencies {
                            let (real_name, real_range) = resolve_npm_alias(dep_name, dep_range);
                            let final_range = apply_override(
                                pkg_json,
                                &ws_cfg,
                                Some(&pkg_name),
                                &real_name,
                                &real_range,
                            );
                            resolved_deps.insert(
                                dep_name.clone(),
                                format_recorded_range(dep_name, &real_name, &final_range),
                            );
                            frontier.push(ResolveTask {
                                name: real_name,
                                range: final_range,
                                optional: task.optional,
                                is_dev: task.is_dev,
                                base_dir: project_dir.to_path_buf(),
                                peer_scope: task.peer_scope.clone(),
                            });
                        }
                        let mut resolved_opt = BTreeMap::new();
                        for (opt_name, opt_range) in &git_pkg.optional_dependencies {
                            let (real_name, real_range) = resolve_npm_alias(opt_name, opt_range);
                            let final_range = apply_override(
                                pkg_json,
                                &ws_cfg,
                                Some(&pkg_name),
                                &real_name,
                                &real_range,
                            );
                            resolved_opt.insert(
                                opt_name.clone(),
                                format_recorded_range(opt_name, &real_name, &final_range),
                            );
                            frontier.push(ResolveTask {
                                name: real_name,
                                range: final_range,
                                optional: true,
                                is_dev: task.is_dev,
                                base_dir: project_dir.to_path_buf(),
                                peer_scope: task.peer_scope.clone(),
                            });
                        }
                        for (peer_name, peer_range) in &git_pkg.peer_dependencies {
                            let (real_name, real_range) = resolve_npm_alias(peer_name, peer_range);
                            if ws_cfg.auto_install_peers || task.peer_scope.contains_key(&real_name) {
                                let final_range = task
                                    .peer_scope
                                    .get(&real_name)
                                    .cloned()
                                    .unwrap_or(real_range);
                                frontier.push(ResolveTask {
                                    name: real_name,
                                    range: final_range,
                                    optional: task.optional,
                                    is_dev: task.is_dev,
                                    base_dir: project_dir.to_path_buf(),
                                    peer_scope: task.peer_scope.clone(),
                                });
                            }
                        }
                        let has_install_script = git_pkg.scripts.contains_key("preinstall")
                            || git_pkg.scripts.contains_key("install")
                            || git_pkg.scripts.contains_key("postinstall")
                            || git_pkg.scripts.contains_key("prepare")
                            || store_dir.join("binding.gyp").exists();
                        let ws_patch = ws_cfg.patch_for(pkg_json, &key, &key, &pkg_name).is_some();
                        lock.packages.insert(
                            key,
                            LockedPackage {
                                name: pkg_name.clone(),
                                version,
                                tarball: task.range.clone(),
                                integrity: Some(integrity),
                                license: git_pkg.license.clone(),
                                source_kind: Some("git".to_string()),
                                has_install_script,
                                patched: inline_patch_path.is_some() || ws_patch,
                                patch_path: inline_patch_path,
                                is_dev: task.is_dev,
                                bin: extract_bin_map(&pkg_name, &git_pkg.bin),
                                dependencies: resolved_deps,
                                optional_dependencies: resolved_opt,
                                peer_dependencies: git_pkg.peer_dependencies.clone(),
                                ..Default::default()
                            },
                        );
                        stats.newly_resolved += 1;
                        continue;
                    }
                    Err(err) => {
                        if task.optional {
                            continue;
                        }
                        return Err(err);
                    }
                }
            }

            // 3. Local workspace:* packages directly without hitting npm registry
            if task.range.starts_with("workspace:")
                || (ws_cfg.link_workspace_packages && workspaces.contains_key(&task.name))
            {
                if let Some(ws) = workspaces.get(&task.name) {
                    let ws_ok = if let Some(rest) = task.range.strip_prefix("workspace:") {
                        let r = rest.trim();
                        r.is_empty()
                            || r == "*"
                            || r == "^"
                            || r == "~"
                            || Version::parse(&ws.version)
                                .map(|v| npm_range_matches(r, &v))
                                .unwrap_or(false)
                    } else {
                        Version::parse(&ws.version)
                            .map(|v| npm_range_matches(&task.range, &v))
                            .unwrap_or(false)
                    };

                    if ws_ok {
                        let key = format!("{}@{}", ws.name, ws.version);
                        if let Some(existing) = lock.packages.get_mut(&key) {
                            if !task.is_dev && existing.is_dev {
                                existing.is_dev = false;
                            } else {
                                continue;
                            }
                        } else {
                            let rel_path = ws
                                .dir
                                .strip_prefix(project_dir)
                                .unwrap_or(&ws.dir)
                                .to_string_lossy()
                                .to_string();
                            let mut resolved_deps = BTreeMap::new();
                            for (dep_name, dep_range) in &ws.manifest.dependencies {
                                let (real_name, real_range) = resolve_npm_alias(dep_name, dep_range);
                                let cat_range = resolve_catalog_range(
                                    pkg_json,
                                    &ws_cfg,
                                    &real_name,
                                    &real_range,
                                );
                                let final_range = apply_override(
                                    pkg_json,
                                    &ws_cfg,
                                    Some(&ws.name),
                                    &real_name,
                                    &cat_range,
                                );
                                resolved_deps.insert(
                                    dep_name.clone(),
                                    format_recorded_range(dep_name, &real_name, &final_range),
                                );
                            }
                            lock.packages.insert(
                                key,
                                LockedPackage {
                                    name: ws.name.clone(),
                                    version: ws.version.clone(),
                                    license: ws.manifest.license.clone(),
                                    source_kind: Some("workspace".to_string()),
                                    is_dev: task.is_dev,
                                    is_workspace: true,
                                    workspace_path: Some(rel_path),
                                    bin: extract_bin_map(&ws.name, &ws.manifest.bin),
                                    dependencies: resolved_deps,
                                    optional_dependencies: ws.manifest.optional_dependencies.clone(),
                                    peer_dependencies: ws.manifest.peer_dependencies.clone(),
                                    ..Default::default()
                                },
                            );
                            stats.newly_resolved += 1;
                        }

                        for (dep_name, dep_range) in &ws.manifest.dependencies {
                            let (real_name, real_range) = resolve_npm_alias(dep_name, dep_range);
                            let cat_range = resolve_catalog_range(
                                pkg_json,
                                &ws_cfg,
                                &real_name,
                                &real_range,
                            );
                            let final_range = apply_override(
                                pkg_json,
                                &ws_cfg,
                                Some(&ws.name),
                                &real_name,
                                &cat_range,
                            );
                            frontier.push(ResolveTask {
                                name: real_name,
                                range: final_range,
                                optional: false,
                                is_dev: task.is_dev,
                                base_dir: ws.dir.clone(),
                                peer_scope: task.peer_scope.clone(),
                            });
                        }
                        continue;
                    }
                }
            }

            // 4. Incremental lockfile reuse for unchanged registry specs
            if let Some(prev) = prev_lock {
                if let Some((prev_key, prev_pkg)) =
                    find_reusable_locked_node(prev, pkg_json, &ws_cfg, &task)
                {
                    let existing_match_key = lock
                        .packages
                        .iter()
                        .find(|(_, p)| {
                            p.name == prev_pkg.name
                                && p.version == prev_pkg.version
                                && p.peer_id == prev_pkg.peer_id
                        })
                        .map(|(k, _)| k.clone());

                    if let Some(match_key) = existing_match_key {
                        if let Some(existing) = lock.packages.get_mut(&match_key) {
                            if !task.is_dev && existing.is_dev {
                                existing.is_dev = false;
                            }
                        }
                    } else {
                        let mut cloned = prev_pkg.clone();
                        cloned.is_dev = task.is_dev;
                        // Re-clear computed edges; recomputed with exact node IDs after BFS completes
                        cloned.resolved_dependencies.clear();
                        cloned.resolved_optional_dependencies.clear();
                        cloned.resolved_peer_dependencies.clear();

                        let mut updated_deps = BTreeMap::new();
                        for (dep_name, dep_range) in &cloned.dependencies {
                            let (real_name, real_range) = resolve_npm_alias(dep_name, dep_range);
                            let final_range = apply_override(
                                pkg_json,
                                &ws_cfg,
                                Some(&cloned.name),
                                &real_name,
                                &real_range,
                            );
                            updated_deps.insert(
                                dep_name.clone(),
                                format_recorded_range(dep_name, &real_name, &final_range),
                            );
                            frontier.push(ResolveTask {
                                name: real_name,
                                range: final_range,
                                optional: task.optional,
                                is_dev: task.is_dev,
                                base_dir: project_dir.to_path_buf(),
                                peer_scope: task.peer_scope.clone(),
                            });
                        }
                        cloned.dependencies = updated_deps;

                        let mut updated_opt = BTreeMap::new();
                        for (opt_name, opt_range) in &cloned.optional_dependencies {
                            let (real_name, real_range) = resolve_npm_alias(opt_name, opt_range);
                            let final_range = apply_override(
                                pkg_json,
                                &ws_cfg,
                                Some(&cloned.name),
                                &real_name,
                                &real_range,
                            );
                            updated_opt.insert(
                                opt_name.clone(),
                                format_recorded_range(opt_name, &real_name, &final_range),
                            );
                            frontier.push(ResolveTask {
                                name: real_name,
                                range: final_range,
                                optional: true,
                                is_dev: task.is_dev,
                                base_dir: project_dir.to_path_buf(),
                                peer_scope: task.peer_scope.clone(),
                            });
                        }
                        cloned.optional_dependencies = updated_opt;

                        for (peer_name, peer_range) in &cloned.peer_dependencies {
                            let (real_name, real_range) = resolve_npm_alias(peer_name, peer_range);
                            if ws_cfg.auto_install_peers || task.peer_scope.contains_key(&real_name) {
                                frontier.push(ResolveTask {
                                    name: real_name,
                                    range: real_range,
                                    optional: task.optional,
                                    is_dev: task.is_dev,
                                    base_dir: project_dir.to_path_buf(),
                                    peer_scope: task.peer_scope.clone(),
                                });
                            }
                        }

                        let target_key = if lock.packages.contains_key(&prev_key) {
                            let suffix = cloned.peer_id.as_deref().unwrap_or("default");
                            format!("{}@{}({})", cloned.name, cloned.version, suffix)
                        } else {
                            prev_key
                        };
                        lock.packages.insert(target_key, cloned);
                        stats.reused_from_lockfile += 1;
                    }
                    continue;
                }
            }

            remote_wave.push(task);
        }

        if remote_wave.is_empty() {
            continue;
        }

        let min_release_age = ws_cfg.minimum_release_age;
        let fetched = stream::iter(remote_wave.into_iter().map(|task| {
            let client = client.clone();
            let pb_inner = pb.clone();
            let resolved_count = Arc::clone(&resolved_count);
            let reused_count = Arc::clone(&reused_count);
            async move {
                let res = if min_release_age > 0 {
                    client.fetch_package_full(&task.name).await
                } else {
                    client.fetch_package(&task.name).await
                };
                // Update spinner live after each registry response
                let r = resolved_count.load(Ordering::Relaxed);
                let u = reused_count.load(Ordering::Relaxed);
                pb_inner.set_message(format!(
                    "Resolving packages: resolved {}, reused {}, downloaded 0, added 0",
                    r + 1, u
                ));
                (task, res)
            }
        }))
        .buffer_unordered(4)
        .collect::<Vec<_>>()
        .await;

        for (task, meta_res) in fetched {
            let meta = match meta_res {
                Ok(m) => m,
                Err(e) => {
                    if task.optional {
                        continue;
                    }
                    return Err(e);
                }
            };

            let best = pick_best_version(&meta, &task.range, min_release_age);

            let best = match best {
                Some(v) => v,
                None => {
                    if task.optional {
                        continue;
                    }
                    anyhow::bail!("No version matching {}@{} found", task.name, task.range);
                }
            };

            let base_key = format!("{}@{}", task.name, best);
            let ver_meta = match meta.versions.get(&best) {
                Some(v) => v,
                None => {
                    if task.optional {
                        continue;
                    }
                    anyhow::bail!("Missing metadata for {}", base_key);
                }
            };

            if task.optional && !is_platform_compatible(&ver_meta.os, &ver_meta.cpu) {
                continue;
            }

            // Compute peer-context ID when package has peerDependencies and caller provides peer constraints
            let mut peer_ctx_parts: Vec<String> = Vec::new();
            let mut resolved_peers = BTreeMap::new();
            for (peer_name, peer_range) in &ver_meta.peer_dependencies {
                let is_optional_peer = ver_meta
                    .peer_dependencies_meta
                    .get(peer_name)
                    .is_some_and(|m| m.optional);
                let (real_name, real_range) = resolve_npm_alias(peer_name, peer_range);
                let has_consumer_peer = task.peer_scope.contains_key(&real_name);
                if !is_optional_peer || has_consumer_peer {
                    let scoped_range = task
                        .peer_scope
                        .get(&real_name)
                        .cloned()
                        .unwrap_or_else(|| real_range.clone());
                    let final_range = apply_override(
                        pkg_json,
                        &ws_cfg,
                        Some(&task.name),
                        &real_name,
                        &scoped_range,
                    );
                    resolved_peers.insert(
                        peer_name.clone(),
                        format_recorded_range(peer_name, &real_name, &final_range),
                    );
                    if has_consumer_peer {
                        peer_ctx_parts.push(format!(
                            "{}@{}",
                            real_name,
                            final_range.replace(' ', "")
                        ));
                    }
                }
            }
            peer_ctx_parts.sort();
            let peer_id = if peer_ctx_parts.is_empty() {
                None
            } else {
                Some(peer_ctx_parts.join(","))
            };

            // Reuse existing node if peer_id matches; otherwise create split key pkg@ver(peer@range)
            let existing_match_key = lock
                .packages
                .iter()
                .find(|(_, p)| {
                    p.name == task.name && p.version == best && p.peer_id == peer_id
                })
                .map(|(k, _)| k.clone());

            if let Some(match_key) = existing_match_key {
                if let Some(existing) = lock.packages.get_mut(&match_key) {
                    if !task.is_dev && existing.is_dev {
                        existing.is_dev = false;
                        for (dep_name, dep_range) in &existing.dependencies {
                            let (real_name, real_range) = resolve_npm_alias(dep_name, dep_range);
                            frontier.push(ResolveTask {
                                name: real_name,
                                range: real_range,
                                optional: false,
                                is_dev: false,
                                base_dir: project_dir.to_path_buf(),
                                peer_scope: task.peer_scope.clone(),
                            });
                        }
                        for (peer_name, peer_range) in &existing.peer_dependencies {
                            let (real_name, real_range) = resolve_npm_alias(peer_name, peer_range);
                            if ws_cfg.auto_install_peers || task.peer_scope.contains_key(&real_name) {
                                frontier.push(ResolveTask {
                                    name: real_name,
                                    range: real_range,
                                    optional: false,
                                    is_dev: false,
                                    base_dir: project_dir.to_path_buf(),
                                    peer_scope: task.peer_scope.clone(),
                                });
                            }
                        }
                    }
                }
                continue;
            }

            let key = if lock.packages.contains_key(&base_key) {
                let suffix = peer_id.as_deref().unwrap_or("default");
                format!("{}({})", base_key, suffix)
            } else {
                base_key.clone()
            };

            let bundled_set: HashSet<&str> = ver_meta
                .bundled_dependencies
                .iter()
                .map(String::as_str)
                .collect();

            for (peer_name, peer_range) in &resolved_peers {
                let (real_name, real_range) = resolve_npm_alias(peer_name, peer_range);
                if bundled_set.contains(peer_name.as_str())
                    || bundled_set.contains(real_name.as_str())
                {
                    continue;
                }
                if ws_cfg.auto_install_peers || task.peer_scope.contains_key(&real_name) {
                    frontier.push(ResolveTask {
                        name: real_name,
                        range: real_range,
                        optional: task.optional,
                        is_dev: task.is_dev,
                        base_dir: project_dir.to_path_buf(),
                        peer_scope: task.peer_scope.clone(),
                    });
                }
            }

            let mut resolved_deps = BTreeMap::new();
            for (dep_name, dep_range) in &ver_meta.dependencies {
                let (real_name, real_range) = resolve_npm_alias(dep_name, dep_range);
                if bundled_set.contains(dep_name.as_str())
                    || bundled_set.contains(real_name.as_str())
                {
                    continue;
                }
                let final_range =
                    apply_override(pkg_json, &ws_cfg, Some(&task.name), &real_name, &real_range);
                resolved_deps.insert(
                    dep_name.clone(),
                    format_recorded_range(dep_name, &real_name, &final_range),
                );
                frontier.push(ResolveTask {
                    name: real_name,
                    range: final_range,
                    optional: task.optional,
                    is_dev: task.is_dev,
                    base_dir: project_dir.to_path_buf(),
                    peer_scope: task.peer_scope.clone(),
                });
            }

            let mut resolved_opt = BTreeMap::new();
            for (opt_name, opt_range) in &ver_meta.optional_dependencies {
                let (real_name, real_range) = resolve_npm_alias(opt_name, opt_range);
                if bundled_set.contains(opt_name.as_str())
                    || bundled_set.contains(real_name.as_str())
                {
                    continue;
                }
                let final_range =
                    apply_override(pkg_json, &ws_cfg, Some(&task.name), &real_name, &real_range);
                resolved_opt.insert(
                    opt_name.clone(),
                    format_recorded_range(opt_name, &real_name, &final_range),
                );
                frontier.push(ResolveTask {
                    name: real_name,
                    range: final_range,
                    optional: true,
                    is_dev: task.is_dev,
                    base_dir: project_dir.to_path_buf(),
                    peer_scope: task.peer_scope.clone(),
                });
            }

            let has_install_script = ver_meta.scripts.contains_key("preinstall")
                || ver_meta.scripts.contains_key("install")
                || ver_meta.scripts.contains_key("postinstall");
            let has_provenance = ver_meta.dist.attestations.is_some()
                || ver_meta
                    .dist
                    .signatures
                    .as_ref()
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);

            let inline_patch = inline_patches.get(&(task.name.clone(), task.range.clone())).cloned();
            let ws_patch = ws_cfg.patch_for(pkg_json, &key, &base_key, &task.name).is_some();

            lock.packages.insert(
                key,
                LockedPackage {
                    name: task.name,
                    version: best,
                    tarball: ver_meta.dist.tarball.clone(),
                    integrity: ver_meta.dist.integrity.clone(),
                    shasum: ver_meta.dist.shasum.clone(),
                    license: extract_license(&ver_meta.license),
                    source_kind: Some("registry".to_string()),
                    peer_id,
                    has_install_script,
                    has_provenance,
                    patched: inline_patch.is_some() || ws_patch,
                    patch_path: inline_patch,
                    is_dev: task.is_dev,
                    unpacked_size: ver_meta.dist.unpacked_size,
                    bin: extract_bin_map(&meta.name, &ver_meta.bin),
                    dependencies: resolved_deps,
                    optional_dependencies: resolved_opt,
                    peer_dependencies: resolved_peers,
                    ..Default::default()
                },
            );
            stats.newly_resolved += 1;
            resolved_count.fetch_add(1, Ordering::Relaxed);
            let r = resolved_count.load(Ordering::Relaxed);
            let u = reused_count.load(Ordering::Relaxed);
            pb.set_message(format!(
                "Resolving packages: resolved {}, reused {}, downloaded 0, added 0",
                r, u
            ));
        }
    }

    pb.finish_and_clear();
    eprintln!(
        "{}",
        format!(
            "Progress: resolved {}, reused {}, downloaded 0, added {}",
            lock.packages.len(),
            stats.reused_from_lockfile,
            stats.newly_resolved
        )
        .green()
    );

    // 5. Materialize exact resolved node-key edges on root, importers, and every locked node
    lock.resolved_root_dependencies.clear();
    for (name, range) in &lock.root_dependencies {
        if let Some((dep_key, _)) =
            find_matching_locked_with_context(&lock, name, range, &root_peer_scope)
        {
            lock.resolved_root_dependencies
                .insert(name.clone(), dep_key);
        }
    }

    let importer_keys: Vec<String> = lock.importers.keys().cloned().collect();
    for imp_key in importer_keys {
        let mut imp_ctx = BTreeMap::new();
        if let Some(imp) = lock.importers.get(&imp_key) {
            for (k, v) in imp
                .dependencies
                .iter()
                .chain(imp.optional_dependencies.iter())
            {
                imp_ctx.insert(k.clone(), v.clone());
            }
            if !prod_only {
                for (k, v) in &imp.dev_dependencies {
                    imp_ctx.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
        let mut imp_resolved = BTreeMap::new();
        for (dep_name, dep_range) in &imp_ctx {
            if let Some((dep_key, _)) =
                find_matching_locked_with_context(&lock, dep_name, dep_range, &imp_ctx)
            {
                imp_resolved.insert(dep_name.clone(), dep_key);
            }
        }
        if let Some(imp) = lock.importers.get_mut(&imp_key) {
            imp.resolved_dependencies = imp_resolved;
        }
    }

    let pkg_keys: Vec<String> = lock.packages.keys().cloned().collect();
    let mut node_edges: Vec<(
        String,
        BTreeMap<String, String>,
        BTreeMap<String, String>,
        BTreeMap<String, String>,
    )> = Vec::with_capacity(pkg_keys.len());

    for pkg_key in &pkg_keys {
        if let Some(pkg) = lock.packages.get(pkg_key) {
            let mut ctx = BTreeMap::new();
            for (dn, dr) in pkg
                .dependencies
                .iter()
                .chain(pkg.optional_dependencies.iter())
                .chain(pkg.peer_dependencies.iter())
            {
                ctx.insert(dn.clone(), dr.clone());
            }

            let mut res_deps = BTreeMap::new();
            for (dn, dr) in &pkg.dependencies {
                if let Some((target_key, _)) =
                    find_matching_locked_with_context(&lock, dn, dr, &ctx)
                {
                    if target_key != *pkg_key {
                        res_deps.insert(dn.clone(), target_key);
                    }
                }
            }

            let mut res_opt = BTreeMap::new();
            for (dn, dr) in &pkg.optional_dependencies {
                if let Some((target_key, _)) =
                    find_matching_locked_with_context(&lock, dn, dr, &ctx)
                {
                    if target_key != *pkg_key {
                        res_opt.insert(dn.clone(), target_key);
                    }
                }
            }

            let mut res_peer = BTreeMap::new();
            for (dn, dr) in &pkg.peer_dependencies {
                if let Some((target_key, _)) =
                    find_matching_locked_with_context(&lock, dn, dr, &ctx)
                {
                    if target_key != *pkg_key {
                        res_peer.insert(dn.clone(), target_key);
                    }
                }
            }

            node_edges.push((pkg_key.clone(), res_deps, res_opt, res_peer));
        }
    }

    for (pkg_key, res_deps, res_opt, res_peer) in node_edges {
        if let Some(pkg) = lock.packages.get_mut(&pkg_key) {
            pkg.resolved_dependencies = res_deps;
            pkg.resolved_optional_dependencies = res_opt;
            pkg.resolved_peer_dependencies = res_peer;
        }
    }

    stats.total_packages = lock.packages.len();
    Ok((lock, stats))
}

/// Evaluates npm SemVer range syntax: `||` unions, space-separated intersections,
/// hyphen ranges (`1.2.3 - 2.3.4`), `x`/`X`/`*` wildcards, `v` prefixes, and npm prerelease rules.
pub fn npm_range_matches(range: &str, ver: &Version) -> bool {
    let trimmed = range.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "x" || trimmed == "X" {
        return ver.pre.is_empty();
    }

    for clause in trimmed.split("||") {
        let clause = clause.trim();
        if clause.is_empty() {
            continue;
        }
        if clause_matches(clause, ver) {
            return true;
        }
    }
    false
}

fn clause_matches(clause: &str, ver: &Version) -> bool {
    // Handle hyphen range: "A - B"
    if let Some((left, right)) = clause.split_once(" - ") {
        let mut comps = Vec::new();
        if !expand_hyphen_lower(left.trim(), &mut comps) {
            return false;
        }
        if !expand_hyphen_upper(right.trim(), &mut comps) {
            return false;
        }
        return check_comparators(&comps, ver);
    }

    let tokens = tokenize_comparators(clause);
    if tokens.is_empty() {
        return false;
    }

    let mut comps = Vec::new();
    for tok in tokens {
        if !expand_comparator_token(&tok, &mut comps) {
            return false;
        }
    }
    check_comparators(&comps, ver)
}

fn check_comparators(comps: &[Comparator], ver: &Version) -> bool {
    if comps.is_empty() {
        return false;
    }
    let req = VersionReq {
        comparators: comps.to_vec(),
    };
    if !req.matches(ver) {
        return false;
    }
    // npm SemVer prerelease rule: prerelease versions only match if at least one comparator
    // in the clause shares the same (major, minor, patch) and specifies a prerelease tag.
    if !ver.pre.is_empty() {
        let allowed = comps.iter().any(|c| {
            !c.pre.is_empty()
                && c.major == ver.major
                && c.minor == Some(ver.minor)
                && c.patch == Some(ver.patch)
        });
        if !allowed {
            return false;
        }
    }
    true
}

fn tokenize_comparators(clause: &str) -> Vec<String> {
    let raw: Vec<&str> = clause.split_whitespace().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let cur = raw[i];
        if matches!(cur, ">=" | "<=" | ">" | "<" | "=" | "~" | "^") && i + 1 < raw.len() {
            tokens.push(format!("{}{}", cur, raw[i + 1]));
            i += 2;
        } else {
            tokens.push(cur.to_string());
            i += 1;
        }
    }
    tokens
}

fn strip_v_prefix(s: &str) -> &str {
    s.strip_prefix('v').or_else(|| s.strip_prefix('V')).unwrap_or(s)
}

fn parse_partial_parts(s: &str) -> Option<(Option<u64>, Option<u64>, Option<u64>, Prerelease)> {
    let clean = strip_v_prefix(s.trim());
    let (core, pre_str) = match clean.split_once('-') {
        Some((c, p)) => (c, Some(p.split('+').next().unwrap_or(p))),
        None => (clean.split('+').next().unwrap_or(clean), None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let parse_part = |p: &str| -> Option<Option<u64>> {
        if p == "*" || p == "x" || p == "X" {
            Some(None)
        } else {
            p.parse::<u64>().ok().map(Some)
        }
    };
    let major = parse_part(parts[0])?;
    let minor = if parts.len() >= 2 { parse_part(parts[1])? } else { None };
    let patch = if parts.len() >= 3 { parse_part(parts[2])? } else { None };
    let pre = match pre_str {
        Some(p) if !p.is_empty() => Prerelease::new(p).ok()?,
        _ => Prerelease::EMPTY,
    };
    Some((major, minor, patch, pre))
}

fn make_cmp(op: Op, major: u64, minor: u64, patch: u64, pre: Prerelease) -> Comparator {
    Comparator {
        op,
        major,
        minor: Some(minor),
        patch: Some(patch),
        pre,
    }
}

fn expand_hyphen_lower(left: &str, out: &mut Vec<Comparator>) -> bool {
    let Some((maj, min, pat, pre)) = parse_partial_parts(left) else {
        return false;
    };
    match maj {
        None => out.push(make_cmp(Op::GreaterEq, 0, 0, 0, Prerelease::EMPTY)),
        Some(m) => out.push(make_cmp(
            Op::GreaterEq,
            m,
            min.unwrap_or(0),
            pat.unwrap_or(0),
            pre,
        )),
    }
    true
}

fn expand_hyphen_upper(right: &str, out: &mut Vec<Comparator>) -> bool {
    let Some((maj, min, pat, pre)) = parse_partial_parts(right) else {
        return false;
    };
    match (maj, min, pat) {
        (None, _, _) => {}
        (Some(m), None, _) => out.push(make_cmp(Op::Less, m + 1, 0, 0, Prerelease::new("0").unwrap())),
        (Some(m), Some(n), None) => out.push(make_cmp(Op::Less, m, n + 1, 0, Prerelease::new("0").unwrap())),
        (Some(m), Some(n), Some(p)) => out.push(make_cmp(Op::LessEq, m, n, p, pre)),
    }
    true
}

fn expand_comparator_token(tok: &str, out: &mut Vec<Comparator>) -> bool {
    let tok = tok.trim();
    if tok == "*" || tok == "x" || tok == "X" {
        out.push(make_cmp(Op::GreaterEq, 0, 0, 0, Prerelease::EMPTY));
        return true;
    }

    // Try direct semver crate parse first for standard ^, ~, >=, <=, >, <, = when fully specified
    let normalized = if let Some(rest) = tok.strip_prefix("v") {
        format!("={}", rest)
    } else {
        tok.to_string()
    };
    if let Ok(req) = VersionReq::parse(&normalized) {
        if req.comparators.len() == 1 && !tok.contains('*') && !tok.contains('x') && !tok.contains('X') {
            out.extend(req.comparators);
            return true;
        }
    }

    if let Some(rest) = tok.strip_prefix("^") {
        let Some((maj, min, pat, pre)) = parse_partial_parts(rest) else {
            return false;
        };
        let Some(m) = maj else {
            out.push(make_cmp(Op::GreaterEq, 0, 0, 0, Prerelease::EMPTY));
            return true;
        };
        let n = min.unwrap_or(0);
        let p = pat.unwrap_or(0);
        out.push(make_cmp(Op::GreaterEq, m, n, p, pre));
        if m > 0 {
            out.push(make_cmp(Op::Less, m + 1, 0, 0, Prerelease::new("0").unwrap()));
        } else if let Some(n_val) = min {
            if n_val > 0 {
                out.push(make_cmp(Op::Less, 0, n_val + 1, 0, Prerelease::new("0").unwrap()));
            } else if let Some(p_val) = pat {
                out.push(make_cmp(Op::Less, 0, 0, p_val + 1, Prerelease::new("0").unwrap()));
            } else {
                out.push(make_cmp(Op::Less, 0, 1, 0, Prerelease::new("0").unwrap()));
            }
        } else {
            out.push(make_cmp(Op::Less, 1, 0, 0, Prerelease::new("0").unwrap()));
        }
        return true;
    }

    if let Some(rest) = tok.strip_prefix("~") {
        let Some((maj, min, pat, pre)) = parse_partial_parts(rest) else {
            return false;
        };
        let Some(m) = maj else {
            out.push(make_cmp(Op::GreaterEq, 0, 0, 0, Prerelease::EMPTY));
            return true;
        };
        out.push(make_cmp(
            Op::GreaterEq,
            m,
            min.unwrap_or(0),
            pat.unwrap_or(0),
            pre,
        ));
        if let Some(n) = min {
            out.push(make_cmp(Op::Less, m, n + 1, 0, Prerelease::new("0").unwrap()));
        } else {
            out.push(make_cmp(Op::Less, m + 1, 0, 0, Prerelease::new("0").unwrap()));
        }
        return true;
    }

    let (op, rest) = if let Some(r) = tok.strip_prefix(">=") {
        (Some(Op::GreaterEq), r)
    } else if let Some(r) = tok.strip_prefix("<=") {
        (Some(Op::LessEq), r)
    } else if let Some(r) = tok.strip_prefix('>') {
        (Some(Op::Greater), r)
    } else if let Some(r) = tok.strip_prefix('<') {
        (Some(Op::Less), r)
    } else if let Some(r) = tok.strip_prefix('=') {
        (Some(Op::Exact), r)
    } else {
        (None, tok)
    };

    let Some((maj, min, pat, pre)) = parse_partial_parts(rest) else {
        return false;
    };

    match op {
        Some(Op::Exact) | None => match (maj, min, pat) {
            (None, _, _) => out.push(make_cmp(Op::GreaterEq, 0, 0, 0, Prerelease::EMPTY)),
            (Some(m), None, _) => {
                out.push(make_cmp(Op::GreaterEq, m, 0, 0, Prerelease::EMPTY));
                out.push(make_cmp(Op::Less, m + 1, 0, 0, Prerelease::new("0").unwrap()));
            }
            (Some(m), Some(n), None) => {
                out.push(make_cmp(Op::GreaterEq, m, n, 0, Prerelease::EMPTY));
                out.push(make_cmp(Op::Less, m, n + 1, 0, Prerelease::new("0").unwrap()));
            }
            (Some(m), Some(n), Some(p)) => {
                out.push(make_cmp(Op::Exact, m, n, p, pre));
            }
        },
        Some(explicit_op) => {
            let m = maj.unwrap_or(0);
            let n = min.unwrap_or(0);
            let p = pat.unwrap_or(0);
            out.push(make_cmp(explicit_op, m, n, p, pre));
        }
    }
    true
}

fn resolve_root_edge<'a>(
    lock: &'a SageLock,
    name: &str,
    range: &str,
) -> Option<(String, &'a LockedPackage)> {
    if let Some(exact_key) = lock.resolved_root_dependencies.get(name) {
        if let Some(pkg) = lock.packages.get(exact_key) {
            return Some((exact_key.clone(), pkg));
        }
    }
    find_matching_locked(lock, name, range)
}

fn resolve_pkg_edge<'a>(
    lock: &'a SageLock,
    parent: &LockedPackage,
    name: &str,
    range: &str,
) -> Option<(String, &'a LockedPackage)> {
    if let Some(exact_key) = parent
        .resolved_dependencies
        .get(name)
        .or_else(|| parent.resolved_optional_dependencies.get(name))
        .or_else(|| parent.resolved_peer_dependencies.get(name))
    {
        if let Some(pkg) = lock.packages.get(exact_key) {
            return Some((exact_key.clone(), pkg));
        }
    }
    find_matching_locked(lock, name, range)
}

pub fn print_tree(pkg_json: &PackageJson, lock: &SageLock) {
    println!("{}@{}", pkg_json.name.bold(), pkg_json.version);
    let roots: Vec<(&String, &String)> = pkg_json
        .dependencies
        .iter()
        .chain(pkg_json.dev_dependencies.iter())
        .collect();

    for (idx, (name, range)) in roots.iter().enumerate() {
        let is_last = idx + 1 == roots.len();
        let prefix = if is_last { "└── " } else { "├── " };
        if let Some((key, pkg)) = resolve_root_edge(lock, name, range) {
            println!("{}{}", prefix, key.green());
            let child_prefix = if is_last { "    " } else { "│   " };
            print_subtree(lock, pkg, child_prefix, &mut HashSet::from([key]));
        } else {
            println!("{}{}@{} (unresolved)", prefix, name, range);
        }
    }
}

fn print_subtree(
    lock: &SageLock,
    pkg: &LockedPackage,
    prefix: &str,
    seen: &mut HashSet<String>,
) {
    let deps: Vec<(&String, &String)> = pkg
        .dependencies
        .iter()
        .chain(pkg.peer_dependencies.iter())
        .collect();
    for (idx, (name, range)) in deps.iter().enumerate() {
        let is_last = idx + 1 == deps.len();
        let branch = if is_last { "└── " } else { "├── " };
        if let Some((key, child)) = resolve_pkg_edge(lock, pkg, name, range) {
            if seen.contains(&key) {
                println!("{}{}{} (deduped)", prefix, branch, key.dimmed());
                continue;
            }
            println!("{}{}{}", prefix, branch, key);
            seen.insert(key);
            let next_prefix = format!("{}{}", prefix, if is_last { "    " } else { "│   " });
            print_subtree(lock, child, &next_prefix, seen);
        }
    }
}

pub fn print_why(pkg_json: &PackageJson, lock: &SageLock, target: &str) {
    let mut found = false;
    for (root_name, root_range) in pkg_json
        .dependencies
        .iter()
        .chain(pkg_json.dev_dependencies.iter())
    {
        if let Some((key, _)) = resolve_root_edge(lock, root_name, root_range) {
            let mut path = vec![key.clone()];
            if root_name == target {
                println!("{}", path.join(" -> ").green());
                found = true;
            } else {
                dfs_why(lock, &key, target, &mut path, &mut HashSet::new(), &mut found);
            }
        }
    }
    if !found {
        println!("Package '{}' is not present in the dependency graph.", target);
    }
}

fn dfs_why(
    lock: &SageLock,
    current_key: &str,
    target: &str,
    path: &mut Vec<String>,
    visited: &mut HashSet<String>,
    found: &mut bool,
) {
    if !visited.insert(current_key.to_string()) {
        return;
    }
    if let Some(pkg) = lock.packages.get(current_key) {
        for (dep_name, dep_range) in pkg
            .dependencies
            .iter()
            .chain(pkg.peer_dependencies.iter())
            .chain(pkg.optional_dependencies.iter())
        {
            if let Some((dep_key, _)) = resolve_pkg_edge(lock, pkg, dep_name, dep_range) {
                path.push(dep_key.clone());
                if dep_name == target {
                    println!("{}", path.join(" -> ").cyan());
                    *found = true;
                } else {
                    dfs_why(lock, &dep_key, target, path, visited, found);
                }
                path.pop();
            }
        }
    }
}

pub fn find_matching_locked<'a>(
    lock: &'a SageLock,
    name: &str,
    range: &str,
) -> Option<(String, &'a LockedPackage)> {
    let empty = BTreeMap::new();
    find_matching_locked_with_context(lock, name, range, &empty)
}

fn peer_id_match_score(peer_id: Option<&str>, context_deps: &BTreeMap<String, String>) -> i32 {
    let Some(pid) = peer_id else {
        return 0;
    };
    if context_deps.is_empty() {
        return -1;
    }
    let mut score = 0i32;
    for part in pid.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (peer_name, peer_range) = parse_package_spec(part);
        let Some(expected_range) = peer_range else {
            continue;
        };
        if let Some(ctx_range) = context_deps.get(&peer_name) {
            if ctx_range.replace(' ', "") == expected_range {
                score += 10;
            } else {
                score -= 20;
            }
        }
    }
    score
}

pub fn find_matching_locked_with_context<'a>(
    lock: &'a SageLock,
    name: &str,
    range: &str,
    context_deps: &BTreeMap<String, String>,
) -> Option<(String, &'a LockedPackage)> {
    let (real_name, real_range) = resolve_npm_alias(name, range);
    let (_, unwrapped_range) = if let Some((pn, pr, _)) = parse_patch_protocol(&real_range) {
        (pn, pr)
    } else {
        (real_name.clone(), real_range.clone())
    };
    if unwrapped_range.starts_with("workspace:") {
        return lock
            .packages
            .iter()
            .find(|(_, p)| p.name == real_name && p.is_workspace)
            .map(|(k, p)| (k.clone(), p));
    }
    if unwrapped_range.starts_with("link:")
        || unwrapped_range.starts_with("portal:")
        || unwrapped_range.starts_with("file:")
        || is_git_spec(&unwrapped_range)
    {
        if let Some((k, p)) = lock
            .packages
            .iter()
            .find(|(_, p)| p.tarball == unwrapped_range && (p.name == real_name || p.name == name))
        {
            return Some((k.clone(), p));
        }
    }
    lock.packages
        .iter()
        .filter(|(_, p)| p.name == real_name)
        .filter_map(|(k, p)| Version::parse(&p.version).ok().map(|v| (k, p, v)))
        .filter(|(_, _, v)| npm_range_matches(&unwrapped_range, v))
        .max_by(|a, b| {
            let score_a = peer_id_match_score(a.1.peer_id.as_deref(), context_deps);
            let score_b = peer_id_match_score(b.1.peer_id.as_deref(), context_deps);
            score_a.cmp(&score_b).then_with(|| a.2.cmp(&b.2))
        })
        .map(|(k, p, _)| (k.clone(), p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_npm_union_and_space_ranges() {
        let v18 = Version::parse("18.3.1").unwrap();
        let v19 = Version::parse("19.0.0").unwrap();
        let v19_canary = Version::parse("19.0.0-canary.1").unwrap();

        assert!(npm_range_matches("^17.0.0 || ^18.0.0", &v18));
        assert!(!npm_range_matches("^17.0.0 || ^18.0.0", &v19));
        assert!(npm_range_matches(">=18.0.0 <19.0.0", &v18));
        assert!(!npm_range_matches(">=18.0.0 <19.0.0", &v19));
        assert!(!npm_range_matches("^19.0.0", &v19_canary));
        assert!(npm_range_matches("1.2.3 - 2.3.4", &Version::parse("2.0.0").unwrap()));
        assert!(npm_range_matches("18.x", &v18));
    }

    #[test]
    fn preserves_npm_alias_specs_for_linking() {
        let recorded = format_recorded_range("my-lodash", "lodash", "^4.17.21");
        assert_eq!(recorded, "npm:lodash@^4.17.21");
        let (real_name, real_range) = resolve_npm_alias("my-lodash", &recorded);
        assert_eq!(real_name, "lodash");
        assert_eq!(real_range, "^4.17.21");
    }

    #[test]
    fn matches_peer_context_split_keys_per_consumer() {
        let make_pkg = |peer_id: Option<&str>, peer_ver: &str| LockedPackage {
            name: "react-router".to_string(),
            version: "6.28.0".to_string(),
            source_kind: Some("registry".to_string()),
            peer_id: peer_id.map(str::to_string),
            peer_dependencies: BTreeMap::from([("react".to_string(), peer_ver.to_string())]),
            ..Default::default()
        };

        let lock = SageLock {
            lockfile_version: 2,
            packages: BTreeMap::from([
                (
                    "react-router@6.28.0".to_string(),
                    make_pkg(Some("react@^18.3.1"), "^18.3.1"),
                ),
                (
                    "react-router@6.28.0(react@^19.0.0)".to_string(),
                    make_pkg(Some("react@^19.0.0"), "^19.0.0"),
                ),
            ]),
            ..Default::default()
        };

        let ctx_18 = BTreeMap::from([("react".to_string(), "^18.3.1".to_string())]);
        let ctx_19 = BTreeMap::from([("react".to_string(), "^19.0.0".to_string())]);

        assert_eq!(
            find_matching_locked_with_context(&lock, "react-router", "^6.28.0", &ctx_18)
                .map(|(k, _)| k),
            Some("react-router@6.28.0".to_string())
        );
        assert_eq!(
            find_matching_locked_with_context(&lock, "react-router", "^6.28.0", &ctx_19)
                .map(|(k, _)| k),
            Some("react-router@6.28.0(react@^19.0.0)".to_string())
        );
    }

    #[tokio::test]
    async fn reuses_locked_subgraph_incrementally_and_populates_exact_edges() {
        let tmp = std::env::temp_dir().join("sage-incremental-lock-test");
        let _ = fs::remove_dir_all(&tmp);
        let local_a = tmp.join("local-a");
        fs::create_dir_all(&local_a).unwrap();
        fs::write(
            local_a.join("package.json"),
            r#"{"name":"local-a","version":"1.0.0","dependencies":{"chalk":"^5.3.0"}}"#,
        )
        .unwrap();

        let root_pkg = PackageJson {
            name: "app".to_string(),
            version: "1.0.0".to_string(),
            dependencies: BTreeMap::from([("local-a".to_string(), "file:./local-a".to_string())]),
            ..Default::default()
        };

        let prev_lock = SageLock {
            lockfile_version: 2,
            root_dependencies: BTreeMap::from([("local-a".to_string(), "file:./local-a".to_string())]),
            packages: BTreeMap::from([
                (
                    "chalk@5.3.0".to_string(),
                    LockedPackage {
                        name: "chalk".to_string(),
                        version: "5.3.0".to_string(),
                        tarball: "https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz".to_string(),
                        integrity: Some("sha512-test".to_string()),
                        source_kind: Some("registry".to_string()),
                        ..Default::default()
                    },
                ),
                (
                    "orphan-pkg@1.0.0".to_string(),
                    LockedPackage {
                        name: "orphan-pkg".to_string(),
                        version: "1.0.0".to_string(),
                        tarball: "https://registry.npmjs.org/orphan/-/orphan-1.0.0.tgz".to_string(),
                        source_kind: Some("registry".to_string()),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };

        let npmrc = crate::npmrc::NpmrcConfig::default();
        let client = RegistryClient::with_npmrc(npmrc).unwrap();
        let (next_lock, stats) =
            resolve_graph_with_lockfile(&tmp, &root_pkg, &client, false, Some(&prev_lock), false)
                .await
                .unwrap();

        assert_eq!(next_lock.lockfile_version, 2);
        assert!(next_lock.packages.contains_key("chalk@5.3.0"));
        assert!(!next_lock.packages.contains_key("orphan-pkg@1.0.0"));
        assert_eq!(stats.reused_from_lockfile, 1);
        assert_eq!(
            next_lock
                .resolved_root_dependencies
                .get("local-a")
                .map(|s| s.as_str()),
            Some("local-a@1.0.0")
        );
        assert_eq!(
            next_lock.packages["local-a@1.0.0"]
                .resolved_dependencies
                .get("chalk")
                .map(|s| s.as_str()),
            Some("chalk@5.3.0")
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pick_best_version_enforces_minimum_release_age_cooldown() {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let fresh_ts = format!(
            "{}",
            "2099-01-01T00:00:00Z" // guaranteed newer than current time
        );
        let old_ts = "2020-01-01T00:00:00Z".to_string();
        assert!(now_secs > 1_577_836_800);

        let raw = format!(
            r#"{{
                "name": "cooldown-pkg",
                "dist-tags": {{ "latest": "1.2.0" }},
                "time": {{
                    "1.0.0": "{old_ts}",
                    "1.1.0": "{old_ts}",
                    "1.2.0": "{fresh_ts}"
                }},
                "versions": {{
                    "1.0.0": {{ "version": "1.0.0", "dist": {{ "tarball": "https://registry.npmjs.org/a/-/a-1.0.0.tgz" }} }},
                    "1.1.0": {{ "version": "1.1.0", "dist": {{ "tarball": "https://registry.npmjs.org/a/-/a-1.1.0.tgz" }} }},
                    "1.2.0": {{ "version": "1.2.0", "dist": {{ "tarball": "https://registry.npmjs.org/a/-/a-1.2.0.tgz" }} }}
                }}
            }}"#
        );
        let pkg: RegistryPackage = serde_json::from_str(&raw).unwrap();
        assert_eq!(pick_best_version(&pkg, "latest", 0).as_deref(), Some("1.2.0"));
        assert_eq!(
            pick_best_version(&pkg, "latest", 1440).as_deref(),
            Some("1.1.0")
        );
        assert_eq!(
            pick_best_version(&pkg, "^1.0.0", 1440).as_deref(),
            Some("1.1.0")
        );
    }

    #[test]
    fn parses_bare_protocol_specs_and_patch_protocol() {
        assert_eq!(
            parse_package_spec("./dist/widget-1.2.0.tgz"),
            ("./dist/widget-1.2.0.tgz".to_string(), None)
        );
        assert_eq!(
            parse_package_spec("git+ssh://git@gitlab.company.com/team/pkg.git#v1.0.0"),
            (
                "git+ssh://git@gitlab.company.com/team/pkg.git#v1.0.0".to_string(),
                None
            )
        );
        assert_eq!(
            parse_package_spec("portal:../packages/sdk"),
            ("portal:../packages/sdk".to_string(), None)
        );
        assert_eq!(
            parse_package_spec("@acme/ui@portal:./packages/ui"),
            ("@acme/ui".to_string(), Some("portal:./packages/ui".to_string()))
        );
        assert_eq!(
            parse_patch_protocol("patch:lodash@npm%3A4.17.21#./patches/lodash.patch"),
            Some((
                "lodash".to_string(),
                "4.17.21".to_string(),
                Some("./patches/lodash.patch".to_string())
            ))
        );
        assert_eq!(
            parse_patch_protocol("patch:@acme/core@^2.0.0#./patches/core.patch"),
            Some((
                "@acme/core".to_string(),
                "^2.0.0".to_string(),
                Some("./patches/core.patch".to_string())
            ))
        );
    }
}
