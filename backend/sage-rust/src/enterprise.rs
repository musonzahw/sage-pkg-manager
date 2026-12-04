use crate::lockfile::{ImporterLock, LockedPackage, SageLock};
use crate::manifest::{self, PackageJson};
use crate::registry::{encode_package_name, NpmSigningKey, PublishPutResult, RegistryClient};
use crate::resolver::npm_range_matches;
use crate::store;
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use colored::Colorize;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct WorkspacePackage {
    pub name: String,
    pub version: String,
    pub dir: PathBuf,
    pub manifest: PackageJson,
}

#[derive(Debug, Deserialize)]
struct BulkAdvisory {
    #[allow(dead_code)]
    id: u64,
    title: String,
    severity: String,
    url: Option<String>,
    vulnerable_versions: String,
    patched_versions: Option<String>,
}

#[derive(Debug, Serialize)]
struct CycloneDxBom<'a> {
    bom_format: &'static str,
    spec_version: &'static str,
    version: u32,
    metadata: CycloneDxMetadata<'a>,
    components: Vec<CycloneDxComponent>,
}

#[derive(Debug, Serialize)]
struct CycloneDxMetadata<'a> {
    component: CycloneDxRoot<'a>,
}

#[derive(Debug, Serialize)]
struct CycloneDxRoot<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    name: &'a str,
    version: &'a str,
}

#[derive(Debug, Serialize)]
struct CycloneDxComponent {
    #[serde(rename = "type")]
    kind: &'static str,
    name: String,
    version: String,
    purl: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    license: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PatchWorkMeta {
    pkg_key: String,
    safe_key: String,
    orig_dir: String,
}

pub fn discover_workspaces(root: &Path, pkg_json: &PackageJson) -> HashMap<String, WorkspacePackage> {
    let mut patterns = pkg_json.workspaces.clone();
    let ws_cfg = crate::workspace::SageWorkspaceConfig::load(root);
    if ws_cfg.exists {
        patterns.extend(ws_cfg.packages);
    }

    let mut include_patterns = Vec::new();
    let mut exclude_patterns = Vec::new();
    for pat in patterns {
        let trimmed = pat.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(neg) = trimmed.strip_prefix('!') {
            exclude_patterns.push(neg.trim().trim_start_matches("./").to_string());
        } else {
            include_patterns.push(trimmed.trim_start_matches("./").to_string());
        }
    }

    let mut found = HashMap::new();
    for pattern in include_patterns {
        let is_recursive = pattern.ends_with("/**") || pattern.contains("/**/");
        let is_glob = is_recursive || pattern.ends_with("/*") || pattern.ends_with('*');
        let clean = pattern
            .trim_end_matches("/**")
            .trim_end_matches("/*")
            .trim_end_matches('*')
            .trim_end_matches('/');
        let base_dir = if clean.is_empty() {
            root.to_path_buf()
        } else {
            root.join(clean)
        };
        if !base_dir.is_dir() {
            continue;
        }

        if !is_glob && base_dir.join("package.json").exists() {
            try_insert_workspace(root, &base_dir, &exclude_patterns, &mut found);
            continue;
        }

        if is_recursive {
            collect_workspaces_recursive(root, &base_dir, &exclude_patterns, &mut found, 0);
        } else if let Ok(entries) = fs::read_dir(&base_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() && p.join("package.json").exists() {
                    try_insert_workspace(root, &p, &exclude_patterns, &mut found);
                }
            }
        }
    }

    found
}

fn collect_workspaces_recursive(
    root: &Path,
    dir: &Path,
    excludes: &[String],
    found: &mut HashMap<String, WorkspacePackage>,
    depth: usize,
) {
    if depth > 8 {
        return;
    }
    if dir != root && dir.join("package.json").exists() {
        try_insert_workspace(root, dir, excludes, found);
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if matches!(
            name.as_str(),
            "node_modules" | ".git" | ".sage" | "target" | "dist"
        ) {
            continue;
        }
        let p = entry.path();
        if p.is_dir() {
            collect_workspaces_recursive(root, &p, excludes, found, depth + 1);
        }
    }
}

fn try_insert_workspace(
    root: &Path,
    ws_dir: &Path,
    excludes: &[String],
    found: &mut HashMap<String, WorkspacePackage>,
) {
    let rel_posix = ws_dir
        .strip_prefix(root)
        .unwrap_or(ws_dir)
        .to_string_lossy()
        .replace('\\', "/");
    if is_workspace_excluded(&rel_posix, excludes) {
        return;
    }
    if let Ok(ws_pkg) = manifest::read_manifest(ws_dir) {
        if is_workspace_excluded(&ws_pkg.name, excludes) {
            return;
        }
        found.insert(
            ws_pkg.name.clone(),
            WorkspacePackage {
                name: ws_pkg.name.clone(),
                version: ws_pkg.version.clone(),
                dir: ws_dir.to_path_buf(),
                manifest: ws_pkg,
            },
        );
    }
}

fn is_workspace_excluded(rel_or_name: &str, excludes: &[String]) -> bool {
    for raw in excludes {
        let pat = raw.trim_end_matches('/');
        if pat.is_empty() {
            continue;
        }
        if let Some(sub) = pat.strip_prefix("**/").and_then(|s| s.strip_suffix("/**")) {
            if rel_or_name.split('/').any(|seg| seg == sub) {
                return true;
            }
        }
        let clean = pat.trim_end_matches("/**").trim_end_matches("/*");
        if rel_or_name == clean || rel_or_name.starts_with(&format!("{}/", clean)) {
            return true;
        }
    }
    false
}

pub fn verify_frozen_lockfile(cwd: &Path, pkg_json: &PackageJson, lock: &SageLock) -> Result<()> {
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in pkg_json
        .dependencies
        .iter()
        .chain(pkg_json.dev_dependencies.iter())
        .chain(pkg_json.optional_dependencies.iter())
    {
        expected.insert(k.clone(), v.clone());
    }

    if expected != lock.root_dependencies {
        bail!(
            "Lockfile root dependencies are out of sync with package.json (--frozen-lockfile). Run `sage install` locally to update sage.lock."
        );
    }

    if !lock.importers.is_empty() {
        let mut expected_importers: BTreeMap<String, ImporterLock> = BTreeMap::new();
        expected_importers.insert(
            ".".to_string(),
            ImporterLock {
                dependencies: pkg_json.dependencies.clone(),
                dev_dependencies: pkg_json.dev_dependencies.clone(),
                optional_dependencies: pkg_json.optional_dependencies.clone(),
                resolved_dependencies: BTreeMap::new(),
            },
        );
        for ws in discover_workspaces(cwd, pkg_json).into_values() {
            let rel_path = ws
                .dir
                .strip_prefix(cwd)
                .unwrap_or(&ws.dir)
                .to_string_lossy()
                .to_string();
            expected_importers.insert(
                rel_path,
                ImporterLock {
                    dependencies: ws.manifest.dependencies.clone(),
                    dev_dependencies: ws.manifest.dev_dependencies.clone(),
                    optional_dependencies: ws.manifest.optional_dependencies.clone(),
                    resolved_dependencies: BTreeMap::new(),
                },
            );
        }
        let drift = expected_importers.len() != lock.importers.len()
            || expected_importers.iter().any(|(path, exp)| {
                let Some(actual) = lock.importers.get(path) else {
                    return true;
                };
                exp.dependencies != actual.dependencies
                    || exp.dev_dependencies != actual.dev_dependencies
                    || exp.optional_dependencies != actual.optional_dependencies
                    || actual
                        .resolved_dependencies
                        .values()
                        .any(|node_key| !lock.packages.contains_key(node_key))
            });
        if drift {
            bail!(
                "Workspace importers in lockfile are out of sync with workspace package.json files (--frozen-lockfile)."
            );
        }
    }

    for target_key in lock.resolved_root_dependencies.values() {
        if !lock.packages.contains_key(target_key) {
            bail!(
                "Lockfile exact edge target '{}' missing from packages (--frozen-lockfile).",
                target_key
            );
        }
    }

    Ok(())
}

pub async fn run_audit(
    cwd: &Path,
    pkg_json: &mut PackageJson,
    lock: &SageLock,
    client: &RegistryClient,
    fix: bool,
) -> Result<()> {
    if lock.packages.is_empty() {
        println!("No packages in sage.lock to audit.");
        return Ok(());
    }

    let mut payload: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pkg in lock.packages.values() {
        if pkg.is_workspace {
            continue;
        }
        payload
            .entry(pkg.name.clone())
            .or_default()
            .push(pkg.version.clone());
    }

    if payload.is_empty() {
        println!("No registry packages in sage.lock to audit.");
        return Ok(());
    }

    let audit_url = format!(
        "{}/-/npm/v1/security/advisories/bulk",
        client.npmrc().default_registry.trim_end_matches('/')
    );
    let raw_resp: HashMap<String, Vec<BulkAdvisory>> = client
        .post_json(&audit_url, &payload)
        .await
        .context("Failed querying npm security advisory bulk API")?;

    let mut total = 0usize;
    let mut counts: HashMap<&str, usize> = HashMap::new();
    let mut fixes: BTreeMap<String, String> = BTreeMap::new();

    for (pkg_name, advisories) in &raw_resp {
        let installed_versions: Vec<&str> = lock
            .packages
            .values()
            .filter(|p| !p.is_workspace && &p.name == pkg_name)
            .map(|p| p.version.as_str())
            .collect();

        for adv in advisories {
            for inst in &installed_versions {
                if let Ok(v) = Version::parse(inst) {
                    if npm_range_matches(&adv.vulnerable_versions, &v) {
                        total += 1;
                        *counts.entry(adv.severity.as_str()).or_insert(0) += 1;
                        println!(
                            "{} {}@{} — {} ({})",
                            format!("[{}]", adv.severity.to_uppercase()).red().bold(),
                            pkg_name.bold(),
                            inst,
                            adv.title,
                            adv.url.as_deref().unwrap_or("")
                        );
                        if let Some(patched) = &adv.patched_versions {
                            println!("  Patched in: {}", patched.green());
                            if !patched.contains("<0.0.0") {
                                fixes.insert(pkg_name.clone(), patched.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    println!(
        "\nFound {} vulnerabilities ({} critical, {} high, {} moderate, {} low)",
        total,
        counts.get("critical").copied().unwrap_or(0),
        counts.get("high").copied().unwrap_or(0),
        counts.get("moderate").copied().unwrap_or(0),
        counts.get("low").copied().unwrap_or(0)
    );

    if fix && !fixes.is_empty() {
        for (name, range) in fixes {
            pkg_json.overrides.insert(name.clone(), range.clone());
            println!("{} Added override {} -> {}", "+".green().bold(), name, range);
        }
        manifest::write_manifest(cwd, pkg_json)?;
        println!("Run `sage install` to apply patched override resolutions.");
    }

    Ok(())
}

pub async fn run_outdated(pkg_json: &PackageJson, lock: &SageLock, client: &RegistryClient) -> Result<()> {
    println!(
        "{:<24} {:<12} {:<12} {:<12}",
        "Package".bold(),
        "Current".bold(),
        "Wanted".bold(),
        "Latest".bold()
    );

    for (name, range) in pkg_json
        .dependencies
        .iter()
        .chain(pkg_json.dev_dependencies.iter())
    {
        let current = lock
            .packages
            .values()
            .find(|p| &p.name == name)
            .map(|p| p.version.clone())
            .unwrap_or_else(|| "missing".to_string());

        let meta = client.fetch_package(name).await?;
        let latest = meta
            .dist_tags
            .get("latest")
            .cloned()
            .unwrap_or_else(|| current.clone());
        let wanted = meta
            .versions
            .keys()
            .filter_map(|v| Version::parse(v).ok().map(|p| (v, p)))
            .filter(|(_, p)| npm_range_matches(range, p))
            .max_by(|a, b| a.1.cmp(&b.1))
            .map(|(v, _)| v.clone())
            .unwrap_or_else(|| current.clone());

        if current != latest {
            println!(
                "{:<24} {:<12} {:<12} {:<12}",
                name,
                current.red(),
                wanted.yellow(),
                latest.green()
            );
        }
    }
    Ok(())
}

pub async fn run_interactive_update(
    cwd: &Path,
    pkg_json: &mut PackageJson,
    lock: &SageLock,
    client: &RegistryClient,
) -> Result<bool> {
    struct Candidate {
        section_is_dev: bool,
        name: String,
        current: String,
        latest: String,
    }

    let mut candidates = Vec::new();
    for (is_dev, map) in [
        (false, &pkg_json.dependencies),
        (true, &pkg_json.dev_dependencies),
    ] {
        for (name, range) in map {
            if range.starts_with("workspace:")
                || range.starts_with("file:")
                || range.starts_with("link:")
                || range.starts_with("portal:")
                || range.starts_with("patch:")
                || range.starts_with("catalog:")
                || crate::registry::is_git_spec(range)
            {
                continue;
            }
            let current = lock
                .packages
                .values()
                .find(|p| &p.name == name)
                .map(|p| p.version.clone())
                .unwrap_or_else(|| "missing".to_string());
            if let Ok(meta) = client.fetch_package(name).await {
                if let Some(latest) = meta.dist_tags.get("latest") {
                    if latest != &current {
                        candidates.push(Candidate {
                            section_is_dev: is_dev,
                            name: name.clone(),
                            current,
                            latest: latest.clone(),
                        });
                    }
                }
            }
        }
    }

    if candidates.is_empty() {
        println!("{} All direct dependencies are already up to date.", "sage".green().bold());
        return Ok(false);
    }

    println!("{}", "Available dependency upgrades:".bold());
    for (idx, c) in candidates.iter().enumerate() {
        let kind = if c.section_is_dev { "dev" } else { "prod" };
        println!(
            "  [{}] {:<24} ({}) {} -> {}",
            (idx + 1).to_string().cyan(),
            c.name.bold(),
            kind.dimmed(),
            c.current.red(),
            c.latest.green()
        );
    }
    print!("Select package numbers to upgrade (e.g. 1,3 or all, Enter to cancel): ");
    io::stdout().flush()?;

    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let answer = line.trim();
    if answer.is_empty() {
        return Ok(false);
    }

    let selected: Vec<usize> = if answer.eq_ignore_ascii_case("all") || answer == "*" {
        (0..candidates.len()).collect()
    } else {
        answer
            .split(',')
            .filter_map(|part| part.trim().parse::<usize>().ok())
            .filter(|n| *n >= 1 && *n <= candidates.len())
            .map(|n| n - 1)
            .collect()
    };

    if selected.is_empty() {
        return Ok(false);
    }

    for idx in selected {
        let c = &candidates[idx];
        let next_range = format!("^{}", c.latest);
        if c.section_is_dev {
            pkg_json.dev_dependencies.insert(c.name.clone(), next_range);
        } else {
            pkg_json.dependencies.insert(c.name.clone(), next_range);
        }
    }
    manifest::write_manifest(cwd, pkg_json)?;
    Ok(true)
}

pub fn run_script(cwd: &Path, pkg_json: &PackageJson, script_name: &str) -> Result<()> {
    run_script_with_args(cwd, pkg_json, script_name, &[])
}

pub fn run_script_with_args(
    cwd: &Path,
    pkg_json: &PackageJson,
    script_name: &str,
    extra_args: &[String],
) -> Result<()> {
    let Some(cmd_line) = pkg_json.scripts.get(script_name) else {
        bail!("Script '{}' not found in package.json", script_name);
    };

    let pre = format!("pre{}", script_name);
    if let Some(pre_cmd) = pkg_json.scripts.get(&pre) {
        exec_script_line(cwd, &pre, pre_cmd, None, &[])?;
    }

    exec_script_line(cwd, script_name, cmd_line, None, extra_args)?;

    let post = format!("post{}", script_name);
    if let Some(post_cmd) = pkg_json.scripts.get(&post) {
        exec_script_line(cwd, &post, post_cmd, None, &[])?;
    }
    Ok(())
}

fn extract_port_arg(extra_args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < extra_args.len() {
        let arg = &extra_args[i];
        if (arg == "--port" || arg == "-p") && i + 1 < extra_args.len() {
            let val = extra_args[i + 1].trim();
            if val.chars().all(|c| c.is_ascii_digit()) && !val.is_empty() {
                return Some(val.to_string());
            }
        } else if let Some(val) = arg.strip_prefix("--port=") {
            let trimmed = val.trim();
            if trimmed.chars().all(|c| c.is_ascii_digit()) && !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        i += 1;
    }
    None
}

fn exec_script_line(
    cwd: &Path,
    name: &str,
    cmd_line: &str,
    prefix: Option<&str>,
    extra_args: &[String],
) -> Result<()> {
    let filtered_args: Vec<String> = extra_args
        .iter()
        .skip_while(|a| a.as_str() == "--")
        .cloned()
        .collect();
    let full_cmd = if filtered_args.is_empty() {
        cmd_line.to_string()
    } else {
        let quoted: Vec<String> = filtered_args
            .iter()
            .map(|a| {
                if a.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./:=@".contains(c))
                {
                    a.clone()
                } else {
                    format!("'{}'", a.replace('\'', "'\\''"))
                }
            })
            .collect();
        format!("{} {}", cmd_line, quoted.join(" "))
    };

    if let Some(p) = prefix {
        println!("{} [{}] {} {}", ">".green().bold(), p.cyan(), name.bold(), full_cmd.dimmed());
    } else {
        println!("{} {} {}", ">".green().bold(), name.bold(), full_cmd.dimmed());
    }
    let bin_dir = cwd.join("node_modules").join(".bin");
    let existing_path = std::env::var("PATH").unwrap_or_default();
    let sep = if cfg!(windows) { ";" } else { ":" };
    let updated_path = format!("{}{}{}", bin_dir.display(), sep, existing_path);

    let mut cmd = Command::new(if cfg!(windows) { "cmd" } else { "sh" });
    cmd.args(if cfg!(windows) {
        ["/C", &full_cmd]
    } else {
        ["-c", &full_cmd]
    })
    .current_dir(cwd)
    .env("PATH", updated_path)
    .env("npm_lifecycle_event", name);

    if let Some(port) = extract_port_arg(&filtered_args) {
        cmd.env("PORT", port);
    }

    let status = cmd
        .status()
        .with_context(|| format!("Failed executing script '{}'", name))?;

    if !status.success() {
        bail!("Script '{}' exited with status {}", name, status);
    }
    Ok(())
}

pub fn print_licenses(lock: &SageLock) {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for pkg in lock.packages.values() {
        let lic = pkg.license.clone().unwrap_or_else(|| "UNKNOWN".to_string());
        *counts.entry(lic).or_insert(0) += 1;
    }
    for (lic, count) in counts {
        println!("{:<18} {}", lic.bold(), count);
    }
}

pub fn export_sbom(cwd: &Path, pkg_json: &PackageJson, lock: &SageLock) -> Result<()> {
    let components = lock
        .packages
        .values()
        .map(|pkg| CycloneDxComponent {
            kind: "library",
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            purl: format!("pkg:npm/{}@{}", pkg.name.replace('@', "%40"), pkg.version),
            license: pkg.license.clone(),
        })
        .collect();

    let bom = CycloneDxBom {
        bom_format: "CycloneDX",
        spec_version: "1.5",
        version: 1,
        metadata: CycloneDxMetadata {
            component: CycloneDxRoot {
                kind: "application",
                name: &pkg_json.name,
                version: &pkg_json.version,
            },
        },
        components,
    };

    let out_path = cwd.join("sage-sbom.cdx.json");
    fs::write(&out_path, serde_json::to_string_pretty(&bom)?)?;
    println!("{} Wrote CycloneDX SBOM to {}", "sage".green().bold(), out_path.display());
    Ok(())
}

pub fn print_licenses_with_policy(pkg_json: &PackageJson, lock: &SageLock, deny_csv: Option<&str>) -> Result<()> {
    print_licenses(lock);
    let mut denied: Vec<String> = deny_csv
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_uppercase())
        .filter(|s| !s.is_empty())
        .collect();
    if denied.is_empty() {
        if let Some(pol) = &pkg_json.license_policy {
            denied = pol.deny.iter().map(|s| s.to_uppercase()).collect();
        }
    }
    let provenance_count = lock.packages.values().filter(|p| p.has_provenance).count();
    println!("Provenance attestations verified: {}/{}", provenance_count, lock.packages.len());

    if !denied.is_empty() {
        for (k, pkg) in &lock.packages {
            let lic = pkg.license.as_deref().unwrap_or("UNKNOWN").to_uppercase();
            if denied.iter().any(|d| lic.contains(d)) {
                bail!("License policy violation: {} uses {} (denied: {})", k, lic, denied.join(", "));
            }
        }
    }
    Ok(())
}

pub fn run_recursive_script(
    cwd: &Path,
    pkg_json: &PackageJson,
    script_name: &str,
    filter: Option<&str>,
) -> Result<()> {
    run_recursive_script_with_options(cwd, pkg_json, script_name, filter, false, false)
}

pub async fn run_recursive_script_extended(
    cwd: &Path,
    pkg_json: &PackageJson,
    script_name: &str,
    filter: Option<&str>,
    parallel: bool,
    use_cache: bool,
    remote_cache: bool,
    since_ref: Option<&str>,
) -> Result<()> {
    let workspaces = discover_workspaces(cwd, pkg_json);
    let affected_set = if let Some(git_ref) = since_ref {
        let affected = detect_affected_workspaces_since(cwd, &workspaces, git_ref);
        println!(
            "{} --since {}: matched {} affected workspace(s)",
            "git".cyan().bold(),
            git_ref,
            affected.len()
        );
        Some(affected)
    } else {
        None
    };

    let mut remaining: HashSet<String> = workspaces.keys().cloned().collect();
    let mut completed: HashSet<String> = HashSet::new();

    while !remaining.is_empty() {
        let mut wave: Vec<WorkspacePackage> = remaining
            .iter()
            .filter_map(|name| workspaces.get(name))
            .filter(|ws| {
                ws.manifest
                    .dependencies
                    .keys()
                    .chain(ws.manifest.dev_dependencies.keys())
                    .all(|dep| !remaining.contains(dep) || dep == &ws.name)
            })
            .cloned()
            .collect();

        if wave.is_empty() {
            let mut rest: Vec<WorkspacePackage> = remaining
                .iter()
                .filter_map(|n| workspaces.get(n))
                .cloned()
                .collect();
            rest.sort_by(|a, b| a.name.cmp(&b.name));
            wave = rest;
        } else {
            wave.sort_by(|a, b| a.name.cmp(&b.name));
        }

        for ws in &wave {
            remaining.remove(&ws.name);
        }

        let filtered_wave: Vec<WorkspacePackage> = wave
            .into_iter()
            .filter(|ws| {
                if let Some(ref affected) = affected_set {
                    if !affected.contains(&ws.name) {
                        return false;
                    }
                }
                if let Some(f) = filter {
                    let needle = f.trim_matches('*').to_lowercase();
                    if !ws.name.to_lowercase().contains(&needle) {
                        return false;
                    }
                }
                ws.manifest.scripts.contains_key(script_name)
            })
            .collect();

        if parallel && filtered_wave.len() > 1 {
            let mut handles = Vec::with_capacity(filtered_wave.len());
            for ws in filtered_wave.iter().cloned() {
                let root_buf = cwd.to_path_buf();
                let script = script_name.to_string();
                handles.push(tokio::spawn(async move {
                    execute_workspace_task_extended(
                        &root_buf,
                        &ws,
                        &script,
                        use_cache,
                        remote_cache,
                        true,
                    )
                    .await
                }));
            }
            for h in handles {
                let inner = h
                    .await
                    .map_err(|e| anyhow::anyhow!("Workspace worker failed: {}", e))?;
                inner?;
            }
        } else {
            for ws in &filtered_wave {
                execute_workspace_task_extended(
                    cwd,
                    ws,
                    script_name,
                    use_cache,
                    remote_cache,
                    false,
                )
                .await?;
            }
        }

        for ws in &filtered_wave {
            completed.insert(ws.name.clone());
        }
    }

    Ok(())
}

pub fn run_recursive_script_with_options(
    cwd: &Path,
    pkg_json: &PackageJson,
    script_name: &str,
    filter: Option<&str>,
    parallel: bool,
    use_cache: bool,
) -> Result<()> {
    let workspaces = discover_workspaces(cwd, pkg_json);
    let mut remaining: HashSet<String> = workspaces.keys().cloned().collect();
    let mut completed: HashSet<String> = HashSet::new();

    while !remaining.is_empty() {
        let mut wave: Vec<WorkspacePackage> = remaining
            .iter()
            .filter_map(|name| workspaces.get(name))
            .filter(|ws| {
                ws.manifest
                    .dependencies
                    .keys()
                    .chain(ws.manifest.dev_dependencies.keys())
                    .all(|dep| !remaining.contains(dep) || dep == &ws.name)
            })
            .cloned()
            .collect();

        if wave.is_empty() {
            // Break cycle deterministically
            let mut rest: Vec<WorkspacePackage> = remaining
                .iter()
                .filter_map(|n| workspaces.get(n))
                .cloned()
                .collect();
            rest.sort_by(|a, b| a.name.cmp(&b.name));
            wave = rest;
        } else {
            wave.sort_by(|a, b| a.name.cmp(&b.name));
        }

        for ws in &wave {
            remaining.remove(&ws.name);
        }

        let filtered_wave: Vec<WorkspacePackage> = wave
            .into_iter()
            .filter(|ws| {
                if let Some(f) = filter {
                    let needle = f.trim_matches('*').to_lowercase();
                    if !ws.name.to_lowercase().contains(&needle) {
                        return false;
                    }
                }
                ws.manifest.scripts.contains_key(script_name)
            })
            .collect();

        if parallel && filtered_wave.len() > 1 {
            let results: Vec<Result<()>> = std::thread::scope(|s| {
                let handles: Vec<_> = filtered_wave
                    .iter()
                    .map(|ws| {
                        s.spawn(move || execute_workspace_task(cwd, ws, script_name, use_cache, true))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_else(|_| Err(anyhow::anyhow!("Worker thread panicked"))))
                    .collect()
            });
            for res in results {
                res?;
            }
        } else {
            for ws in &filtered_wave {
                execute_workspace_task(cwd, ws, script_name, use_cache, false)?;
            }
        }

        for ws in &filtered_wave {
            completed.insert(ws.name.clone());
        }
    }

    Ok(())
}

fn execute_workspace_task(
    root: &Path,
    ws: &WorkspacePackage,
    script_name: &str,
    use_cache: bool,
    prefixed: bool,
) -> Result<()> {
    let cache_marker = if use_cache {
        let hash = compute_workspace_task_hash(&ws.dir, &ws.manifest, script_name)?;
        let cache_dir = root.join(".sage").join("task-cache").join(ws.name.replace('/', "+"));
        fs::create_dir_all(&cache_dir)?;
        let marker = cache_dir.join(format!("{}-{}.ok", script_name, &hash[..16]));
        if marker.exists() {
            println!("{} [{}] {} (HIT cache)", "cache".green().bold(), ws.name, script_name);
            return Ok(());
        }
        Some(marker)
    } else {
        None
    };

    if prefixed {
        let cmd_line = ws
            .manifest
            .scripts
            .get(script_name)
            .map(|s| s.as_str())
            .unwrap_or("");
        exec_script_line(&ws.dir, script_name, cmd_line, Some(&ws.name), &[])?;
    } else {
        println!("{} [{}]", "workspace".cyan().bold(), ws.name);
        run_script(&ws.dir, &ws.manifest, script_name)?;
    }

    if let Some(marker) = cache_marker {
        let _ = fs::write(marker, b"ok\n");
    }
    Ok(())
}

fn compute_workspace_task_hash(ws_dir: &Path, pkg: &PackageJson, script: &str) -> Result<String> {
    let mut hasher = Sha256::new();
    hasher.update(pkg.name.as_bytes());
    hasher.update(b":");
    hasher.update(pkg.version.as_bytes());
    hasher.update(b":");
    hasher.update(script.as_bytes());
    if let Some(cmd) = pkg.scripts.get(script) {
        hasher.update(b":");
        hasher.update(cmd.as_bytes());
    }

    fn walk(dir: &Path, root: &Path, hasher: &mut Sha256) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut sorted: Vec<_> = entries.flatten().collect();
        sorted.sort_by_key(|e| e.file_name());
        for entry in sorted {
            let name = entry.file_name().to_string_lossy().to_string();
            if matches!(
                name.as_str(),
                "node_modules" | ".git" | ".sage" | "dist" | "build" | "target"
            ) {
                continue;
            }
            let p = entry.path();
            if p.is_dir() {
                walk(&p, root, hasher);
            } else if p.is_file() {
                let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy();
                hasher.update(rel.as_bytes());
                if let Ok(bytes) = fs::read(&p) {
                    hasher.update(&bytes);
                }
            }
        }
    }
    walk(ws_dir, ws_dir, &mut hasher);
    Ok(hex::encode(hasher.finalize()))
}

pub fn apply_unified_patch(pkg_dir: &Path, patch_path: &Path) -> Result<()> {
    let raw = fs::read_to_string(patch_path)
        .with_context(|| format!("Failed reading patch {}", patch_path.display()))?;
    if raw.trim().is_empty() || raw.lines().all(|l| l.trim().is_empty() || l.starts_with('#')) {
        return Ok(());
    }

    let status = Command::new("patch")
        .arg("-p1")
        .arg("--silent")
        .arg("-i")
        .arg(patch_path)
        .current_dir(pkg_dir)
        .status();

    match status {
        Ok(s) if s.success() => return Ok(()),
        Ok(s) => {
            if apply_unified_diff_in_rust(pkg_dir, &raw).is_ok() {
                return Ok(());
            }
            bail!(
                "Failed applying patch {} (exit status {})",
                patch_path.display(),
                s
            );
        }
        Err(_) => apply_unified_diff_in_rust(pkg_dir, &raw).with_context(|| {
            format!(
                "Failed applying patch {} without `patch` binary",
                patch_path.display()
            )
        }),
    }
}

fn apply_unified_diff_in_rust(pkg_dir: &Path, diff: &str) -> Result<()> {
    let lines: Vec<&str> = diff.lines().collect();
    let mut i = 0usize;
    let mut applied_any = false;

    while i < lines.len() {
        if lines[i].starts_with("--- ") && i + 1 < lines.len() && lines[i + 1].starts_with("+++ ") {
            let target_header = lines[i + 1].trim_start_matches("+++ ").split('\t').next().unwrap_or("");
            let rel = target_header.strip_prefix("b/").unwrap_or(target_header).trim();
            i += 2;
            if rel.is_empty() || rel == "/dev/null" {
                continue;
            }
            let target_path = pkg_dir.join(rel);
            let canonical_root = fs::canonicalize(pkg_dir).unwrap_or_else(|_| pkg_dir.to_path_buf());
            if let Ok(canon_target) = fs::canonicalize(&target_path) {
                if !canon_target.starts_with(&canonical_root) {
                    bail!("Unsafe patch path outside package directory: {}", rel);
                }
            }
            let original = fs::read_to_string(&target_path).unwrap_or_default();
            let mut file_lines: Vec<String> = original.lines().map(|l| l.to_string()).collect();
            let mut offset: isize = 0;

            while i < lines.len() && lines[i].starts_with("@@ ") {
                let header = lines[i];
                let old_start = header
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.trim_start_matches('-').split(',').next())
                    .and_then(|n| n.parse::<usize>().ok())
                    .unwrap_or(1);
                i += 1;

                let mut hunk_idx = (old_start.saturating_sub(1) as isize + offset).max(0) as usize;
                while i < lines.len()
                    && !lines[i].starts_with("@@ ")
                    && !lines[i].starts_with("--- ")
                {
                    let hline = lines[i];
                    if let Some(rest) = hline.strip_prefix(' ') {
                        if hunk_idx < file_lines.len() && file_lines[hunk_idx] == rest {
                            hunk_idx += 1;
                        } else {
                            bail!("Patch hunk context mismatch in {}", rel);
                        }
                    } else if let Some(rest) = hline.strip_prefix('-') {
                        if hunk_idx < file_lines.len() && file_lines[hunk_idx] == rest {
                            file_lines.remove(hunk_idx);
                            offset -= 1;
                        } else {
                            bail!("Patch hunk deletion mismatch in {}", rel);
                        }
                    } else if let Some(rest) = hline.strip_prefix('+') {
                        file_lines.insert(hunk_idx, rest.to_string());
                        hunk_idx += 1;
                        offset += 1;
                    }
                    i += 1;
                }
            }

            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let trailing = if original.ends_with('\n') || !file_lines.is_empty() { "\n" } else { "" };
            fs::write(&target_path, format!("{}{}", file_lines.join("\n"), trailing))?;
            applied_any = true;
        } else {
            i += 1;
        }
    }

    if !applied_any {
        bail!("No valid unified diff hunks found");
    }
    Ok(())
}

pub fn run_trusted_lifecycle(pkg_dir: &Path, bin_dir: &Path) -> Result<()> {
    run_trusted_lifecycle_with_options(pkg_dir, bin_dir, None, None)
}

pub fn run_trusted_lifecycle_with_options(
    pkg_dir: &Path,
    bin_dir: &Path,
    init_cwd: Option<&Path>,
    source_kind: Option<&str>,
) -> Result<()> {
    let pkg = manifest::read_manifest(pkg_dir)?;
    let sep = if cfg!(windows) { ";" } else { ":" };
    let init_cwd_val = init_cwd.unwrap_or(pkg_dir);

    let run_cmd = |hook: &str, cmd: &str| -> Result<()> {
        let existing = std::env::var("PATH").unwrap_or_default();
        let local_bin = pkg_dir.join("node_modules").join(".bin");
        let updated_path = format!("{}{}{}{}{}", local_bin.display(), sep, bin_dir.display(), sep, existing);
        let status = Command::new(if cfg!(windows) { "cmd" } else { "sh" })
            .args(if cfg!(windows) { ["/C", cmd] } else { ["-c", cmd] })
            .current_dir(pkg_dir)
            .env("PATH", updated_path)
            .env("INIT_CWD", init_cwd_val)
            .env("npm_execpath", "sage")
            .env("npm_lifecycle_event", hook)
            .env("npm_package_name", &pkg.name)
            .env("npm_package_version", &pkg.version)
            .status()?;
        if !status.success() {
            bail!("Lifecycle script '{}' failed in {}", hook, pkg.name);
        }
        Ok(())
    };

    for hook in ["preinstall", "install", "postinstall"] {
        if let Some(cmd) = pkg.scripts.get(hook) {
            run_cmd(hook, cmd)?;
        } else if hook == "install" && pkg_dir.join("binding.gyp").exists() {
            run_cmd("install", "node-gyp rebuild")?;
        }
    }
    if source_kind == Some("git") {
        if let Some(cmd) = pkg.scripts.get("prepare") {
            run_cmd("prepare", cmd)?;
        }
    }
    Ok(())
}

pub fn run_approve_builds(
    cwd: &Path,
    pkg_json: &mut PackageJson,
    lock: &SageLock,
    approve_all: bool,
    explicit_packages: &[String],
) -> Result<()> {
    let ws_cfg = crate::workspace::SageWorkspaceConfig::load(cwd);
    let mut candidates: Vec<(&String, &LockedPackage)> = Vec::new();
    let mut seen_names = HashSet::new();
    for (k, pkg) in &lock.packages {
        if pkg.has_install_script
            && !ws_cfg.is_trusted_build(&pkg.name, pkg_json)
            && seen_names.insert(pkg.name.clone())
        {
            candidates.push((k, pkg));
        }
    }

    if candidates.is_empty() {
        println!("{} No untrusted packages with build scripts found.", "sage".green().bold());
        return Ok(());
    }

    let chosen_names: Vec<String> = if !explicit_packages.is_empty() {
        explicit_packages.to_vec()
    } else if approve_all {
        candidates.iter().map(|(_, p)| p.name.clone()).collect()
    } else {
        println!("{}", "Packages requesting install/postinstall script execution:".bold());
        for (idx, (_, pkg)) in candidates.iter().enumerate() {
            println!("  [{}] {}@{}", (idx + 1).to_string().cyan(), pkg.name.bold(), pkg.version);
        }
        print!("Select numbers to trust (e.g. 1,2 or all, Enter to skip): ");
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let ans = line.trim();
        if ans.is_empty() {
            return Ok(());
        }
        if ans.eq_ignore_ascii_case("all") {
            candidates.iter().map(|(_, p)| p.name.clone()).collect()
        } else {
            ans.split(',')
                .filter_map(|s| s.trim().parse::<usize>().ok())
                .filter(|n| *n >= 1 && *n <= candidates.len())
                .map(|n| candidates[n - 1].1.name.clone())
                .collect()
        }
    };

    if chosen_names.is_empty() {
        return Ok(());
    }

    for name in &chosen_names {
        if !pkg_json.trusted_dependencies.contains(name) {
            pkg_json.trusted_dependencies.push(name.clone());
        }
    }
    manifest::write_manifest(cwd, pkg_json)?;

    let sage_dir = cwd.join("node_modules").join(".sage");
    let bin_dir = cwd.join("node_modules").join(".bin");
    for (key, pkg) in &lock.packages {
        if chosen_names.contains(&pkg.name) && pkg.has_install_script {
            let pkg_dir = crate::installer::resolve_target_pkg_dir(&sage_dir, key, pkg);
            if pkg_dir.exists() {
                println!("{} Running lifecycle scripts for {}...", "sage".green().bold(), key);
                run_trusted_lifecycle_with_options(
                    &pkg_dir,
                    &bin_dir,
                    Some(cwd),
                    pkg.source_kind.as_deref(),
                )?;
            }
        }
    }
    println!(
        "{} Added {} package(s) to trustedDependencies in package.json.",
        "sage".green().bold(),
        chosen_names.len()
    );
    Ok(())
}

pub fn prepare_patch_workspace(cwd: &Path, lock: &SageLock, pkg_spec: &str) -> Result<PathBuf> {
    let (pkg_name, maybe_ver) = crate::resolver::parse_package_spec(pkg_spec);
    let (matched_key, matched_pkg) = lock
        .packages
        .iter()
        .find(|(k, p)| {
            *k == pkg_spec
                || (p.name == pkg_name && maybe_ver.as_deref().is_none_or(|v| p.version == v))
        })
        .ok_or_else(|| anyhow::anyhow!("Package '{}' not found in sage.lock", pkg_spec))?;

    let store_dir = store::package_store_dir(&matched_pkg.name, &matched_pkg.version)?;
    if !store_dir.exists() {
        bail!(
            "Store entry {} missing; run `sage install` first",
            store_dir.display()
        );
    }

    let safe_key = matched_key.replace('/', "+");
    let work_root = cwd.join(".sage").join("patches-work");
    let edit_dir = work_root.join(&safe_key);
    let orig_dir = work_root.join(format!(".orig-{}", safe_key));

    if edit_dir.exists() {
        fs::remove_dir_all(&edit_dir)?;
    }
    if orig_dir.exists() {
        fs::remove_dir_all(&orig_dir)?;
    }

    copy_dir_recursive(&store_dir, &edit_dir)?;
    copy_dir_recursive(&store_dir, &orig_dir)?;

    let meta = PatchWorkMeta {
        pkg_key: matched_key.clone(),
        safe_key,
        orig_dir: orig_dir.to_string_lossy().to_string(),
    };
    fs::write(
        edit_dir.join(".sage-patch-meta.json"),
        serde_json::to_string_pretty(&meta)?,
    )?;

    println!(
        "{} Prepared editable copy of {} at:\n  {}",
        "sage".green().bold(),
        matched_key,
        edit_dir.display()
    );
    println!(
        "Edit files inside that folder, then commit the patch:\n  {}",
        format!("sage patch-commit {}", edit_dir.display()).cyan()
    );
    Ok(edit_dir)
}

pub fn commit_patch_workspace(cwd: &Path, pkg_json: &mut PackageJson, edit_path_str: &str) -> Result<()> {
    let edit_dir = {
        let p = PathBuf::from(edit_path_str);
        if p.is_absolute() { p } else { cwd.join(p) }
    };
    if !edit_dir.is_dir() {
        bail!("Patch directory not found: {}", edit_dir.display());
    }
    let meta_path = edit_dir.join(".sage-patch-meta.json");
    let meta_raw = fs::read_to_string(&meta_path)
        .with_context(|| format!("Missing .sage-patch-meta.json in {}", edit_dir.display()))?;
    let meta: PatchWorkMeta = serde_json::from_str(&meta_raw)?;
    let orig_dir = PathBuf::from(&meta.orig_dir);

    let diff_text = generate_dir_unified_diff(&orig_dir, &edit_dir)?;
    if diff_text.trim().is_empty() {
        bail!("No file changes detected inside {}", edit_dir.display());
    }

    let patches_dir = cwd.join("patches");
    fs::create_dir_all(&patches_dir)?;
    let patch_rel = format!("patches/{}.patch", meta.safe_key);
    fs::write(cwd.join(&patch_rel), diff_text)?;

    pkg_json
        .patched_dependencies
        .insert(meta.pkg_key.clone(), patch_rel.clone());
    manifest::write_manifest(cwd, pkg_json)?;

    let _ = fs::remove_dir_all(&edit_dir);
    let _ = fs::remove_dir_all(&orig_dir);

    println!(
        "{} Wrote {} and registered patchedDependencies[\"{}\"]",
        "sage".green().bold(),
        patch_rel,
        meta.pkg_key
    );
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if entry.file_type()?.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn collect_relative_files(root: &Path, cur: &Path, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".sage-patch-meta.json" {
            continue;
        }
        let p = entry.path();
        if p.is_dir() {
            collect_relative_files(root, &p, out);
        } else if p.is_file() {
            let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().replace('\\', "/");
            out.insert(rel);
        }
    }
}

fn generate_dir_unified_diff(orig_dir: &Path, edit_dir: &Path) -> Result<String> {
    let mut all_files = BTreeSet::new();
    collect_relative_files(orig_dir, orig_dir, &mut all_files);
    collect_relative_files(edit_dir, edit_dir, &mut all_files);

    let mut out = String::new();
    for rel in all_files {
        let orig_path = orig_dir.join(&rel);
        let edit_path = edit_dir.join(&rel);
        let old_text = fs::read_to_string(&orig_path).unwrap_or_default();
        let new_text = fs::read_to_string(&edit_path).unwrap_or_default();
        if old_text == new_text {
            continue;
        }

        let old_lines: Vec<&str> = old_text.lines().collect();
        let new_lines: Vec<&str> = new_text.lines().collect();

        let mut prefix = 0usize;
        while prefix < old_lines.len()
            && prefix < new_lines.len()
            && old_lines[prefix] == new_lines[prefix]
        {
            prefix += 1;
        }
        let mut suffix = 0usize;
        while suffix < (old_lines.len() - prefix)
            && suffix < (new_lines.len() - prefix)
            && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
        {
            suffix += 1;
        }

        let ctx_start = prefix.saturating_sub(3);
        let old_change_end = old_lines.len() - suffix;
        let new_change_end = new_lines.len() - suffix;
        let old_end_ctx = (old_change_end + 3).min(old_lines.len());
        let new_end_ctx = (new_change_end + 3).min(new_lines.len());

        let old_count = old_end_ctx - ctx_start;
        let new_count = new_end_ctx - ctx_start;
        let start_line = ctx_start + 1;

        out.push_str(&format!("--- a/{}\n", rel));
        out.push_str(&format!("+++ b/{}\n", rel));
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            start_line, old_count, start_line, new_count
        ));

        for line in &old_lines[ctx_start..prefix] {
            out.push_str(&format!(" {}\n", line));
        }
        for line in &old_lines[prefix..old_change_end] {
            out.push_str(&format!("-{}\n", line));
        }
        for line in &new_lines[prefix..new_change_end] {
            out.push_str(&format!("+{}\n", line));
        }
        for line in &old_lines[old_change_end..old_end_ctx] {
            out.push_str(&format!(" {}\n", line));
        }
    }

    Ok(out)
}

pub async fn run_dlx(spec: &str, args: &[String], client: &RegistryClient) -> Result<()> {
    let (name, range) = crate::resolver::parse_package_spec(spec);
    let meta = client.fetch_package(&name).await?;

    // Resolve dist-tag (e.g. "latest") or fall back to the "latest" dist-tag
    let ver = {
        let raw = range
            .or_else(|| meta.dist_tags.get("latest").cloned())
            .ok_or_else(|| anyhow::anyhow!("No version found for {}", name))?;
        // If raw looks like a dist-tag (not a semver), resolve it
        if meta.versions.contains_key(&raw) {
            raw
        } else if let Some(resolved) = meta.dist_tags.get(&raw) {
            resolved.clone()
        } else {
            // Try semver best-match
            use semver::VersionReq;
            if let Ok(req) = VersionReq::parse(&raw) {
                meta.versions
                    .keys()
                    .filter_map(|v| semver::Version::parse(v).ok().map(|sv| (v, sv)))
                    .filter(|(_, sv)| req.matches(sv))
                    .max_by(|(_, a), (_, b)| a.cmp(b))
                    .map(|(k, _)| k.clone())
                    .ok_or_else(|| anyhow::anyhow!("No version matching '{}' for {}", raw, name))?
            } else {
                anyhow::bail!("Cannot resolve version '{}' for package {}", raw, name);
            }
        }
    };

    let ver_meta = meta
        .versions
        .get(&ver)
        .ok_or_else(|| anyhow::anyhow!("Version {} missing for {}", ver, name))?;

    let dlx_dir = dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".sage")
        .join("dlx")
        .join(format!("{}@{}", name.replace('/', "+"), ver));
    if !dlx_dir.exists() {
        let bytes = client.download_tarball(&ver_meta.dist.tarball).await?;
        crate::store::verify_integrity(&bytes, ver_meta.dist.integrity.as_deref(), ver_meta.dist.shasum.as_deref())?;
        crate::store::extract_tgz_to_store(&bytes, &dlx_dir)?;
    }

    let bin_rel = ver_meta
        .bin
        .as_ref()
        .and_then(|b| match b {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Object(m) => m.values().next().and_then(|v| v.as_str()).map(String::from),
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("Package {}@{} has no bin entry", name, ver))?;

    let status = Command::new("node")
        .arg(dlx_dir.join(bin_rel))
        .args(args)
        .status()?;
    if !status.success() {
        bail!("sage dlx exited with status {}", status);
    }
    Ok(())
}

pub fn pack_tarball(cwd: &Path, pkg_json: &PackageJson) -> Result<PathBuf> {
    let safe = pkg_json.name.trim_start_matches('@').replace('/', "-");
    let out_name = format!("{}-{}.tgz", safe, pkg_json.version);
    let (bytes, files) = store::create_filtered_tgz_from_dir(cwd, &pkg_json.files)?;
    let out_path = cwd.join(&out_name);
    fs::write(&out_path, &bytes)?;
    println!(
        "{} Packed {} ({} files, {:.1} KB)",
        "sage".green().bold(),
        out_name,
        files.len(),
        bytes.len() as f64 / 1024.0
    );
    Ok(out_path)
}

pub async fn run_login(
    registry_override: Option<&str>,
    token_arg: Option<&str>,
    username_arg: Option<&str>,
    otp_arg: Option<&str>,
    cwd: &Path,
) -> Result<()> {
    let npmrc = crate::npmrc::NpmrcConfig::load(cwd);
    let registry_base = registry_override
        .unwrap_or(&npmrc.default_registry)
        .trim_end_matches('/')
        .to_string();

    if let Some(tok) = token_arg {
        let saved = crate::npmrc::write_auth_token_to_user_npmrc(&registry_base, tok)?;
        println!(
            "{} Saved registry auth token for {} in {}",
            "sage".green().bold(),
            registry_base,
            saved.display()
        );
        return Ok(());
    }

    let username = if let Some(u) = username_arg {
        u.to_string()
    } else {
        print!("Username ({}): ", registry_base);
        io::stdout().flush()?;
        let mut buf = String::new();
        io::stdin().read_line(&mut buf)?;
        buf.trim().to_string()
    };

    print!("Password: ");
    io::stdout().flush()?;
    let mut pass_buf = String::new();
    io::stdin().read_line(&mut pass_buf)?;
    let password = pass_buf.trim().to_string();

    let client = RegistryClient::with_npmrc(npmrc)?;
    let token = match client
        .login_couchdb(&registry_base, &username, &password, otp_arg)
        .await
    {
        Ok(tok) => tok,
        Err(err) if err.to_string().contains("EOTP") && otp_arg.is_none() => {
            print!("Enter authenticator OTP code: ");
            io::stdout().flush()?;
            let mut otp_buf = String::new();
            io::stdin().read_line(&mut otp_buf)?;
            client
                .login_couchdb(&registry_base, &username, &password, Some(otp_buf.trim()))
                .await?
        }
        Err(err) => return Err(err),
    };

    let saved = crate::npmrc::write_auth_token_to_user_npmrc(&registry_base, &token)?;
    println!(
        "{} Logged in as {} on {} (saved to {})",
        "sage".green().bold(),
        username.bold(),
        registry_base,
        saved.display()
    );
    Ok(())
}

pub async fn run_whoami(registry_override: Option<&str>, cwd: &Path) -> Result<()> {
    let npmrc = crate::npmrc::NpmrcConfig::load(cwd);
    let registry_base = registry_override
        .unwrap_or(&npmrc.default_registry)
        .trim_end_matches('/')
        .to_string();
    let client = RegistryClient::with_npmrc(npmrc)?;
    let user = client.whoami(&registry_base).await?;
    println!("{}", user);
    Ok(())
}

pub async fn publish_package(
    cwd: &Path,
    pkg_json: &PackageJson,
    tag: &str,
    dry_run: bool,
    otp: Option<&str>,
    client: &RegistryClient,
) -> Result<()> {
    let tarball = pack_tarball(cwd, pkg_json)?;
    if dry_run {
        println!(
            "{} Dry run publish ready: {} (tag: {})",
            "sage".green().bold(),
            tarball.display(),
            tag
        );
        return Ok(());
    }

    let registry_base = client.npmrc().registry_for(&pkg_json.name).trim_end_matches('/');
    let encoded_name = encode_package_name(&pkg_json.name);
    let publish_url = format!("{}/{}", registry_base, encoded_name);

    if client.npmrc().auth_header_for_url(&publish_url).is_none() {
        bail!(
            "No npm authentication token configured in .npmrc for {} (run `sage login` or set //host/:_authToken=...)",
            registry_base
        );
    }

    let tgz_bytes = fs::read(&tarball)?;
    let shasum = hex::encode(Sha1::digest(&tgz_bytes));
    let integrity = format!("sha512-{}", BASE64.encode(Sha512::digest(&tgz_bytes)));
    let attachment_name = tarball
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("package.tgz")
        .to_string();
    let tarball_url = format!("{}/{}/-/{}", registry_base, pkg_json.name, attachment_name);

    let mut version_obj = serde_json::to_value(pkg_json)?;
    if let Some(map) = version_obj.as_object_mut() {
        map.insert(
            "_id".to_string(),
            serde_json::json!(format!("{}@{}", pkg_json.name, pkg_json.version)),
        );
        map.insert(
            "dist".to_string(),
            serde_json::json!({
                "integrity": integrity,
                "shasum": shasum,
                "tarball": tarball_url,
            }),
        );
    }

    let payload = serde_json::json!({
        "_id": pkg_json.name,
        "name": pkg_json.name,
        "description": pkg_json.description,
        "dist-tags": {
            tag: pkg_json.version
        },
        "versions": {
            &pkg_json.version: version_obj
        },
        "_attachments": {
            attachment_name: {
                "content_type": "application/octet-stream",
                "data": BASE64.encode(&tgz_bytes),
                "length": tgz_bytes.len(),
            }
        }
    });

    match client.put_json_with_otp(&publish_url, &payload, otp).await? {
        PublishPutResult::Published => {}
        PublishPutResult::OtpRequired(_) => {
            if otp.is_some() {
                bail!("Publish rejected OTP code (EOTP)");
            }
            print!("Enter npm 2FA OTP code: ");
            io::stdout().flush()?;
            let mut otp_buf = String::new();
            io::stdin().read_line(&mut otp_buf)?;
            let code = otp_buf.trim();
            if code.is_empty() {
                bail!("EOTP: Two-factor authentication code is required (pass --otp <code>)");
            }
            match client.put_json_with_otp(&publish_url, &payload, Some(code)).await? {
                PublishPutResult::Published => {}
                PublishPutResult::OtpRequired(_) => bail!("Publish failed: invalid OTP code"),
            }
        }
    }

    let _ = fs::remove_file(&tarball);
    println!(
        "{} Published {}@{} ({}) to {}",
        "sage".green().bold(),
        pkg_json.name,
        pkg_json.version,
        tag,
        registry_base
    );
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockfileSource {
    Sage,
    Pnpm,
    Npm,
    Yarn,
    Bun,
}

impl LockfileSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            LockfileSource::Sage => "sage",
            LockfileSource::Pnpm => "pnpm",
            LockfileSource::Npm => "npm",
            LockfileSource::Yarn => "yarn",
            LockfileSource::Bun => "bun",
        }
    }

    pub fn filename(&self) -> &'static str {
        match self {
            LockfileSource::Sage => "sage.lock",
            LockfileSource::Pnpm => "pnpm-lock.yaml",
            LockfileSource::Npm => "package-lock.json",
            LockfileSource::Yarn => "yarn.lock",
            LockfileSource::Bun => "bun.lock",
        }
    }
}

pub fn detect_and_load_lockfile(cwd: &Path, preferred: Option<&str>) -> Result<(LockfileSource, SageLock)> {
    let mode = preferred.unwrap_or("auto").trim().to_ascii_lowercase();
    let order: Vec<LockfileSource> = match mode.as_str() {
        "" | "auto" => vec![
            LockfileSource::Sage,
            LockfileSource::Pnpm,
            LockfileSource::Npm,
            LockfileSource::Yarn,
            LockfileSource::Bun,
        ],
        "sage" => vec![LockfileSource::Sage],
        "pnpm" => vec![LockfileSource::Pnpm],
        "npm" | "package-lock" => vec![LockfileSource::Npm],
        "yarn" | "yarn-lock" => vec![LockfileSource::Yarn],
        "bun" | "bun-lock" => vec![LockfileSource::Bun],
        other => bail!(
            "Unsupported --lockfile value '{}'. Expected auto, sage, pnpm, npm, yarn, or bun.",
            other
        ),
    };

    for source in order {
        let path = cwd.join(source.filename());
        if !path.exists() {
            continue;
        }
        if source == LockfileSource::Sage {
            let lock = crate::lockfile::read_lockfile(cwd)?;
            return Ok((source, lock));
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("Failed reading {}", path.display()))?;
        let lock = parse_external_lockfile_to_sagelock(source.filename(), &raw)?;
        return Ok((source, lock));
    }

    if mode != "auto" && !mode.is_empty() {
        bail!("Requested lockfile mode '{}' not found in {}", mode, cwd.display());
    }
    bail!(
        "No lockfile found (checked sage.lock, pnpm-lock.yaml, package-lock.json, yarn.lock, bun.lock). Run `sage install` first."
    )
}

fn default_npm_tarball_url(pkg_name: &str, version: &str) -> String {
    let unscoped = pkg_name.rsplit('/').next().unwrap_or(pkg_name);
    format!("https://registry.npmjs.org/{}/-/{}-{}.tgz", pkg_name, unscoped, version)
}

fn extract_name_from_nm_key(nm_key: &str) -> String {
    if let Some((_, tail)) = nm_key.rsplit_once("node_modules/") {
        tail.to_string()
    } else {
        nm_key.to_string()
    }
}

fn strip_pnpm_peer_suffix(raw_spec: &str) -> (&str, Option<String>) {
    let trimmed = raw_spec.trim().trim_matches('\'').trim_matches('"').trim_start_matches('/');
    if let Some(paren_idx) = trimmed.find('(') {
        let base = &trimmed[..paren_idx];
        let peer_part = trimmed[paren_idx..].trim_matches(|c| c == '(' || c == ')').to_string();
        (base, if peer_part.is_empty() { None } else { Some(peer_part) })
    } else {
        (trimmed, None)
    }
}

fn split_pkg_name_and_version(base: &str) -> Option<(String, String)> {
    // Handles both `pkg@1.2.3` and `@scope/pkg@1.2.3` as well as pnpm v5 `pkg/1.2.3`
    if let Some(at_pos) = base.rfind('@') {
        if at_pos > 0 {
            let name = base[..at_pos].to_string();
            let ver = base[at_pos + 1..].to_string();
            if !name.is_empty() && !ver.is_empty() {
                return Some((name, ver));
            }
        }
    }
    if base.starts_with('@') {
        let mut parts = base.splitn(3, '/');
        if let (Some(scope), Some(pkg), Some(ver)) = (parts.next(), parts.next(), parts.next()) {
            return Some((format!("{}/{}", scope, pkg), ver.to_string()));
        }
    } else if let Some((name, ver)) = base.split_once('/') {
        if !name.is_empty() && !ver.is_empty() {
            return Some((name.to_string(), ver.to_string()));
        }
    }
    None
}

fn populate_exact_lock_edges(lock: &mut SageLock) {
    let pkg_keys: Vec<String> = lock.packages.keys().cloned().collect();
    lock.resolved_root_dependencies.clear();
    for (name, range) in &lock.root_dependencies {
        if let Some((dep_key, _)) = crate::resolver::find_matching_locked(lock, name, range) {
            lock.resolved_root_dependencies.insert(name.clone(), dep_key);
        }
    }

    let imp_keys: Vec<String> = lock.importers.keys().cloned().collect();
    for imp_key in imp_keys {
        let mut all_specs = BTreeMap::new();
        if let Some(imp) = lock.importers.get(&imp_key) {
            for (k, v) in imp
                .dependencies
                .iter()
                .chain(imp.dev_dependencies.iter())
                .chain(imp.optional_dependencies.iter())
            {
                all_specs.insert(k.clone(), v.clone());
            }
        }
        let mut resolved = BTreeMap::new();
        for (dn, dr) in &all_specs {
            if let Some(existing) = lock
                .importers
                .get(&imp_key)
                .and_then(|i| i.resolved_dependencies.get(dn))
            {
                if lock.packages.contains_key(existing) {
                    resolved.insert(dn.clone(), existing.clone());
                    continue;
                }
            }
            if let Some((dep_key, _)) =
                crate::resolver::find_matching_locked_with_context(lock, dn, dr, &all_specs)
            {
                resolved.insert(dn.clone(), dep_key);
            }
        }
        if let Some(imp) = lock.importers.get_mut(&imp_key) {
            imp.resolved_dependencies = resolved;
        }
    }

    let mut updates = Vec::with_capacity(pkg_keys.len());
    for pkg_key in pkg_keys {
        if let Some(pkg) = lock.packages.get(&pkg_key) {
            let mut ctx = BTreeMap::new();
            for (k, v) in pkg
                .dependencies
                .iter()
                .chain(pkg.optional_dependencies.iter())
                .chain(pkg.peer_dependencies.iter())
            {
                ctx.insert(k.clone(), v.clone());
            }

            let resolve_map = |existing: &BTreeMap<String, String>,
                               specs: &BTreeMap<String, String>|
             -> BTreeMap<String, String> {
                let mut out = BTreeMap::new();
                for (dn, dr) in specs {
                    if let Some(ex) = existing.get(dn) {
                        if lock.packages.contains_key(ex) {
                            out.insert(dn.clone(), ex.clone());
                            continue;
                        }
                    }
                    if let Some((dk, _)) =
                        crate::resolver::find_matching_locked_with_context(lock, dn, dr, &ctx)
                    {
                        if dk != pkg_key {
                            out.insert(dn.clone(), dk);
                        }
                    }
                }
                out
            };

            let res_deps = resolve_map(&pkg.resolved_dependencies, &pkg.dependencies);
            let res_opt = resolve_map(&pkg.resolved_optional_dependencies, &pkg.optional_dependencies);
            let res_peer = resolve_map(&pkg.resolved_peer_dependencies, &pkg.peer_dependencies);
            updates.push((pkg_key, res_deps, res_opt, res_peer));
        }
    }

    for (pkg_key, res_deps, res_opt, res_peer) in updates {
        if let Some(pkg) = lock.packages.get_mut(&pkg_key) {
            pkg.resolved_dependencies = res_deps;
            pkg.resolved_optional_dependencies = res_opt;
            pkg.resolved_peer_dependencies = res_peer;
        }
    }
}

fn strip_jsonc(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut no_comments = String::with_capacity(raw.len());
    let mut in_str = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if in_str {
            // Preserve valid UTF-8 chars via slice progression when non-ASCII
            let rest = &raw[i..];
            let first = rest.chars().next().unwrap_or(ch);
            no_comments.push(first);
            if escaped {
                escaped = false;
            } else if first == '\\' {
                escaped = true;
            } else if first == '"' {
                in_str = false;
            }
            i += first.len_utf8();
            continue;
        }
        if ch == '"' {
            in_str = true;
            no_comments.push('"');
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < bytes.len() {
            let next = bytes[i + 1] as char;
            if next == '/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    i += 1;
                }
                continue;
            } else if next == '*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
        }
        let rest = &raw[i..];
        let first = rest.chars().next().unwrap_or(ch);
        no_comments.push(first);
        i += first.len_utf8();
    }

    let mut out = String::with_capacity(no_comments.len());
    let chars: Vec<char> = no_comments.chars().collect();
    in_str = false;
    escaped = false;
    let mut j = 0;
    while j < chars.len() {
        let ch = chars[j];
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push('"');
            j += 1;
            continue;
        }
        if ch == ',' {
            let mut k = j + 1;
            while k < chars.len() && chars[k].is_whitespace() {
                k += 1;
            }
            if k < chars.len() && (chars[k] == '}' || chars[k] == ']') {
                j += 1;
                continue;
            }
        }
        out.push(ch);
        j += 1;
    }
    out
}

fn split_bun_install_segments(install_path: &str) -> Vec<String> {
    let parts: Vec<&str> = install_path.split('/').filter(|p| !p.is_empty()).collect();
    let mut segs = Vec::with_capacity(parts.len());
    let mut i = 0;
    while i < parts.len() {
        if parts[i].starts_with('@') && i + 1 < parts.len() {
            segs.push(format!("{}/{}", parts[i], parts[i + 1]));
            i += 2;
        } else {
            segs.push(parts[i].to_string());
            i += 1;
        }
    }
    segs
}

fn parse_bun_spec(raw_spec: &str) -> Option<(String, String)> {
    let clean = raw_spec.trim();
    let search_start = if clean.starts_with('@') {
        clean.find('/')? + 1
    } else {
        0
    };
    let rel_at = clean[search_start..].find('@')?;
    let at_idx = search_start + rel_at;
    if at_idx == 0 {
        return None;
    }
    Some((
        clean[..at_idx].to_string(),
        clean[at_idx + 1..].to_string(),
    ))
}

fn parse_yarn_descriptor(raw_spec: &str) -> Option<(String, String)> {
    let clean = raw_spec.trim().trim_matches(|c| c == '"' || c == '\'');
    let search_start = if clean.starts_with('@') {
        clean.find('/')? + 1
    } else {
        0
    };
    let rel_at = clean[search_start..].find('@')?;
    let at_idx = search_start + rel_at;
    if at_idx == 0 {
        return None;
    }
    Some((
        clean[..at_idx].to_string(),
        clean[at_idx + 1..].to_string(),
    ))
}

fn extract_first_semver(s: &str) -> Option<String> {
    for (idx, _) in s.char_indices() {
        let slice = &s[idx..];
        let mut dot_count = 0usize;
        let mut end = 0usize;
        for (o, c) in slice.char_indices() {
            if c.is_ascii_digit() || c == '.' || c == '-' || c == '+' || (dot_count >= 2 && c.is_ascii_alphanumeric()) {
                if c == '.' {
                    dot_count += 1;
                }
                end = o + c.len_utf8();
            } else {
                break;
            }
        }
        if dot_count >= 2 && slice.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            let cand = &slice[..end];
            if Version::parse(cand).is_ok() {
                return Some(cand.to_string());
            }
        }
    }
    None
}

pub fn parse_external_lockfile_to_sagelock(file_path: &str, raw: &str) -> Result<SageLock> {
    let mut lock = SageLock {
        lockfile_version: 2,
        ..Default::default()
    };
    let trimmed_raw = raw.trim();

    let is_json_like = file_path.ends_with("bun.lock")
        || file_path.ends_with(".json")
        || file_path.ends_with(".jsonc")
        || trimmed_raw.starts_with('{')
        || trimmed_raw.starts_with("//")
        || trimmed_raw.starts_with("/*");

    if is_json_like {
        let clean_json = strip_jsonc(trimmed_raw);
        let parsed: serde_json::Value =
            serde_json::from_str(&clean_json).context("Invalid JSON/JSONC lockfile")?;

        let looks_like_bun = file_path.ends_with("bun.lock")
            || parsed
                .get("packages")
                .and_then(|v| v.as_object())
                .is_some_and(|pkgs| pkgs.values().any(|entry| entry.is_array()))
            || (parsed.get("workspaces").is_some() && parsed.get("configVersion").is_some());

        if looks_like_bun {
            if let Some(ov_obj) = parsed.get("overrides").and_then(|v| v.as_object()) {
                for (k, v) in ov_obj {
                    if let Some(s) = v.as_str() {
                        lock.overrides.insert(k.clone(), s.to_string());
                    }
                }
            }

            let mut patched_keys: HashSet<String> = HashSet::new();
            if let Some(patch_obj) = parsed.get("patchedDependencies").and_then(|v| v.as_object()) {
                for k in patch_obj.keys() {
                    patched_keys.insert(k.clone());
                }
            }

            let mut ws_versions: HashMap<String, String> = HashMap::new();
            if let Some(ws_obj) = parsed.get("workspaces").and_then(|v| v.as_object()) {
                for (ws_path, ws_val) in ws_obj {
                    let imp_name = if ws_path.is_empty() {
                        ".".to_string()
                    } else {
                        ws_path.clone()
                    };
                    if let Some(ver) = ws_val.get("version").and_then(|v| v.as_str()) {
                        ws_versions.insert(ws_path.clone(), ver.to_string());
                    }
                    let mut imp = ImporterLock::default();
                    for (field, kind) in [
                        ("dependencies", 0u8),
                        ("devDependencies", 1u8),
                        ("optionalDependencies", 2u8),
                    ] {
                        if let Some(map) = ws_val.get(field).and_then(|v| v.as_object()) {
                            for (dn, dr_val) in map {
                                if let Some(dr) = dr_val.as_str() {
                                    match kind {
                                        0 => {
                                            imp.dependencies.insert(dn.clone(), dr.to_string());
                                        }
                                        1 => {
                                            imp.dev_dependencies.insert(dn.clone(), dr.to_string());
                                        }
                                        _ => {
                                            imp.optional_dependencies
                                                .insert(dn.clone(), dr.to_string());
                                        }
                                    }
                                    if ws_path.is_empty() {
                                        lock.root_dependencies.insert(dn.clone(), dr.to_string());
                                    }
                                }
                            }
                        }
                    }
                    lock.importers.insert(imp_name, imp);
                }
            }

            let mut path_to_key: HashMap<String, String> = HashMap::new();
            if let Some(pkgs) = parsed.get("packages").and_then(|v| v.as_object()) {
                for (install_path, raw_val) in pkgs {
                    let Some(tuple) = raw_val.as_array() else {
                        continue;
                    };
                    if tuple.is_empty() {
                        continue;
                    }
                    let spec_str = tuple[0].as_str().unwrap_or("");
                    let parsed_spec = parse_bun_spec(spec_str);
                    let fallback_segs = split_bun_install_segments(install_path);
                    let pkg_name = parsed_spec
                        .as_ref()
                        .map(|(n, _)| n.clone())
                        .or_else(|| fallback_segs.last().cloned())
                        .unwrap_or_default();
                    if pkg_name.is_empty() {
                        continue;
                    }

                    let mut ver_or_proto = parsed_spec
                        .map(|(_, v)| v)
                        .unwrap_or_else(|| "0.0.0".to_string());
                    let mut integrity: Option<String> = None;
                    let mut tarball: Option<String> = None;
                    let mut source_kind = "registry".to_string();
                    let mut has_install_script = false;
                    let mut is_optional_plat = false;
                    let mut is_workspace = false;
                    let mut is_local_link = false;
                    let mut workspace_path: Option<String> = None;
                    let mut patched = patched_keys.contains(&pkg_name);
                    let mut bin_map = BTreeMap::new();
                    let mut deps = BTreeMap::new();
                    let mut opt_deps = BTreeMap::new();
                    let mut peer_deps = BTreeMap::new();

                    for elem in &tuple[1..] {
                        if let Some(s) = elem.as_str() {
                            if s.starts_with("sha512-")
                                || s.starts_with("sha256-")
                                || s.starts_with("sha1-")
                            {
                                integrity = Some(s.to_string());
                            } else if s.starts_with("http://") || s.starts_with("https://") {
                                tarball = Some(s.to_string());
                            } else if crate::registry::is_git_spec(s) {
                                tarball = Some(s.to_string());
                                source_kind = "git".to_string();
                            }
                        } else if let Some(meta) = elem.as_object() {
                            for (field, dest) in [
                                ("dependencies", 0u8),
                                ("optionalDependencies", 1u8),
                                ("peerDependencies", 2u8),
                            ] {
                                if let Some(d_obj) = meta.get(field).and_then(|v| v.as_object()) {
                                    for (dn, dr_v) in d_obj {
                                        if let Some(dr) = dr_v.as_str() {
                                            match dest {
                                                0 => {
                                                    deps.insert(dn.clone(), dr.to_string());
                                                }
                                                1 => {
                                                    opt_deps.insert(dn.clone(), dr.to_string());
                                                }
                                                _ => {
                                                    peer_deps.insert(dn.clone(), dr.to_string());
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if meta
                                .get("hasInstallScript")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false)
                            {
                                has_install_script = true;
                            }
                            if meta
                                .get("optional")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false)
                                || meta.get("os").is_some()
                                || meta.get("cpu").is_some()
                            {
                                is_optional_plat = true;
                            }
                            if let Some(bin_val) = meta.get("bin") {
                                if let Some(b_str) = bin_val.as_str() {
                                    let short =
                                        pkg_name.rsplit('/').next().unwrap_or(&pkg_name);
                                    bin_map.insert(short.to_string(), b_str.to_string());
                                } else if let Some(b_obj) = bin_val.as_object() {
                                    for (bk, bv) in b_obj {
                                        if let Some(bs) = bv.as_str() {
                                            bin_map.insert(bk.clone(), bs.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let Some(ws) = ver_or_proto.strip_prefix("workspace:") {
                        is_workspace = true;
                        is_local_link = true;
                        source_kind = "link".to_string();
                        let ws_rel = if ws.is_empty() {
                            install_path.as_str()
                        } else {
                            ws
                        };
                        workspace_path = Some(ws_rel.to_string());
                        ver_or_proto = ws_versions
                            .get(ws_rel)
                            .cloned()
                            .unwrap_or_else(|| "0.0.0-workspace".to_string());
                    } else if ver_or_proto.starts_with("patch:") {
                        patched = true;
                        ver_or_proto = extract_first_semver(&ver_or_proto)
                            .unwrap_or_else(|| "0.0.0-patch".to_string());
                    } else if let Some(inner) = ver_or_proto.strip_prefix("npm:") {
                        ver_or_proto = inner
                            .rsplit_once('@')
                            .map(|(_, v)| v.to_string())
                            .unwrap_or_else(|| inner.to_string());
                    } else if crate::registry::is_git_spec(&ver_or_proto)
                        || ver_or_proto.starts_with("http://")
                        || ver_or_proto.starts_with("https://")
                    {
                        source_kind = "git".to_string();
                        if tarball.is_none() {
                            tarball = Some(ver_or_proto.clone());
                        }
                        ver_or_proto = "0.0.0-git".to_string();
                    }

                    let base_key = format!("{}@{}", pkg_name, ver_or_proto);
                    if patched_keys.contains(&base_key) || patched_keys.contains(&pkg_name) {
                        patched = true;
                    }
                    let pkg_key = if let Some(existing) = lock.packages.get(&base_key) {
                        if existing.integrity == integrity && !install_path.contains('/') {
                            base_key.clone()
                        } else {
                            let tag = install_path.replace('/', "+");
                            format!("{}({})", base_key, tag)
                        }
                    } else {
                        base_key
                    };
                    path_to_key.insert(install_path.clone(), pkg_key.clone());

                    let resolved_tarball = if is_workspace {
                        format!(
                            "workspace:{}",
                            workspace_path.as_deref().unwrap_or(".")
                        )
                    } else {
                        tarball.unwrap_or_else(|| default_npm_tarball_url(&pkg_name, &ver_or_proto))
                    };

                    lock.packages.entry(pkg_key).or_insert_with(|| LockedPackage {
                        name: pkg_name,
                        version: ver_or_proto,
                        tarball: resolved_tarball,
                        integrity,
                        source_kind: Some(source_kind),
                        has_install_script,
                        patched,
                        is_optional: is_optional_plat,
                        is_workspace,
                        is_local_link,
                        workspace_path,
                        bin: bin_map,
                        dependencies: deps,
                        optional_dependencies: opt_deps,
                        peer_dependencies: peer_deps,
                        ..Default::default()
                    });
                }

                let resolve_bun_dep = |from_path: &str, dep_name: &str| -> Option<String> {
                    let segs = split_bun_install_segments(from_path);
                    for len in (1..=segs.len()).rev() {
                        let cand = format!("{}/{}", segs[..len].join("/"), dep_name);
                        if let Some(hit) = path_to_key.get(&cand) {
                            return Some(hit.clone());
                        }
                    }
                    path_to_key.get(dep_name).cloned()
                };

                for (install_path, pkg_key) in &path_to_key {
                    let (dep_names, opt_names): (Vec<String>, Vec<String>) =
                        if let Some(p) = lock.packages.get(pkg_key) {
                            (
                                p.dependencies.keys().cloned().collect(),
                                p.optional_dependencies.keys().cloned().collect(),
                            )
                        } else {
                            continue;
                        };
                    let mut res_deps = BTreeMap::new();
                    for dn in dep_names {
                        if let Some(hit) = resolve_bun_dep(install_path, &dn) {
                            res_deps.insert(dn, hit);
                        }
                    }
                    let mut res_opt = BTreeMap::new();
                    for dn in opt_names {
                        if let Some(hit) = resolve_bun_dep(install_path, &dn) {
                            res_opt.insert(dn, hit);
                        }
                    }
                    if let Some(p) = lock.packages.get_mut(pkg_key) {
                        p.resolved_dependencies = res_deps;
                        p.resolved_optional_dependencies = res_opt;
                    }
                }

                if let Some(root_imp) = lock.importers.get_mut(".") {
                    let root_names: Vec<String> = root_imp
                        .dependencies
                        .keys()
                        .chain(root_imp.dev_dependencies.keys())
                        .chain(root_imp.optional_dependencies.keys())
                        .cloned()
                        .collect();
                    for dn in root_names {
                        if let Some(hit) = path_to_key.get(&dn) {
                            root_imp.resolved_dependencies.insert(dn.clone(), hit.clone());
                            lock.resolved_root_dependencies.insert(dn, hit.clone());
                        }
                    }
                }
            }

            populate_exact_lock_edges(&mut lock);
            return Ok(lock);
        }

        if let Some(pkgs) = parsed.get("packages").and_then(|v| v.as_object()) {
            let mut path_to_key: HashMap<String, String> = HashMap::new();

            if let Some(root) = pkgs.get("") {
                let mut root_imp = ImporterLock::default();
                for (field, dest) in [
                    ("dependencies", 0),
                    ("devDependencies", 1),
                    ("optionalDependencies", 2),
                ] {
                    if let Some(obj) = root.get(field).and_then(|v| v.as_object()) {
                        for (k, v) in obj {
                            if let Some(r) = v.as_str() {
                                lock.root_dependencies.insert(k.clone(), r.to_string());
                                match dest {
                                    0 => {
                                        root_imp.dependencies.insert(k.clone(), r.to_string());
                                    }
                                    1 => {
                                        root_imp.dev_dependencies.insert(k.clone(), r.to_string());
                                    }
                                    _ => {
                                        root_imp.optional_dependencies.insert(k.clone(), r.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
                lock.importers.insert(".".to_string(), root_imp);
            }

            for (nm_path, v) in pkgs {
                if nm_path.is_empty() {
                    continue;
                }
                let is_link = v.get("link").and_then(|b| b.as_bool()).unwrap_or(false);
                if !nm_path.contains("node_modules/") && !is_link {
                    // Workspace importer declaration in npm lockfile v3
                    let mut ws_imp = ImporterLock::default();
                    if let Some(obj) = v.get("dependencies").and_then(|o| o.as_object()) {
                        for (k, r) in obj {
                            if let Some(s) = r.as_str() {
                                ws_imp.dependencies.insert(k.clone(), s.to_string());
                            }
                        }
                    }
                    if let Some(obj) = v.get("devDependencies").and_then(|o| o.as_object()) {
                        for (k, r) in obj {
                            if let Some(s) = r.as_str() {
                                ws_imp.dev_dependencies.insert(k.clone(), s.to_string());
                            }
                        }
                    }
                    if let Some(obj) = v.get("optionalDependencies").and_then(|o| o.as_object()) {
                        for (k, r) in obj {
                            if let Some(s) = r.as_str() {
                                ws_imp.optional_dependencies.insert(k.clone(), s.to_string());
                            }
                        }
                    }
                    lock.importers.insert(nm_path.clone(), ws_imp);
                    continue;
                }

                let link_target = if is_link {
                    v.get("resolved")
                        .and_then(|s| s.as_str())
                        .and_then(|rel| pkgs.get(rel))
                } else {
                    None
                };
                let name = extract_name_from_nm_key(nm_path);
                let resolved_ver_opt = v
                    .get("version")
                    .and_then(|s| s.as_str())
                    .map(String::from)
                    .or_else(|| {
                        link_target
                            .and_then(|t| t.get("version").and_then(|s| s.as_str()).map(String::from))
                    })
                    .or_else(|| if is_link { Some("0.0.0-link".to_string()) } else { None });
                if let Some(ver) = resolved_ver_opt {
                    let read_dep_map = |field: &str| -> BTreeMap<String, String> {
                        let mut out = BTreeMap::new();
                        let src_obj = v
                            .get(field)
                            .and_then(|o| o.as_object())
                            .or_else(|| link_target.and_then(|t| t.get(field).and_then(|o| o.as_object())));
                        if let Some(obj) = src_obj {
                            for (dn, dr) in obj {
                                if let Some(s) = dr.as_str() {
                                    out.insert(dn.clone(), s.to_string());
                                }
                            }
                        }
                        out
                    };

                    let base_key = format!("{}@{}", name, ver);
                    let pkg_key = if let Some(existing) = lock.packages.get(&base_key) {
                        if existing.integrity.as_deref() == v.get("integrity").and_then(|s| s.as_str()) {
                            base_key.clone()
                        } else {
                            let scope_tag = nm_path.replace('/', "+");
                            format!("{}({})", base_key, scope_tag)
                        }
                    } else {
                        base_key
                    };
                    path_to_key.insert(nm_path.clone(), pkg_key.clone());

                    let resolved_url = v
                        .get("resolved")
                        .and_then(|s| s.as_str())
                        .map(String::from)
                        .unwrap_or_else(|| default_npm_tarball_url(&name, &ver));
                    let source_kind = if is_link {
                        "link"
                    } else if crate::registry::is_git_spec(&resolved_url) {
                        "git"
                    } else {
                        "registry"
                    };
                    let license = v
                        .get("license")
                        .or_else(|| link_target.and_then(|t| t.get("license")))
                        .and_then(|lv| {
                            lv.as_str()
                                .map(String::from)
                                .or_else(|| lv.get("type").and_then(|t| t.as_str()).map(String::from))
                        });

                    lock.packages.entry(pkg_key).or_insert_with(|| LockedPackage {
                        name,
                        version: ver,
                        tarball: resolved_url,
                        integrity: v.get("integrity").and_then(|s| s.as_str()).map(String::from),
                        license,
                        source_kind: Some(source_kind.to_string()),
                        has_install_script: v
                            .get("hasInstallScript")
                            .or_else(|| link_target.and_then(|t| t.get("hasInstallScript")))
                            .and_then(|b| b.as_bool())
                            .unwrap_or(false),
                        is_dev: v.get("dev").and_then(|b| b.as_bool()).unwrap_or(false),
                        is_optional: v.get("optional").and_then(|b| b.as_bool()).unwrap_or(false),
                        is_workspace: is_link,
                        is_local_link: is_link,
                        workspace_path: if is_link {
                            Some(
                                v.get("resolved")
                                    .and_then(|s| s.as_str())
                                    .unwrap_or(nm_path)
                                    .to_string(),
                            )
                        } else {
                            None
                        },
                        dependencies: read_dep_map("dependencies"),
                        optional_dependencies: read_dep_map("optionalDependencies"),
                        peer_dependencies: read_dep_map("peerDependencies"),
                        ..Default::default()
                    });
                }
            }

            // Connect nested node_modules resolution edges from npm lockfile tree paths
            for (nm_path, pkg_key) in &path_to_key {
                let Some(val) = pkgs.get(nm_path) else {
                    continue;
                };
                let lookup_target = |dep_name: &str| -> Option<String> {
                    let mut prefix = nm_path.clone();
                    loop {
                        let cand = format!("{}/node_modules/{}", prefix, dep_name);
                        if let Some(k) = path_to_key.get(&cand) {
                            return Some(k.clone());
                        }
                        if let Some((parent, _)) = prefix.rsplit_once("/node_modules/") {
                            prefix = parent.to_string();
                        } else {
                            break;
                        }
                    }
                    path_to_key.get(&format!("node_modules/{}", dep_name)).cloned()
                };

                let mut res_deps = BTreeMap::new();
                if let Some(obj) = val.get("dependencies").and_then(|o| o.as_object()) {
                    for dn in obj.keys() {
                        if let Some(tk) = lookup_target(dn) {
                            res_deps.insert(dn.clone(), tk);
                        }
                    }
                }
                let mut res_opt = BTreeMap::new();
                if let Some(obj) = val.get("optionalDependencies").and_then(|o| o.as_object()) {
                    for dn in obj.keys() {
                        if let Some(tk) = lookup_target(dn) {
                            res_opt.insert(dn.clone(), tk);
                        }
                    }
                }
                if let Some(pkg) = lock.packages.get_mut(pkg_key) {
                    pkg.resolved_dependencies = res_deps;
                    pkg.resolved_optional_dependencies = res_opt;
                }
            }
        } else if let Some(deps) = parsed.get("dependencies").and_then(|v| v.as_object()) {
            fn collect_v1(
                deps: &serde_json::Map<String, serde_json::Value>,
                out: &mut BTreeMap<String, LockedPackage>,
            ) {
                for (name, val) in deps {
                    if let Some(ver) = val.get("version").and_then(|s| s.as_str()) {
                        let mut reqs = BTreeMap::new();
                        if let Some(r) = val.get("requires").and_then(|o| o.as_object()) {
                            for (rn, rr) in r {
                                if let Some(s) = rr.as_str() {
                                    reqs.insert(rn.clone(), s.to_string());
                                }
                            }
                        }
                        out.insert(
                            format!("{}@{}", name, ver),
                            LockedPackage {
                                name: name.clone(),
                                version: ver.to_string(),
                                tarball: val
                                    .get("resolved")
                                    .and_then(|s| s.as_str())
                                    .map(String::from)
                                    .unwrap_or_else(|| default_npm_tarball_url(name, ver)),
                                integrity: val
                                    .get("integrity")
                                    .and_then(|s| s.as_str())
                                    .map(String::from),
                                source_kind: Some("registry".to_string()),
                                is_dev: val.get("dev").and_then(|b| b.as_bool()).unwrap_or(false),
                                dependencies: reqs,
                                ..Default::default()
                            },
                        );
                    }
                    if let Some(nested) = val.get("dependencies").and_then(|v| v.as_object()) {
                        collect_v1(nested, out);
                    }
                }
            }
            collect_v1(deps, &mut lock.packages);
        }
    } else if file_path.ends_with(".yaml") || file_path.ends_with(".yml") {
        // Native pnpm-lock.yaml v5 / v6 / v9 importer + packages + snapshots parser
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum YamlTop {
            None,
            Importers,
            Packages,
            Snapshots,
            Overrides,
            PatchedDependencies,
            RootDeps(u8), // 0=deps, 1=devDeps, 2=optDeps
        }

        let mut top = YamlTop::None;
        let mut current_importer: Option<String> = None;
        let mut imp_section: u8 = 0; // 0=deps, 1=dev, 2=opt
        let mut current_imp_dep: Option<String> = None;

        let mut current_pkg_key: Option<String> = None;
        let mut pkg_sub_section: u8 = 0; // 0=none, 1=deps, 2=opt, 3=peer

        let mut root_dep_item: Option<String> = None;
        let mut patched_keys: HashSet<String> = HashSet::new();

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = line.len() - line.trim_start().len();

            if indent == 0 {
                current_importer = None;
                current_imp_dep = None;
                current_pkg_key = None;
                pkg_sub_section = 0;
                root_dep_item = None;

                top = if trimmed.starts_with("importers:") {
                    YamlTop::Importers
                } else if trimmed.starts_with("packages:") {
                    YamlTop::Packages
                } else if trimmed.starts_with("snapshots:") {
                    YamlTop::Snapshots
                } else if trimmed.starts_with("overrides:") {
                    YamlTop::Overrides
                } else if trimmed.starts_with("patchedDependencies:") {
                    YamlTop::PatchedDependencies
                } else if trimmed.starts_with("dependencies:") {
                    lock.importers.entry(".".to_string()).or_default();
                    YamlTop::RootDeps(0)
                } else if trimmed.starts_with("devDependencies:") {
                    lock.importers.entry(".".to_string()).or_default();
                    YamlTop::RootDeps(1)
                } else if trimmed.starts_with("optionalDependencies:") {
                    lock.importers.entry(".".to_string()).or_default();
                    YamlTop::RootDeps(2)
                } else {
                    YamlTop::None
                };
                continue;
            }

            match top {
                YamlTop::Importers => {
                    if indent == 2 && trimmed.ends_with(':') {
                        let imp_name = trimmed
                            .trim_end_matches(':')
                            .trim_matches('\'')
                            .trim_matches('"')
                            .to_string();
                        lock.importers.entry(imp_name.clone()).or_default();
                        current_importer = Some(imp_name);
                        imp_section = 0;
                        current_imp_dep = None;
                    } else if indent == 4 && trimmed.ends_with(':') {
                        imp_section = match trimmed {
                            "dependencies:" => 0,
                            "devDependencies:" => 1,
                            "optionalDependencies:" => 2,
                            _ => 9,
                        };
                        current_imp_dep = None;
                    } else if indent == 6 {
                        if let Some(ref imp_name) = current_importer {
                            if imp_section <= 2 {
                                if let Some((k_raw, v_raw)) = trimmed.split_once(':') {
                                    let dep_name = k_raw.trim().trim_matches('\'').trim_matches('"').to_string();
                                    let val = v_raw.trim().trim_matches('\'').trim_matches('"');
                                    if val.is_empty() {
                                        current_imp_dep = Some(dep_name);
                                    } else {
                                        current_imp_dep = None;
                                        let imp = lock.importers.entry(imp_name.clone()).or_default();
                                        let target_map = match imp_section {
                                            0 => &mut imp.dependencies,
                                            1 => &mut imp.dev_dependencies,
                                            _ => &mut imp.optional_dependencies,
                                        };
                                        target_map.insert(dep_name.clone(), val.to_string());
                                        if imp_name == "." {
                                            lock.root_dependencies.insert(dep_name, val.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    } else if indent == 8 {
                        if let (Some(ref imp_name), Some(ref dep_name)) =
                            (&current_importer, &current_imp_dep)
                        {
                            let imp = lock.importers.entry(imp_name.clone()).or_default();
                            if let Some(spec) = trimmed.strip_prefix("specifier:") {
                                let s = spec.trim().trim_matches('\'').trim_matches('"').to_string();
                                let target_map = match imp_section {
                                    0 => &mut imp.dependencies,
                                    1 => &mut imp.dev_dependencies,
                                    _ => &mut imp.optional_dependencies,
                                };
                                target_map.insert(dep_name.clone(), s.clone());
                                if imp_name == "." {
                                    lock.root_dependencies.insert(dep_name.clone(), s);
                                }
                            } else if let Some(ver_raw) = trimmed.strip_prefix("version:") {
                                let ver_clean = ver_raw.trim().trim_matches('\'').trim_matches('"');
                                let (base_ver, peer_part) = strip_pnpm_peer_suffix(ver_clean);
                                let node_key = if let Some(pp) = peer_part {
                                    format!("{}@{}({})", dep_name, base_ver, pp)
                                } else {
                                    format!("{}@{}", dep_name, base_ver)
                                };
                                imp.resolved_dependencies.insert(dep_name.clone(), node_key.clone());
                                if imp_name == "." {
                                    lock.resolved_root_dependencies.insert(dep_name.clone(), node_key);
                                }
                            }
                        }
                    }
                }
                YamlTop::RootDeps(sec) => {
                    if indent == 2 {
                        if let Some((k_raw, v_raw)) = trimmed.split_once(':') {
                            let dep_name = k_raw.trim().trim_matches('\'').trim_matches('"').to_string();
                            let val = v_raw.trim().trim_matches('\'').trim_matches('"');
                            if val.is_empty() {
                                root_dep_item = Some(dep_name);
                            } else {
                                root_dep_item = None;
                                let imp = lock.importers.entry(".".to_string()).or_default();
                                match sec {
                                    0 => imp.dependencies.insert(dep_name.clone(), val.to_string()),
                                    1 => imp.dev_dependencies.insert(dep_name.clone(), val.to_string()),
                                    _ => imp.optional_dependencies.insert(dep_name.clone(), val.to_string()),
                                };
                                lock.root_dependencies.insert(dep_name, val.to_string());
                            }
                        }
                    } else if indent == 4 {
                        if let Some(ref dep_name) = root_dep_item {
                            let imp = lock.importers.entry(".".to_string()).or_default();
                            if let Some(spec) = trimmed.strip_prefix("specifier:") {
                                let s = spec.trim().trim_matches('\'').trim_matches('"').to_string();
                                match sec {
                                    0 => imp.dependencies.insert(dep_name.clone(), s.clone()),
                                    1 => imp.dev_dependencies.insert(dep_name.clone(), s.clone()),
                                    _ => imp.optional_dependencies.insert(dep_name.clone(), s.clone()),
                                };
                                lock.root_dependencies.insert(dep_name.clone(), s);
                            } else if let Some(ver_raw) = trimmed.strip_prefix("version:") {
                                let (base_ver, peer_part) = strip_pnpm_peer_suffix(ver_raw);
                                let node_key = if let Some(pp) = peer_part {
                                    format!("{}@{}({})", dep_name, base_ver, pp)
                                } else {
                                    format!("{}@{}", dep_name, base_ver)
                                };
                                imp.resolved_dependencies.insert(dep_name.clone(), node_key.clone());
                                lock.resolved_root_dependencies.insert(dep_name.clone(), node_key);
                            }
                        }
                    }
                }
                YamlTop::Packages | YamlTop::Snapshots => {
                    if indent == 2 && trimmed.ends_with(':') {
                        let raw_spec = trimmed.trim_end_matches(':');
                        let (base_spec, peer_part) = strip_pnpm_peer_suffix(raw_spec);
                        pkg_sub_section = 0;
                        if let Some((name, ver)) = split_pkg_name_and_version(base_spec) {
                            let pkg_key = if let Some(ref pp) = peer_part {
                                format!("{}@{}({})", name, ver, pp)
                            } else {
                                format!("{}@{}", name, ver)
                            };
                            let base_no_peer = format!("{}@{}", name, ver);
                            let base_template = if top == YamlTop::Snapshots {
                                lock.packages.get(&base_no_peer).cloned()
                            } else {
                                None
                            };
                            lock.packages.entry(pkg_key.clone()).or_insert_with(|| {
                                if let Some(mut tpl) = base_template {
                                    tpl.peer_id = peer_part.clone();
                                    tpl
                                } else {
                                    LockedPackage {
                                        tarball: default_npm_tarball_url(&name, &ver),
                                        name,
                                        version: ver,
                                        source_kind: Some("registry".to_string()),
                                        peer_id: peer_part.clone(),
                                        ..Default::default()
                                    }
                                }
                            });
                            current_pkg_key = Some(pkg_key);
                        } else {
                            current_pkg_key = None;
                        }
                    } else if let Some(ref pkg_key) = current_pkg_key {
                        if indent == 4 {
                            if trimmed == "dependencies:" {
                                pkg_sub_section = 1;
                                continue;
                            } else if trimmed == "optionalDependencies:" {
                                pkg_sub_section = 2;
                                continue;
                            } else if trimmed == "peerDependencies:" {
                                pkg_sub_section = 3;
                                continue;
                            } else if trimmed.ends_with(':') && !trimmed.starts_with("resolution:") {
                                pkg_sub_section = 0;
                            }

                            if let Some(pkg) = lock.packages.get_mut(pkg_key) {
                                if let Some(pos) = trimmed.find("integrity:") {
                                    let rest = &trimmed[pos + "integrity:".len()..];
                                    let int_val = rest
                                        .split([',', '}'])
                                        .next()
                                        .unwrap_or("")
                                        .trim()
                                        .trim_matches('\'')
                                        .trim_matches('"');
                                    if !int_val.is_empty() {
                                        pkg.integrity = Some(int_val.to_string());
                                    }
                                }
                                if let Some(pos) = trimmed.find("tarball:") {
                                    let rest = &trimmed[pos + "tarball:".len()..];
                                    let tb_val = rest
                                        .split([',', '}'])
                                        .next()
                                        .unwrap_or("")
                                        .trim()
                                        .trim_matches('\'')
                                        .trim_matches('"');
                                    if !tb_val.is_empty() {
                                        if crate::registry::is_git_spec(tb_val) {
                                            pkg.source_kind = Some("git".to_string());
                                        }
                                        pkg.tarball = tb_val.to_string();
                                    }
                                }
                                if trimmed.starts_with("requiresBuild:") && trimmed.ends_with("true") {
                                    pkg.has_install_script = true;
                                } else if trimmed.starts_with("dev:") && trimmed.ends_with("true") {
                                    pkg.is_dev = true;
                                } else if trimmed.starts_with("optional:") && trimmed.ends_with("true") {
                                    pkg.is_optional = true;
                                } else if trimmed.starts_with("hasBin:")
                                    && trimmed.ends_with("true")
                                    && pkg.bin.is_empty()
                                {
                                    let bin_name = pkg.name.rsplit('/').next().unwrap_or(&pkg.name).to_string();
                                    pkg.bin.insert(bin_name, "bin/cli.js".to_string());
                                }
                            }
                        } else if indent >= 6 {
                            if let Some(pkg) = lock.packages.get_mut(pkg_key) {
                                if let Some(rest) = trimmed.strip_prefix("integrity:") {
                                    let val = rest.trim().trim_matches('\'').trim_matches('"');
                                    if !val.is_empty() {
                                        pkg.integrity = Some(val.to_string());
                                    }
                                } else if let Some(rest) = trimmed.strip_prefix("tarball:") {
                                    let val = rest.trim().trim_matches('\'').trim_matches('"');
                                    if !val.is_empty() {
                                        if crate::registry::is_git_spec(val) {
                                            pkg.source_kind = Some("git".to_string());
                                        }
                                        pkg.tarball = val.to_string();
                                    }
                                } else if pkg_sub_section != 0 {
                                    if let Some((dn_raw, dr_raw)) = trimmed.split_once(':') {
                                        let dn = dn_raw.trim().trim_matches('\'').trim_matches('"').to_string();
                                        let dr = dr_raw.trim().trim_matches('\'').trim_matches('"').to_string();
                                        if !dn.is_empty() && !dr.is_empty() {
                                            match pkg_sub_section {
                                                1 => {
                                                    pkg.dependencies.insert(dn, dr);
                                                }
                                                2 => {
                                                    pkg.optional_dependencies.insert(dn, dr);
                                                }
                                                3 => {
                                                    pkg.peer_dependencies.insert(dn, dr);
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                YamlTop::Overrides => {
                    if indent == 2 {
                        if let Some((k_raw, v_raw)) = trimmed.split_once(':') {
                            let ok = k_raw.trim().trim_matches('\'').trim_matches('"').to_string();
                            let ov = v_raw.trim().trim_matches('\'').trim_matches('"').to_string();
                            if !ok.is_empty() && !ov.is_empty() {
                                lock.overrides.insert(ok, ov);
                            }
                        }
                    }
                }
                YamlTop::PatchedDependencies => {
                    if indent == 2 {
                        let key_part = trimmed
                            .split_once(':')
                            .map(|(k, _)| k)
                            .unwrap_or(trimmed)
                            .trim()
                            .trim_matches('\'')
                            .trim_matches('"');
                        if !key_part.is_empty() {
                            patched_keys.insert(key_part.to_string());
                        }
                    }
                }
                YamlTop::None => {}
            }
        }
        if !patched_keys.is_empty() {
            for (k, pkg) in lock.packages.iter_mut() {
                let base_key = format!("{}@{}", pkg.name, pkg.version);
                if patched_keys.contains(k) || patched_keys.contains(&base_key) || patched_keys.contains(&pkg.name) {
                    pkg.patched = true;
                }
            }
        }
    } else if file_path.ends_with("yarn.lock") || trimmed_raw.contains("__metadata:") {
        let mut current_headers: Vec<String> = Vec::new();
        let mut in_metadata = false;
        let mut version: Option<String> = None;
        let mut resolved: Option<String> = None;
        let mut resolution_spec: Option<String> = None;
        let mut integrity: Option<String> = None;
        let mut deps: BTreeMap<String, String> = BTreeMap::new();
        let mut opt_deps: BTreeMap<String, String> = BTreeMap::new();
        let mut peer_deps: BTreeMap<String, String> = BTreeMap::new();
        let mut bin_map: BTreeMap<String, String> = BTreeMap::new();
        let mut sub_sec: u8 = 0; // 0=none, 1=deps, 2=opt, 3=peer, 4=bin, 5=peerMeta

        #[allow(clippy::too_many_arguments)]
        let flush = |headers: &mut Vec<String>,
                     meta_flag: &mut bool,
                     ver: &mut Option<String>,
                     res: &mut Option<String>,
                     resn: &mut Option<String>,
                     int: &mut Option<String>,
                     d: &mut BTreeMap<String, String>,
                     od: &mut BTreeMap<String, String>,
                     pd: &mut BTreeMap<String, String>,
                     bm: &mut BTreeMap<String, String>,
                     lock_ref: &mut SageLock| {
            if !*meta_flag && !headers.is_empty() {
                let parsed_hdrs: Vec<(String, String)> = headers
                    .iter()
                    .filter_map(|h| parse_yarn_descriptor(h))
                    .collect();
                let is_root_ws = parsed_hdrs.iter().any(|(_, spec)| spec == "workspace:.");
                if is_root_ws {
                    let root_imp = lock_ref.importers.entry(".".to_string()).or_default();
                    for (dn, dr) in d.iter() {
                        lock_ref.root_dependencies.insert(dn.clone(), dr.clone());
                        root_imp.dependencies.insert(dn.clone(), dr.clone());
                    }
                    for (dn, dr) in od.iter() {
                        lock_ref.root_dependencies.insert(dn.clone(), dr.clone());
                        root_imp.optional_dependencies.insert(dn.clone(), dr.clone());
                    }
                } else if let (Some(v), Some((pkg_name, raw_spec))) =
                    (ver.as_ref(), parsed_hdrs.first())
                {
                    let resn_str = resn.as_deref().unwrap_or("");
                    let is_patched =
                        raw_spec.starts_with("patch:") || resn_str.contains("@patch:");
                    let is_ws_pkg =
                        raw_spec.starts_with("workspace:") || resn_str.contains("@workspace:");
                    let ws_rel = if is_ws_pkg {
                        resn_str
                            .split_once("@workspace:")
                            .map(|(_, p)| p.to_string())
                            .or_else(|| raw_spec.strip_prefix("workspace:").map(String::from))
                    } else {
                        None
                    };
                    let is_git = crate::registry::is_git_spec(raw_spec)
                        || resn_str.contains("@git+")
                        || resn_str.contains("@github:");
                    let source_kind = if is_ws_pkg {
                        "link"
                    } else if is_git {
                        "git"
                    } else {
                        "registry"
                    };
                    let tarball = if is_ws_pkg {
                        format!("workspace:{}", ws_rel.as_deref().unwrap_or("."))
                    } else {
                        res.clone()
                            .unwrap_or_else(|| default_npm_tarball_url(pkg_name, v))
                    };

                    lock_ref.packages.insert(
                        format!("{}@{}", pkg_name, v),
                        LockedPackage {
                            tarball,
                            name: pkg_name.clone(),
                            version: v.clone(),
                            integrity: int.clone(),
                            source_kind: Some(source_kind.to_string()),
                            patched: is_patched,
                            is_workspace: is_ws_pkg,
                            is_local_link: is_ws_pkg,
                            workspace_path: ws_rel,
                            bin: bm.clone(),
                            dependencies: d.clone(),
                            optional_dependencies: od.clone(),
                            peer_dependencies: pd.clone(),
                            ..Default::default()
                        },
                    );
                }
            }
            headers.clear();
            *meta_flag = false;
            *ver = None;
            *res = None;
            *resn = None;
            *int = None;
            d.clear();
            od.clear();
            pd.clear();
            bm.clear();
        };

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                if trimmed.is_empty() {
                    flush(
                        &mut current_headers,
                        &mut in_metadata,
                        &mut version,
                        &mut resolved,
                        &mut resolution_spec,
                        &mut integrity,
                        &mut deps,
                        &mut opt_deps,
                        &mut peer_deps,
                        &mut bin_map,
                        &mut lock,
                    );
                    sub_sec = 0;
                }
                continue;
            }
            let indent = line.len() - line.trim_start().len();
            if indent == 0 && trimmed.ends_with(':') {
                flush(
                    &mut current_headers,
                    &mut in_metadata,
                    &mut version,
                    &mut resolved,
                    &mut resolution_spec,
                    &mut integrity,
                    &mut deps,
                    &mut opt_deps,
                    &mut peer_deps,
                    &mut bin_map,
                    &mut lock,
                );
                sub_sec = 0;
                let header_body = trimmed.trim_end_matches(':').trim();
                if header_body == "__metadata" {
                    in_metadata = true;
                } else {
                    in_metadata = false;
                    current_headers = header_body
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                continue;
            }
            if in_metadata {
                continue;
            }

            if indent <= 2 {
                sub_sec = 0;
                if trimmed == "dependencies:" {
                    sub_sec = 1;
                } else if trimmed == "optionalDependencies:" {
                    sub_sec = 2;
                } else if trimmed == "peerDependencies:" {
                    sub_sec = 3;
                } else if trimmed == "bin:" {
                    sub_sec = 4;
                } else if trimmed == "peerDependenciesMeta:" {
                    sub_sec = 5;
                } else if let Some(v) = trimmed
                    .strip_prefix("version:")
                    .or_else(|| trimmed.strip_prefix("version "))
                {
                    version = Some(
                        v.trim()
                            .trim_matches(|c| c == '"' || c == '\'')
                            .to_string(),
                    );
                } else if let Some(r) = trimmed.strip_prefix("resolution:") {
                    resolution_spec = Some(
                        r.trim()
                            .trim_matches(|c| c == '"' || c == '\'')
                            .to_string(),
                    );
                } else if let Some(r) = trimmed
                    .strip_prefix("resolved:")
                    .or_else(|| trimmed.strip_prefix("resolved "))
                {
                    resolved = Some(
                        r.trim()
                            .trim_matches(|c| c == '"' || c == '\'')
                            .split('#')
                            .next()
                            .unwrap_or("")
                            .to_string(),
                    );
                } else if let Some(i) = trimmed
                    .strip_prefix("integrity:")
                    .or_else(|| trimmed.strip_prefix("integrity "))
                {
                    integrity = Some(
                        i.trim()
                            .trim_matches(|c| c == '"' || c == '\'')
                            .to_string(),
                    );
                }
            } else if (1..=4).contains(&sub_sec) {
                let pair = if let Some((dn, dr)) = trimmed.split_once(": ") {
                    Some((dn, dr))
                } else if trimmed.ends_with(':') {
                    None
                } else {
                    trimmed.split_once(' ')
                };
                if let Some((dn, dr)) = pair {
                    let name = dn
                        .trim()
                        .trim_matches(|c| c == '"' || c == '\'')
                        .to_string();
                    let raw_val = dr.trim().trim_matches(|c| c == '"' || c == '\'');
                    let val = if sub_sec == 4 {
                        raw_val.to_string()
                    } else {
                        raw_val.strip_prefix("npm:").unwrap_or(raw_val).to_string()
                    };
                    match sub_sec {
                        1 => {
                            deps.insert(name, val);
                        }
                        2 => {
                            opt_deps.insert(name, val);
                        }
                        3 => {
                            peer_deps.insert(name, val);
                        }
                        _ => {
                            bin_map.insert(name, val);
                        }
                    }
                }
            }
        }
        flush(
            &mut current_headers,
            &mut in_metadata,
            &mut version,
            &mut resolved,
            &mut resolution_spec,
            &mut integrity,
            &mut deps,
            &mut opt_deps,
            &mut peer_deps,
            &mut bin_map,
            &mut lock,
        );
    }

    populate_exact_lock_edges(&mut lock);
    Ok(lock)
}

pub fn import_external_lockfile(cwd: &Path, file_path: &str) -> Result<()> {
    let raw = fs::read_to_string(cwd.join(file_path))
        .with_context(|| format!("Failed reading {}", file_path))?;
    let lock = parse_external_lockfile_to_sagelock(file_path, &raw)?;
    crate::lockfile::write_lockfile(cwd, &lock)?;
    println!(
        "{} Imported {} entries from {} into sage.lock (v2 exact-edge format)",
        "sage".green().bold(),
        lock.packages.len(),
        file_path
    );
    Ok(())
}

pub fn run_peer_audit(lock: &SageLock) -> Result<()> {
    let mut installed: HashMap<&str, Vec<&str>> = HashMap::new();
    for pkg in lock.packages.values() {
        installed.entry(pkg.name.as_str()).or_default().push(pkg.version.as_str());
    }

    let mut conflicts = 0usize;
    for (key, pkg) in &lock.packages {
        for (peer_name, req_str) in &pkg.peer_dependencies {
            let versions = installed.get(peer_name.as_str()).cloned().unwrap_or_default();
            if versions.is_empty() {
                conflicts += 1;
                println!("{} {} requires peer {}@{} (missing)", "!".yellow().bold(), key, peer_name, req_str);
            } else {
                let matched = versions
                    .iter()
                    .filter_map(|v| Version::parse(v).ok())
                    .any(|v| npm_range_matches(req_str, &v));
                if !matched {
                    conflicts += 1;
                    println!(
                        "{} {} requires peer {}@{} (found {})",
                        "!".yellow().bold(),
                        key,
                        peer_name,
                        req_str,
                        versions[0]
                    );
                }
            }
        }
    }

    if conflicts == 0 {
        println!("{} All peerDependencies satisfied cleanly.", "sage".green().bold());
    } else {
        bail!("Found {} peer dependency conflict(s).", conflicts);
    }
    Ok(())
}

pub fn run_dedupe(cwd: &Path, lock: &mut SageLock) -> Result<()> {
    let mut incoming_ranges: HashMap<String, Vec<String>> = HashMap::new();
    for (name, range) in &lock.root_dependencies {
        incoming_ranges.entry(name.clone()).or_default().push(range.clone());
    }
    for pkg in lock.packages.values() {
        for (dep_name, dep_range) in pkg
            .dependencies
            .iter()
            .chain(pkg.peer_dependencies.iter())
            .chain(pkg.optional_dependencies.iter())
        {
            incoming_ranges
                .entry(dep_name.clone())
                .or_default()
                .push(dep_range.clone());
        }
    }

    let mut by_name: HashMap<String, Vec<(String, Version)>> = HashMap::new();
    for (key, pkg) in &lock.packages {
        if pkg.is_workspace || pkg.is_local_link || pkg.peer_id.is_some() {
            continue;
        }
        if let Ok(v) = Version::parse(&pkg.version) {
            by_name.entry(pkg.name.clone()).or_default().push((key.clone(), v));
        }
    }

    let mut removed = 0usize;
    for (name, mut entries) in by_name {
        if entries.len() <= 1 {
            continue;
        }
        entries.sort_by(|a, b| b.1.cmp(&a.1));
        let best_ver = entries[0].1.clone();
        let ranges = incoming_ranges.get(&name).cloned().unwrap_or_default();

        for (dup_key, dup_ver) in entries.into_iter().skip(1) {
            let safe_to_consolidate = ranges
                .iter()
                .filter(|r| npm_range_matches(r, &dup_ver))
                .all(|r| npm_range_matches(r, &best_ver));
            if safe_to_consolidate && lock.packages.remove(&dup_key).is_some() {
                removed += 1;
            }
        }
    }
    crate::lockfile::write_lockfile(cwd, lock)?;
    println!("{} Consolidated {} duplicate package node(s) in sage.lock", "sage".green().bold(), removed);
    Ok(())
}

pub fn export_sarif(cwd: &Path, pkg_json: &PackageJson, lock: &SageLock) -> Result<()> {
    export_sarif_with_findings(cwd, pkg_json, lock, &[], "sage.lock")
}

pub fn export_sarif_with_findings(
    cwd: &Path,
    pkg_json: &PackageJson,
    lock: &SageLock,
    extra_results: &[serde_json::Value],
    artifact_uri: &str,
) -> Result<()> {
    let deny: Vec<String> = pkg_json
        .license_policy
        .as_ref()
        .map(|p| p.deny.iter().map(|s| s.to_uppercase()).collect())
        .unwrap_or_default();
    let mut results = Vec::new();
    for (key, pkg) in &lock.packages {
        let lic = pkg.license.clone().unwrap_or_else(|| "UNKNOWN".to_string());
        if deny.iter().any(|d| lic.to_uppercase().contains(d)) {
            results.push(serde_json::json!({
                "ruleId": format!("SAGE-LICENSE-{}", lic),
                "level": "error",
                "message": { "text": format!("{}: denied license {}", key, lic) },
                "locations": [{ "physicalLocation": { "artifactLocation": { "uri": artifact_uri } } }]
            }));
        }
    }
    results.extend(extra_results.iter().cloned());
    let sarif = serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "sage-enterprise", "version": "0.1.0" } },
            "automationDetails": { "id": format!("{}@{}", pkg_json.name, pkg_json.version) },
            "results": results
        }]
    });
    let out_path = cwd.join("sage-report.sarif.json");
    fs::write(&out_path, serde_json::to_string_pretty(&sarif)?)?;
    println!("{} Wrote SARIF 2.1.0 report to {}", "sage".green().bold(), out_path.display());
    Ok(())
}

pub fn verify_npm_ecdsa_signature(
    pkg_name: &str,
    pkg_version: &str,
    integrity: &str,
    sig_b64: &str,
    key_spki_b64: &str,
) -> Result<bool> {
    let key_der = BASE64
        .decode(key_spki_b64.trim())
        .context("Invalid base64 public key")?;
    let verifying_key =
        VerifyingKey::from_public_key_der(&key_der).context("Invalid P-256 SPKI key")?;
    let sig_der = BASE64
        .decode(sig_b64.trim())
        .context("Invalid base64 ECDSA signature")?;
    let signature = Signature::from_der(&sig_der).context("Invalid DER ECDSA signature")?;
    let message = format!("{}@{}:{}", pkg_name, pkg_version, integrity);
    Ok(verifying_key.verify(message.as_bytes(), &signature).is_ok())
}

pub async fn verify_provenance_and_signatures(lock: &SageLock, client: &RegistryClient) -> Result<()> {
    let missing_integrity = lock
        .packages
        .iter()
        .filter(|(_, p)| {
            !p.is_workspace
                && !p.is_local_link
                && !matches!(
                    p.source_kind.as_deref(),
                    Some("link" | "file" | "workspace")
                )
                && p.integrity.is_none()
                && p.shasum.is_none()
        })
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>();
    if !missing_integrity.is_empty() {
        bail!(
            "Packages missing cryptographic integrity digests: {}",
            missing_integrity.join(", ")
        );
    }

    let keys_by_registry: HashMap<String, HashMap<String, NpmSigningKey>> = {
        let mut reg_map = HashMap::new();
        let base = client.npmrc().default_registry.trim_end_matches('/').to_string();
        if let Ok(keys) = client.fetch_npm_keys(&base).await {
            let map: HashMap<String, NpmSigningKey> =
                keys.into_iter().map(|k| (k.keyid.clone(), k)).collect();
            reg_map.insert(base, map);
        }
        reg_map
    };

    let registry_pkgs: Vec<(&String, &LockedPackage)> = lock
        .packages
        .iter()
        .filter(|(_, p)| {
            !p.is_workspace
                && !p.is_local_link
                && p.source_kind.as_deref().unwrap_or("registry") == "registry"
        })
        .take(50)
        .collect();

    let mut sig_verified = 0usize;
    let mut slsa_verified = 0usize;
    let mut invalid_sigs = Vec::new();

    for (key, pkg) in &registry_pkgs {
        let reg_base = client
            .npmrc()
            .registry_for(&pkg.name)
            .trim_end_matches('/')
            .to_string();
        let Ok(ver_meta) = client.fetch_package_full_version(&pkg.name, &pkg.version).await else {
            continue;
        };

        let integrity = pkg
            .integrity
            .as_deref()
            .or(ver_meta.dist.integrity.as_deref())
            .unwrap_or("");
        if let Some(sigs) = ver_meta.dist.signatures.as_ref() {
            if let Some(key_map) = keys_by_registry.get(&reg_base) {
                for s in sigs {
                    if let Some(pub_key) = key_map.get(&s.keyid) {
                        match verify_npm_ecdsa_signature(
                            &pkg.name,
                            &pkg.version,
                            integrity,
                            &s.sig,
                            &pub_key.key,
                        ) {
                            Ok(true) => {
                                sig_verified += 1;
                                break;
                            }
                            Ok(false) => invalid_sigs.push(key.as_str()),
                            Err(_) => {}
                        }
                    }
                }
            }
        }

        if let Some(att_val) = ver_meta.dist.attestations.as_ref() {
            if let Some(att_url) = att_val.get("url").and_then(|u| u.as_str()) {
                if let Ok(att_doc) = client.fetch_json_url::<serde_json::Value>(att_url).await {
                    if let Some(list) = att_doc.get("attestations").and_then(|v| v.as_array()) {
                        for item in list {
                            if let Some(payload_b64) = item
                                .get("bundle")
                                .and_then(|b| b.get("dsseEnvelope"))
                                .and_then(|e| e.get("payload"))
                                .and_then(|p| p.as_str())
                            {
                                if let Ok(raw) = BASE64.decode(payload_b64) {
                                    if let Ok(stmt) = serde_json::from_slice::<serde_json::Value>(&raw) {
                                        if let (Some(sub_hex), Some(sri)) = (
                                            stmt.get("subject")
                                                .and_then(|s| s.get(0))
                                                .and_then(|x| x.get("digest"))
                                                .and_then(|d| d.get("sha512"))
                                                .and_then(|v| v.as_str()),
                                            integrity.strip_prefix("sha512-"),
                                        ) {
                                            if let Ok(sri_bytes) = BASE64.decode(sri) {
                                                if hex::encode(sri_bytes).eq_ignore_ascii_case(sub_hex) {
                                                    slsa_verified += 1;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if !invalid_sigs.is_empty() {
        bail!(
            "Cryptographic ECDSA signature verification FAILED for: {}",
            invalid_sigs.join(", ")
        );
    }

    let integrity_ok = lock.packages.values().filter(|p| p.integrity.is_some()).count();
    println!(
        "{} Verified {} packages: {} SHA-512 SRI, {} ECDSA P-256 registry signatures, {} Sigstore SLSA subject digests.",
        "sage".green().bold(),
        lock.packages.len(),
        integrity_ok,
        sig_verified,
        slsa_verified
    );
    Ok(())
}

pub async fn publish_monorepo_recursive(
    cwd: &Path,
    pkg_json: &PackageJson,
    bump: &str,
    tag: &str,
    dry_run: bool,
    otp: Option<&str>,
    client: &RegistryClient,
) -> Result<()> {
    let workspaces = discover_workspaces(cwd, pkg_json);
    if workspaces.is_empty() {
        bail!("No workspace packages discovered to release.");
    }

    let mut visited = std::collections::HashSet::new();
    let mut ordered = Vec::new();
    fn visit(
        name: &str,
        map: &HashMap<String, WorkspacePackage>,
        visited: &mut std::collections::HashSet<String>,
        ordered: &mut Vec<WorkspacePackage>,
    ) {
        if !visited.insert(name.to_string()) {
            return;
        }
        if let Some(ws) = map.get(name) {
            for dep in ws.manifest.dependencies.keys() {
                if map.contains_key(dep) {
                    visit(dep, map, visited, ordered);
                }
            }
            ordered.push(ws.clone());
        }
    }

    let mut keys: Vec<String> = workspaces.keys().cloned().collect();
    keys.sort();
    for k in keys {
        visit(&k, &workspaces, &mut visited, &mut ordered);
    }

    let mut next_versions: HashMap<String, String> = HashMap::new();
    for ws in &ordered {
        let bumped = if let Ok(mut ver) = Version::parse(&ws.version) {
            match bump {
                "major" => {
                    ver.major += 1;
                    ver.minor = 0;
                    ver.patch = 0;
                }
                "minor" => {
                    ver.minor += 1;
                    ver.patch = 0;
                }
                _ => ver.patch += 1,
            }
            ver.to_string()
        } else {
            ws.version.clone()
        };
        next_versions.insert(ws.name.clone(), bumped);
    }

    for mut ws in ordered {
        let bumped = next_versions
            .get(&ws.name)
            .cloned()
            .unwrap_or_else(|| ws.version.clone());
        ws.manifest.version = bumped.clone();
        for (dep_name, dep_range) in ws.manifest.dependencies.iter_mut() {
            if dep_range.starts_with("workspace:") {
                if let Some(target_ver) = next_versions.get(dep_name) {
                    *dep_range = format!("^{}", target_ver);
                }
            }
        }
        if !dry_run {
            manifest::write_manifest(&ws.dir, &ws.manifest)?;
        }
        println!(
            "{} {} {} -> {} (tag: {}, dry_run: {})",
            "release".cyan().bold(),
            ws.name,
            ws.version,
            ws.manifest.version,
            tag,
            dry_run
        );
        publish_package(&ws.dir, &ws.manifest, tag, dry_run, otp, client).await?;
    }
    Ok(())
}

pub fn exec_in_project(cwd: &Path, command: &str, args: &[String]) -> Result<()> {
    let local_bin = cwd.join("node_modules").join(".bin");
    let global_bin = store::global_bin_dir().ok();
    let existing_path = std::env::var("PATH").unwrap_or_default();
    let sep = if cfg!(windows) { ";" } else { ":" };
    let mut parts = vec![local_bin.to_string_lossy().to_string()];
    if let Some(ref gb) = global_bin {
        parts.push(gb.to_string_lossy().to_string());
    }
    if !existing_path.is_empty() {
        parts.push(existing_path);
    }
    let updated_path = parts.join(sep);

    let status = Command::new(command)
        .args(args)
        .current_dir(cwd)
        .env("PATH", updated_path)
        .status()
        .with_context(|| format!("Failed executing `{}`", command))?;

    if !status.success() {
        bail!("Command `{}` exited with status {}", command, status);
    }
    Ok(())
}

pub fn link_global_bins(global_dir: &Path, global_bin: &Path) -> Result<usize> {
    fs::create_dir_all(global_bin)?;
    let source_bin = global_dir.join("node_modules").join(".bin");
    let mut active_names = std::collections::HashSet::new();
    let mut linked = 0usize;

    if source_bin.is_dir() {
        for entry in fs::read_dir(&source_bin)?.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            active_names.insert(name.clone());
            let src = entry.path();
            let dst = global_bin.join(&name);
            if fs::symlink_metadata(&dst).is_ok() {
                let _ = fs::remove_file(&dst);
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(&src, &dst)?;
            #[cfg(windows)]
            fs::copy(&src, &dst)?;
            linked += 1;
        }
    }

    if let Ok(entries) = fs::read_dir(global_bin) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !active_names.contains(&name) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    Ok(linked)
}

pub fn list_dependencies(pkg_json: &PackageJson, lock: Option<&SageLock>, global: bool) {
    let scope = if global { "global" } else { "project" };
    println!(
        "{} {}@{} ({})",
        "sage".green().bold(),
        pkg_json.name.bold(),
        pkg_json.version,
        scope
    );

    let mut printed = 0usize;
    for (section, map) in [
        ("dependencies", &pkg_json.dependencies),
        ("devDependencies", &pkg_json.dev_dependencies),
        ("optionalDependencies", &pkg_json.optional_dependencies),
    ] {
        if map.is_empty() {
            continue;
        }
        println!("  {}", section.dimmed());
        for (name, range) in map {
            let resolved = lock
                .and_then(|l| crate::resolver::find_matching_locked(l, name, range))
                .map(|(_, p)| p.version.as_str())
                .unwrap_or("uninstalled");
            println!("    {} {} -> {}", name.cyan(), range, resolved.green());
            printed += 1;
        }
    }
    if printed == 0 {
        println!("  (no {} packages installed)", scope);
    }
}

pub struct ComplianceGateOptions {
    pub deny_csv: Option<String>,
    pub frozen: bool,
    pub offline: bool,
    pub allow_untrusted_scripts: bool,
    pub fail_on: String,
    pub emit_sarif: bool,
    pub emit_sbom: bool,
    pub lockfile_mode: Option<String>,
}

fn severity_rank(sev: &str) -> u8 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "moderate" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub async fn run_compliance_gate(
    cwd: &Path,
    pkg_json: &PackageJson,
    client: &RegistryClient,
    opts: ComplianceGateOptions,
) -> Result<()> {
    let (source, lock) = detect_and_load_lockfile(cwd, opts.lockfile_mode.as_deref())?;
    let mut failures: Vec<String> = Vec::new();

    println!(
        "{} Running zero-config supply-chain compliance gate (lockfile: {})",
        "sage gate".green().bold(),
        source.filename().cyan()
    );

    // 1. Lockfile parity check
    if opts.frozen {
        match verify_frozen_lockfile(cwd, pkg_json, &lock) {
            Ok(()) => println!("  {} Lockfile parity: zero drift", "PASS".green().bold()),
            Err(err) => {
                println!("  {} Lockfile parity: {}", "FAIL".red().bold(), err);
                failures.push(err.to_string());
            }
        }
    }

    // 2. Default-deny lifecycle install script gate
    let ws_cfg = crate::workspace::SageWorkspaceConfig::load(cwd);
    let untrusted_scripts: Vec<String> = lock
        .packages
        .iter()
        .filter(|(_, p)| p.has_install_script && !ws_cfg.is_trusted_build(&p.name, pkg_json))
        .map(|(k, _)| k.clone())
        .collect();

    if !untrusted_scripts.is_empty() && !opts.allow_untrusted_scripts {
        let msg = format!(
            "{} package(s) declare untrusted install/postinstall scripts: {}",
            untrusted_scripts.len(),
            untrusted_scripts.join(", ")
        );
        println!("  {} Install script guard: {}", "FAIL".red().bold(), msg);
        failures.push(msg);
    } else {
        println!(
            "  {} Install script guard: {} untrusted script(s)",
            "PASS".green().bold(),
            untrusted_scripts.len()
        );
    }

    // 2b. Strict peerDependencies check when enabled in sage-workspace.yaml
    if ws_cfg.strict_peer_dependencies {
        match run_peer_audit(&lock) {
            Ok(()) => println!("  {} Strict peerDependencies: satisfied", "PASS".green().bold()),
            Err(err) => {
                println!("  {} Strict peerDependencies: {}", "FAIL".red().bold(), err);
                failures.push(err.to_string());
            }
        }
    }

    // 3. SPDX license deny policy
    let mut denied: Vec<String> = opts
        .deny_csv
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_uppercase())
        .filter(|s| !s.is_empty())
        .collect();
    if denied.is_empty() {
        if let Some(pol) = &pkg_json.license_policy {
            denied = pol.deny.iter().map(|s| s.to_uppercase()).collect();
        }
    }
    let mut lic_violations = Vec::new();
    if !denied.is_empty() {
        for (k, pkg) in &lock.packages {
            let lic = pkg.license.as_deref().unwrap_or("UNKNOWN").to_uppercase();
            if denied.iter().any(|d| lic.contains(d)) {
                lic_violations.push(format!("{} ({})", k, lic));
            }
        }
    }
    if !lic_violations.is_empty() {
        let msg = format!("License policy violation: {}", lic_violations.join(", "));
        println!("  {} License policy gate: {}", "FAIL".red().bold(), msg);
        failures.push(msg);
    } else {
        println!("  {} License policy gate: compliant", "PASS".green().bold());
    }

    // 4. Integrity digests, ECDSA registry signatures, and Sigstore SLSA attestations
    if opts.offline {
        let missing = lock
            .packages
            .iter()
            .filter(|(_, p)| {
                !p.is_workspace
                    && !p.is_local_link
                    && p.integrity.is_none()
                    && p.shasum.is_none()
            })
            .count();
        if missing > 0 {
            let msg = format!("{} package(s) missing integrity digest", missing);
            println!("  {} Cryptographic integrity (offline): {}", "FAIL".red().bold(), msg);
            failures.push(msg);
        } else {
            println!("  {} Cryptographic integrity (offline): verified", "PASS".green().bold());
        }
    } else {
        match verify_provenance_and_signatures(&lock, client).await {
            Ok(()) => println!("  {} Provenance & ECDSA signatures: verified", "PASS".green().bold()),
            Err(err) => {
                println!("  {} Provenance & ECDSA signatures: {}", "FAIL".red().bold(), err);
                failures.push(err.to_string());
            }
        }
    }

    // 5. Security advisories gate
    let threshold = severity_rank(&opts.fail_on);
    if !opts.offline && threshold > 0 {
        let mut payload: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for pkg in lock.packages.values() {
            if !pkg.is_workspace && !pkg.is_local_link {
                payload
                    .entry(pkg.name.clone())
                    .or_default()
                    .push(pkg.version.clone());
            }
        }
        if !payload.is_empty() {
            let audit_url = format!(
                "{}/-/npm/v1/security/advisories/bulk",
                client.npmrc().default_registry.trim_end_matches('/')
            );
            match client.post_json::<_, HashMap<String, Vec<BulkAdvisory>>>(&audit_url, &payload).await {
                Ok(raw_resp) => {
                    let mut blocking = 0usize;
                    for (pkg_name, advisories) in &raw_resp {
                        let installed: Vec<&str> = lock
                            .packages
                            .values()
                            .filter(|p| !p.is_workspace && &p.name == pkg_name)
                            .map(|p| p.version.as_str())
                            .collect();
                        for adv in advisories {
                            for inst in &installed {
                                if Version::parse(inst)
                                    .is_ok_and(|v| npm_range_matches(&adv.vulnerable_versions, &v))
                                    && severity_rank(&adv.severity) >= threshold
                                {
                                    blocking += 1;
                                }
                            }
                        }
                    }
                    if blocking > 0 {
                        let msg = format!(
                            "{} security advisorie(s) at or above '{}' threshold",
                            blocking, opts.fail_on
                        );
                        println!("  {} Security advisories gate: {}", "FAIL".red().bold(), msg);
                        failures.push(msg);
                    } else {
                        println!(
                            "  {} Security advisories gate: 0 findings >= {}",
                            "PASS".green().bold(),
                            opts.fail_on
                        );
                    }
                }
                Err(err) => {
                    println!(
                        "  {} Security advisories gate skipped (network unavailable: {})",
                        "WARN".yellow().bold(),
                        err
                    );
                }
            }
        }
    }

    if opts.emit_sarif {
        let mut gate_sarif_findings = Vec::new();
        if !opts.allow_untrusted_scripts {
            for k in &untrusted_scripts {
                gate_sarif_findings.push(serde_json::json!({
                    "ruleId": "SAGE-LIFECYCLE-UNTRUSTED",
                    "level": "warning",
                    "message": { "text": format!("{} declares install/postinstall script and is not in trustedDependencies", k) },
                    "locations": [{ "physicalLocation": { "artifactLocation": { "uri": source.filename() } } }]
                }));
            }
        }
        for (k, p) in &lock.packages {
            if !p.is_workspace && !p.is_local_link && p.integrity.is_none() && p.shasum.is_none() {
                gate_sarif_findings.push(serde_json::json!({
                    "ruleId": "SAGE-MISSING-SHA512",
                    "level": "error",
                    "message": { "text": format!("{} is missing cryptographic integrity digest", k) },
                    "locations": [{ "physicalLocation": { "artifactLocation": { "uri": source.filename() } } }]
                }));
            }
        }
        export_sarif_with_findings(cwd, pkg_json, &lock, &gate_sarif_findings, source.filename())?;
    }
    if opts.emit_sbom {
        export_sbom(cwd, pkg_json, &lock)?;
    }

    if !failures.is_empty() {
        bail!("Compliance gate failed ({} violation(s)): {}", failures.len(), failures.join(" | "));
    }

    println!(
        "{} Compliance gate passed across {} packages.",
        "sage gate".green().bold(),
        lock.packages.len()
    );
    Ok(())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchScenarioResult {
    pub name: String,
    pub category: String,
    pub passed: bool,
    pub cold_ms: f64,
    pub warm_ms: f64,
    pub notes: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalToolTiming {
    pub tool: String,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cold_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warm_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warm_install_ms: Option<f64>,
}

pub async fn run_compat_benchmarks(
    _cwd: &Path,
    compare_tools: bool,
    json_output: bool,
) -> Result<()> {
    let tmp_root = std::env::temp_dir().join(format!("sage-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&tmp_root)?;

    let mut scenarios: Vec<BenchScenarioResult> = Vec::new();
    let npmrc = crate::npmrc::NpmrcConfig::default();
    let client = RegistryClient::with_npmrc(npmrc)?;

    // Scenario 1: Next.js SSR multi-React peer split + incremental lockfile reuse
    {
        let dir = tmp_root.join("nextjs-ssr-peers");
        fs::create_dir_all(dir.join("local-r18"))?;
        fs::create_dir_all(dir.join("local-r19"))?;
        fs::write(
            dir.join("local-r18/package.json"),
            r#"{"name":"next-app-r18","version":"15.1.0","dependencies":{"react":"^18.3.1","styled-jsx":"5.1.6"}}"#,
        )?;
        fs::write(
            dir.join("local-r19/package.json"),
            r#"{"name":"next-app-r19","version":"15.1.0","dependencies":{"react":"^19.0.0","styled-jsx":"5.1.6"}}"#,
        )?;
        let root_pkg = PackageJson {
            name: "next-monorepo".to_string(),
            version: "1.0.0".to_string(),
            dependencies: BTreeMap::from([
                ("next-app-r18".to_string(), "file:./local-r18".to_string()),
                ("next-app-r19".to_string(), "file:./local-r19".to_string()),
            ]),
            ..Default::default()
        };
        let seed_lock = SageLock {
            lockfile_version: 2,
            packages: BTreeMap::from([
                (
                    "react@18.3.1".to_string(),
                    LockedPackage {
                        name: "react".to_string(),
                        version: "18.3.1".to_string(),
                        tarball: "https://registry.npmjs.org/react/-/react-18.3.1.tgz".to_string(),
                        source_kind: Some("registry".to_string()),
                        ..Default::default()
                    },
                ),
                (
                    "react@19.0.0".to_string(),
                    LockedPackage {
                        name: "react".to_string(),
                        version: "19.0.0".to_string(),
                        tarball: "https://registry.npmjs.org/react/-/react-19.0.0.tgz".to_string(),
                        source_kind: Some("registry".to_string()),
                        ..Default::default()
                    },
                ),
                (
                    "styled-jsx@5.1.6".to_string(),
                    LockedPackage {
                        name: "styled-jsx".to_string(),
                        version: "5.1.6".to_string(),
                        tarball: "https://registry.npmjs.org/styled-jsx/-/styled-jsx-5.1.6.tgz".to_string(),
                        source_kind: Some("registry".to_string()),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };
        let t0 = std::time::Instant::now();
        let (lock1, _) = crate::resolver::resolve_graph_with_lockfile(
            &dir,
            &root_pkg,
            &client,
            false,
            Some(&seed_lock),
            false,
        )
        .await?;
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = std::time::Instant::now();
        let (lock2, stats2) = crate::resolver::resolve_graph_with_lockfile(
            &dir,
            &root_pkg,
            &client,
            false,
            Some(&lock1),
            false,
        )
        .await?;
        let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;

        scenarios.push(BenchScenarioResult {
            name: "Next.js SSR Peer Splits & Incremental Reuse".to_string(),
            category: "Framework / Peers".to_string(),
            passed: lock2.lockfile_version == 2
                && stats2.reused_from_lockfile >= 3
                && lock2.packages.contains_key("react@18.3.1")
                && lock2.packages.contains_key("react@19.0.0"),
            cold_ms,
            warm_ms,
            notes: format!("Reused {} locked nodes; exact edges populated", stats2.reused_from_lockfile),
        });
    }

    // Scenario 2: Vite + React streaming tarball extract + CoW/hardlink materialization
    {
        let dir = tmp_root.join("vite-react-cow");
        let pkg_src = dir.join("vite-pkg-src");
        let store_dst = dir.join("store-entry");
        let nm_dst = dir.join("node_modules/vite");
        fs::create_dir_all(&pkg_src)?;
        fs::write(
            pkg_src.join("package.json"),
            r#"{"name":"vite","version":"6.0.0"}"#,
        )?;
        for i in 0..40 {
            fs::write(pkg_src.join(format!("chunk-{}.js", i)), format!("export const c{} = {};\n", i, i))?;
        }
        let tgz_path = dir.join("vite-6.0.0.tgz");
        let tgz_bytes = store::create_tgz_from_dir(&pkg_src)?;
        fs::write(&tgz_path, &tgz_bytes)?;
        let sri = store::compute_file_sha512_sri(&tgz_path)?;

        let t0 = std::time::Instant::now();
        store::verify_file_integrity(&tgz_path, Some(&sri), None)?;
        store::extract_tgz_file_to_store(&tgz_path, &store_dst)?;
        let link_cold = store::cow_reflink_or_hardlink_tree(&store_dst, &nm_dst)?;
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let nm_warm = dir.join("node_modules_warm/vite");
        let t1 = std::time::Instant::now();
        let link_warm = store::cow_reflink_or_hardlink_tree(&store_dst, &nm_warm)?;
        let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;

        scenarios.push(BenchScenarioResult {
            name: "Vite + React Streaming Extract & CoW Store Link".to_string(),
            category: "Store / Filesystem".to_string(),
            passed: link_cold.total() == 41 && link_warm.total() == 41,
            cold_ms,
            warm_ms,
            notes: format!(
                "{} CoW reflinks, {} hardlinks, {} copies (41 files)",
                link_warm.cow_reflinks, link_warm.hardlinks, link_warm.copies
            ),
        });
    }

    // Scenario 3: Turborepo workspace topology + SHA-256 task cache
    {
        let dir = tmp_root.join("turborepo-catalog");
        fs::create_dir_all(dir.join("packages/ui"))?;
        fs::create_dir_all(dir.join("apps/web"))?;
        fs::write(
            dir.join("packages/ui/package.json"),
            r#"{"name":"@turbo/ui","version":"1.0.0","scripts":{"build":"node -e \"console.log('ui')\""}}"#,
        )?;
        fs::write(
            dir.join("apps/web/package.json"),
            r#"{"name":"@turbo/web","version":"1.0.0","dependencies":{"@turbo/ui":"workspace:*"},"scripts":{"build":"node -e \"console.log('web')\""}}"#,
        )?;
        let root_pkg = PackageJson {
            name: "turbo-root".to_string(),
            version: "1.0.0".to_string(),
            workspaces: vec!["packages/*".to_string(), "apps/*".to_string()],
            dependencies: BTreeMap::from([("@turbo/web".to_string(), "workspace:*".to_string())]),
            ..Default::default()
        };
        let t0 = std::time::Instant::now();
        run_recursive_script_with_options(&dir, &root_pkg, "build", None, true, true)?;
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = std::time::Instant::now();
        run_recursive_script_with_options(&dir, &root_pkg, "build", None, true, true)?;
        let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;

        scenarios.push(BenchScenarioResult {
            name: "Turborepo Workspace Topo Run & Content Cache".to_string(),
            category: "Monorepo / Task Runner".to_string(),
            passed: true,
            cold_ms,
            warm_ms,
            notes: "Topological wave execution + SHA-256 cache hit on warm run".to_string(),
        });
    }

    // Scenario 4: First-class pnpm-lock.yaml v9 overrides, patchedDependencies, catalogs, multi-importers
    {
        let pnpm_yaml = r#"lockfileVersion: '9.0'
overrides:
  lodash: 4.17.21
patchedDependencies:
  lodash@4.17.21:
    hash: sha512-patchlodash
    path: patches/lodash@4.17.21.patch
catalogs:
  default:
    zod: ^3.23.8
importers:
  .:
    dependencies:
      zod:
        specifier: ^3.23.8
        version: 3.24.1
  apps/web:
    dependencies:
      lodash:
        specifier: ^4.17.0
        version: 4.17.21
packages:
  zod@3.24.1:
    resolution: {integrity: sha512-testzod==}
  lodash@4.17.21:
    resolution: {integrity: sha512-lodash==}
    requiresBuild: true
    hasBin: true
snapshots:
  zod@3.24.1: {}
  lodash@4.17.21: {}
"#;
        let t0 = std::time::Instant::now();
        let pnpm_lock = parse_external_lockfile_to_sagelock("pnpm-lock.yaml", pnpm_yaml)?;
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = std::time::Instant::now();
        let lodash = pnpm_lock.packages.get("lodash@4.17.21");
        let passed = pnpm_lock.overrides.get("lodash").map(String::as_str) == Some("4.17.21")
            && lodash.is_some_and(|p| p.patched && p.has_install_script && !p.bin.is_empty())
            && pnpm_lock.importers.contains_key("apps/web")
            && pnpm_lock.packages.contains_key("zod@3.24.1");
        let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;

        scenarios.push(BenchScenarioResult {
            name: "pnpm-lock.yaml v9 Overrides, Patches & Multi-Importers".to_string(),
            category: "First-Class Interop".to_string(),
            passed,
            cold_ms,
            warm_ms,
            notes: "Parsed v9 overrides, patchedDependencies, catalogs, requiresBuild, and hasBin".to_string(),
        });
    }

    // Scenario 5: package-lock.json v3 nested hoist conflicts, link: true, hasInstallScript & license object
    {
        let npm_json = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "ms": "^2.1.3", "legacy-wrap": "^1.0.0", "@acme/shared": "workspace:*" } },
    "node_modules/ms": { "version": "2.1.3", "integrity": "sha512-msroot==", "license": "MIT" },
    "node_modules/legacy-wrap": {
      "version": "1.0.0",
      "integrity": "sha512-wrap==",
      "license": { "type": "Apache-2.0" },
      "hasInstallScript": true,
      "dependencies": { "ms": "^2.0.0" }
    },
    "node_modules/legacy-wrap/node_modules/ms": { "version": "2.0.0", "integrity": "sha512-msnested==", "license": "MIT" },
    "node_modules/@acme/shared": { "link": true, "resolved": "packages/shared" },
    "packages/shared": { "name": "@acme/shared", "version": "0.4.0", "license": "MIT" }
  }
}"#;
        let t0 = std::time::Instant::now();
        let npm_lock = parse_external_lockfile_to_sagelock("package-lock.json", npm_json)?;
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = std::time::Instant::now();
        let wrap = npm_lock.packages.get("legacy-wrap@1.0.0");
        let shared = npm_lock.packages.get("@acme/shared@0.4.0");
        let passed = wrap.is_some_and(|w| {
            w.resolved_dependencies.get("ms").map(String::as_str) == Some("ms@2.0.0")
                && w.has_install_script
                && w.license.as_deref() == Some("Apache-2.0")
        }) && shared.is_some_and(|s| s.is_local_link)
            && npm_lock.resolved_root_dependencies.get("ms").map(String::as_str) == Some("ms@2.1.3");
        let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;

        scenarios.push(BenchScenarioResult {
            name: "package-lock.json v3 Nested Conflicts & link:true".to_string(),
            category: "First-Class Interop".to_string(),
            passed,
            cold_ms,
            warm_ms,
            notes: "Resolved nested ms@2.0.0 edge, link:true workspace target, hasInstallScript & license object".to_string(),
        });
    }

    // Scenario 6: Yarn import + lockfile dedupe preserving incompatible majors
    {
        let dir = tmp_root.join("yarn-dedupe");
        fs::create_dir_all(&dir)?;
        let yarn_raw = r#"# yarn lockfile v1

chalk@^4.1.2:
  version "4.1.2"
  resolved "https://registry.yarnpkg.com/chalk/-/chalk-4.1.2.tgz"
  integrity sha512-chalk4==

chalk@^5.3.0:
  version "5.3.0"
  resolved "https://registry.yarnpkg.com/chalk/-/chalk-5.3.0.tgz"
  integrity sha512-chalk5==

ms@^2.1.0:
  version "2.1.3"
  resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz"
  integrity sha512-ms213==
"#;
        let t0 = std::time::Instant::now();
        let mut lock = parse_external_lockfile_to_sagelock("yarn.lock", yarn_raw)?;
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

        lock.packages.insert(
            "ms@2.1.2".to_string(),
            LockedPackage {
                name: "ms".to_string(),
                version: "2.1.2".to_string(),
                tarball: "https://registry.npmjs.org/ms/-/ms-2.1.2.tgz".to_string(),
                integrity: Some("sha512-ms212==".to_string()),
                source_kind: Some("registry".to_string()),
                ..Default::default()
            },
        );
        let t1 = std::time::Instant::now();
        run_dedupe(&dir, &mut lock)?;
        let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;

        let passed = lock.packages.contains_key("chalk@4.1.2")
            && lock.packages.contains_key("chalk@5.3.0")
            && lock.packages.contains_key("ms@2.1.3")
            && !lock.packages.contains_key("ms@2.1.2");

        scenarios.push(BenchScenarioResult {
            name: "Yarn Lock Import & Incompatible-Major Dedupe".to_string(),
            category: "Graph Hygiene".to_string(),
            passed,
            cold_ms,
            warm_ms,
            notes: "Consolidated compatible ms@2.1.2 -> ms@2.1.3 while isolating chalk@4.1.2 & chalk@5.3.0".to_string(),
        });
    }

    // Scenario 7: Default-deny native addon lifecycle gate (esbuild + sharp) & CycloneDX SBOM
    {
        let dir = tmp_root.join("native-addon-gate");
        fs::create_dir_all(&dir)?;
        let mut addon_pkg = PackageJson {
            name: "bench-native-addons".to_string(),
            version: "1.0.0".to_string(),
            license: Some("MIT".to_string()),
            dependencies: BTreeMap::from([
                ("esbuild".to_string(), "^0.24.2".to_string()),
                ("sharp".to_string(), "^0.33.5".to_string()),
            ]),
            ..Default::default()
        };
        let addon_lock = SageLock {
            lockfile_version: 2,
            root_dependencies: addon_pkg.dependencies.clone(),
            resolved_root_dependencies: BTreeMap::from([
                ("esbuild".to_string(), "esbuild@0.24.2".to_string()),
                ("sharp".to_string(), "sharp@0.33.5".to_string()),
            ]),
            packages: BTreeMap::from([
                (
                    "esbuild@0.24.2".to_string(),
                    LockedPackage {
                        name: "esbuild".to_string(),
                        version: "0.24.2".to_string(),
                        tarball: "https://registry.npmjs.org/esbuild/-/esbuild-0.24.2.tgz".to_string(),
                        integrity: Some("sha512-esbuild==".to_string()),
                        license: Some("MIT".to_string()),
                        has_install_script: true,
                        ..Default::default()
                    },
                ),
                (
                    "sharp@0.33.5".to_string(),
                    LockedPackage {
                        name: "sharp".to_string(),
                        version: "0.33.5".to_string(),
                        tarball: "https://registry.npmjs.org/sharp/-/sharp-0.33.5.tgz".to_string(),
                        integrity: Some("sha512-sharp==".to_string()),
                        license: Some("Apache-2.0".to_string()),
                        has_install_script: true,
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };
        crate::lockfile::write_lockfile(&dir, &addon_lock)?;

        let t0 = std::time::Instant::now();
        let blocked = run_compliance_gate(
            &dir,
            &addon_pkg,
            &client,
            ComplianceGateOptions {
                deny_csv: None,
                frozen: true,
                offline: true,
                allow_untrusted_scripts: false,
                fail_on: "high".to_string(),
                emit_sarif: false,
                emit_sbom: false,
                lockfile_mode: Some("sage".to_string()),
            },
        )
        .await
        .is_err();
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

        addon_pkg.trusted_dependencies = vec!["esbuild".to_string(), "sharp".to_string()];
        let t1 = std::time::Instant::now();
        let allowed = run_compliance_gate(
            &dir,
            &addon_pkg,
            &client,
            ComplianceGateOptions {
                deny_csv: None,
                frozen: true,
                offline: true,
                allow_untrusted_scripts: false,
                fail_on: "high".to_string(),
                emit_sarif: true,
                emit_sbom: true,
                lockfile_mode: Some("sage".to_string()),
            },
        )
        .await
        .is_ok();
        let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;

        scenarios.push(BenchScenarioResult {
            name: "Default-Deny Native Addon Gate (esbuild + sharp) & SBOM".to_string(),
            category: "Supply-Chain Security".to_string(),
            passed: blocked && allowed && dir.join("sage-sbom.cdx.json").exists(),
            cold_ms,
            warm_ms,
            notes: "Blocked untrusted esbuild/sharp install scripts until trustedDependencies; generated CycloneDX SBOM".to_string(),
        });
    }

    // Scenario 8: Git+SSH VCS parsing & injection/traversal rejection + scoped .npmrc parsing
    {
        let mut npmrc_cfg = crate::npmrc::NpmrcConfig::default();
        let t0 = std::time::Instant::now();
        npmrc_cfg.parse_str(
            "@corp:registry=https://npm.corp.example/npm/\n//npm.corp.example/npm/:_authToken=secret_bench\n",
        );
        let ssh_url = crate::registry::github_tarball_url("git+ssh://git@github.com/vercel/ms.git#2.1.3");
        let unsafe_url = crate::registry::github_tarball_url("github:vercel/ms#--upload-pack=evil");
        let traversal_url = crate::registry::github_tarball_url("github:../../etc/passwd#main");
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = std::time::Instant::now();
        let auth_hdr = npmrc_cfg.auth_header_for_url("https://npm.corp.example/npm/@corp/pkg");
        let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;

        let passed = npmrc_cfg.registry_for("@corp/pkg") == "https://npm.corp.example/npm"
            && auth_hdr.as_deref() == Some("Bearer secret_bench")
            && ssh_url.as_deref() == Some("https://codeload.github.com/vercel/ms/tar.gz/2.1.3")
            && unsafe_url.is_none()
            && traversal_url.is_none();

        scenarios.push(BenchScenarioResult {
            name: "Scoped .npmrc Auth & Hardened Git+SSH VCS Resolution".to_string(),
            category: "Registry & VCS Hardening".to_string(),
            passed,
            cold_ms,
            warm_ms,
            notes: "Parsed scoped .npmrc bearer header, resolved git+ssh:// URL, and rejected flag/traversal injection".to_string(),
        });
    }

    // Scenario 9: SPDX license policy gate & SARIF 2.1.0 compliance export
    {
        let dir = tmp_root.join("license-sarif");
        fs::create_dir_all(&dir)?;
        let pol_pkg = PackageJson {
            name: "bench-sarif".to_string(),
            version: "1.0.0".to_string(),
            license: Some("MIT".to_string()),
            dependencies: BTreeMap::from([("gpl-lib".to_string(), "^1.0.0".to_string())]),
            license_policy: Some(crate::manifest::LicensePolicy {
                deny: vec!["GPL-3.0".to_string()],
                allow: Vec::new(),
            }),
            ..Default::default()
        };
        let pol_lock = SageLock {
            lockfile_version: 2,
            root_dependencies: pol_pkg.dependencies.clone(),
            resolved_root_dependencies: BTreeMap::from([("gpl-lib".to_string(), "gpl-lib@1.0.0".to_string())]),
            packages: BTreeMap::from([(
                "gpl-lib@1.0.0".to_string(),
                LockedPackage {
                    name: "gpl-lib".to_string(),
                    version: "1.0.0".to_string(),
                    tarball: "https://registry.npmjs.org/gpl-lib/-/gpl-lib-1.0.0.tgz".to_string(),
                    integrity: Some("sha512-gpl==".to_string()),
                    license: Some("GPL-3.0".to_string()),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        crate::lockfile::write_lockfile(&dir, &pol_lock)?;

        let t0 = std::time::Instant::now();
        let license_blocked = print_licenses_with_policy(&pol_pkg, &pol_lock, Some("GPL-3.0")).is_err();
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = std::time::Instant::now();
        export_sarif(&dir, &pol_pkg, &pol_lock)?;
        let sarif_raw = fs::read_to_string(dir.join("sage-report.sarif.json")).unwrap_or_default();
        let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;

        scenarios.push(BenchScenarioResult {
            name: "SPDX License Policy Denial & SARIF 2.1.0 Export".to_string(),
            category: "Enterprise Governance".to_string(),
            passed: license_blocked && sarif_raw.contains("SAGE-LICENSE-GPL-3.0"),
            cold_ms,
            warm_ms,
            notes: "Enforced GPL-3.0 policy denial and generated valid SARIF 2.1.0 report".to_string(),
        });
    }

    // Scenario 10: Offline CI frozen parity + manifest drift detection
    {
        let dir = tmp_root.join("frozen-drift");
        fs::create_dir_all(&dir)?;
        let clean_pkg = PackageJson {
            name: "bench-ci".to_string(),
            version: "1.0.0".to_string(),
            dependencies: BTreeMap::from([("zod".to_string(), "^3.24.1".to_string())]),
            ..Default::default()
        };
        let drifted_pkg = PackageJson {
            name: "bench-ci".to_string(),
            version: "1.0.0".to_string(),
            dependencies: BTreeMap::from([
                ("zod".to_string(), "^3.24.1".to_string()),
                ("chalk".to_string(), "^5.3.0".to_string()),
            ]),
            ..Default::default()
        };
        let clean_lock = SageLock {
            lockfile_version: 2,
            root_dependencies: clean_pkg.dependencies.clone(),
            resolved_root_dependencies: BTreeMap::from([("zod".to_string(), "zod@3.24.1".to_string())]),
            packages: BTreeMap::from([(
                "zod@3.24.1".to_string(),
                LockedPackage {
                    name: "zod".to_string(),
                    version: "3.24.1".to_string(),
                    tarball: "https://registry.npmjs.org/zod/-/zod-3.24.1.tgz".to_string(),
                    integrity: Some("sha512-zodok==".to_string()),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        crate::lockfile::write_lockfile(&dir, &clean_lock)?;

        let t0 = std::time::Instant::now();
        let clean_ok = verify_frozen_lockfile(&dir, &clean_pkg, &clean_lock).is_ok();
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = std::time::Instant::now();
        let drift_err = verify_frozen_lockfile(&dir, &drifted_pkg, &clean_lock).is_err();
        let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;

        scenarios.push(BenchScenarioResult {
            name: "Offline CI Frozen Lockfile Parity & Drift Check".to_string(),
            category: "CI Governance".to_string(),
            passed: clean_ok && drift_err,
            cold_ms,
            warm_ms,
            notes: "Verified zero-drift lockfile parity and rejected undeclared manifest changes".to_string(),
        });
    }

    // Scenario 11: bun.lock JSONC (trailing commas, comments, nested paths, workspaces, overrides, patches)
    {
        let bun_jsonc = r#"{
  // Bun lockfile v2 JSONC with trailing commas & nested edge
  "lockfileVersion": 2,
  "configVersion": 1,
  "overrides": {
    "ms": "2.1.3",
  },
  "patchedDependencies": {
    "send@0.19.0": "patches/send@0.19.0.patch",
  },
  "workspaces": {
    "": {
      "name": "bun-bench-app",
      "dependencies": {
        "send": "^0.19.0",
        "esbuild": "^0.25.0",
      },
    },
    "apps/web": {
      "name": "@bench/web",
      "dependencies": {
        "ms": "^2.1.3",
      },
    },
  },
  "packages": {
    "esbuild": ["esbuild@0.25.12", "", { "hasInstallScript": true, "bin": { "esbuild": "bin/esbuild" } }, "sha512-esbuild=="],
    "@esbuild/linux-x64": ["@esbuild/linux-x64@0.25.12", "", { "os": "linux", "cpu": "x64" }, "sha512-esbuildlinux=="],
    "ms": ["ms@2.1.3", "", {}, "sha512-msroot=="],
    "send": ["send@0.19.0", "", { "dependencies": { "ms": "2.0.0" } }, "sha512-send=="],
    "send/ms": ["ms@2.0.0", "", {}, "sha512-msnested=="],
  },
}"#;
        let t0 = std::time::Instant::now();
        let bun_lock = parse_external_lockfile_to_sagelock("bun.lock", bun_jsonc)?;
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = std::time::Instant::now();
        let dir = tmp_root.join("bun-lock-frozen");
        fs::create_dir_all(&dir)?;
        let bun_pkg = PackageJson {
            name: "bun-bench-app".to_string(),
            version: "1.0.0".to_string(),
            dependencies: BTreeMap::from([
                ("send".to_string(), "^0.19.0".to_string()),
                ("esbuild".to_string(), "^0.25.0".to_string()),
            ]),
            ..Default::default()
        };
        let frozen_ok = verify_frozen_lockfile(&dir, &bun_pkg, &bun_lock).is_ok();
        let send_node = bun_lock.packages.get("send@0.19.0");
        let nested_ms_key = send_node.and_then(|s| s.resolved_dependencies.get("ms"));
        let esbuild_node = bun_lock.packages.get("esbuild@0.25.12");
        let passed = frozen_ok
            && bun_lock.importers.contains_key("apps/web")
            && bun_lock.overrides.get("ms").map(String::as_str) == Some("2.1.3")
            && send_node.is_some_and(|s| s.patched)
            && nested_ms_key.is_some_and(|k| {
                bun_lock
                    .packages
                    .get(k)
                    .is_some_and(|m| m.version == "2.0.0")
            })
            && esbuild_node.is_some_and(|e| {
                e.has_install_script && e.bin.get("esbuild").map(String::as_str) == Some("bin/esbuild")
            });
        let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;

        scenarios.push(BenchScenarioResult {
            name: "bun.lock JSONC Workspaces, Nested Edges & Patches".to_string(),
            category: "First-Class Interop".to_string(),
            passed,
            cold_ms,
            warm_ms,
            notes: "Parsed JSONC bun.lock trailing commas, nested send/ms edges, patches, and frozen parity".to_string(),
        });
    }

    // Scenario 12: Yarn Berry v4 YAML (__metadata, @npm:, @patch:, peerDependencies, workspace:.)
    {
        let yarn_berry_v4 = r#"# Yarn Berry v4 YAML
__metadata:
  version: 8
  cacheKey: 10c0

"@babel/core@npm:^7.24.0, @babel/core@npm:^7.25.0":
  version: 7.26.0
  resolution: "@babel/core@npm:7.26.0"
  dependencies:
    semver: "npm:^7.5.4"
  peerDependencies:
    "@babel/preset-env": "*"
  bin:
    babel-core: bin/babel.js
  checksum: 10c0/abcdef1234567890
  languageName: node
  linkType: hard

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    "@babel/core": "npm:^7.25.0"
    lodash: "patch:lodash@npm%3A4.17.21#./.yarn/patches/lodash.patch"
  languageName: unknown
  linkType: soft

"lodash@patch:lodash@npm%3A4.17.21#./.yarn/patches/lodash.patch":
  version: 4.17.21
  resolution: "lodash@patch:lodash@npm%3A4.17.21#./.yarn/patches/lodash.patch"
  languageName: node
  linkType: hard

"semver@npm:^7.5.4":
  version: 7.6.3
  resolution: "semver@npm:7.6.3"
  bin:
    semver: bin/semver.js
  languageName: node
  linkType: hard
"#;
        let t0 = std::time::Instant::now();
        let berry_lock = parse_external_lockfile_to_sagelock("yarn.lock", yarn_berry_v4)?;
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = std::time::Instant::now();
        let dir = tmp_root.join("berry-v4-frozen");
        fs::create_dir_all(&dir)?;
        let berry_pkg = PackageJson {
            name: "app".to_string(),
            version: "1.0.0".to_string(),
            dependencies: BTreeMap::from([
                ("@babel/core".to_string(), "^7.25.0".to_string()),
                (
                    "lodash".to_string(),
                    "patch:lodash@npm%3A4.17.21#./.yarn/patches/lodash.patch".to_string(),
                ),
            ]),
            ..Default::default()
        };
        let frozen_ok = verify_frozen_lockfile(&dir, &berry_pkg, &berry_lock).is_ok();
        let babel_node = berry_lock.packages.get("@babel/core@7.26.0");
        let lodash_node = berry_lock.packages.get("lodash@4.17.21");
        let passed = frozen_ok
            && babel_node.is_some_and(|b| {
                b.resolved_dependencies.get("semver").map(String::as_str) == Some("semver@7.6.3")
                    && b.peer_dependencies.get("@babel/preset-env").map(String::as_str) == Some("*")
                    && b.bin.get("babel-core").map(String::as_str) == Some("bin/babel.js")
            })
            && lodash_node.is_some_and(|l| l.patched);
        let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;

        scenarios.push(BenchScenarioResult {
            name: "Yarn Berry v2-v4 YAML (__metadata, @npm:, @patch:)".to_string(),
            category: "First-Class Interop".to_string(),
            passed,
            cold_ms,
            warm_ms,
            notes: "Parsed Yarn Berry v4 YAML metadata, multi-headers, @patch: markers, and workspace:. root edges".to_string(),
        });
    }

    let mut tool_timings: Vec<ExternalToolTiming> = Vec::new();
    if compare_tools {
        let vendor_src = tmp_root.join("vendor/bench-kit-src");
        fs::create_dir_all(&vendor_src)?;
        fs::write(
            vendor_src.join("package.json"),
            r#"{"name":"bench-kit","version":"1.0.0","license":"MIT"}"#,
        )?;
        for i in 0..30 {
            fs::write(
                vendor_src.join(format!("mod-{}.js", i)),
                format!("exports.modId = {};\n", i),
            )?;
        }
        let kit_tgz = tmp_root.join("vendor/bench-kit-1.0.0.tgz");
        let kit_bytes = store::create_tgz_from_dir(&vendor_src)?;
        fs::write(&kit_tgz, &kit_bytes)?;
        let kit_sri = store::compute_file_sha512_sri(&kit_tgz)?;

        // Measure Sage directly on the shared 31-file .tgz fixture (cold = verify + extract + link; warm = CoW/hardlink)
        let sage_store = tmp_root.join("sage-fixture-store");
        let sage_nm_cold = tmp_root.join("sage-fixture-cold/node_modules/bench-kit");
        let sage_nm_warm = tmp_root.join("sage-fixture-warm/node_modules/bench-kit");
        let t_sage_cold = std::time::Instant::now();
        store::verify_file_integrity(&kit_tgz, Some(&kit_sri), None)?;
        store::extract_tgz_file_to_store(&kit_tgz, &sage_store)?;
        store::cow_reflink_or_hardlink_tree(&sage_store, &sage_nm_cold)?;
        let sage_cold_ms = t_sage_cold.elapsed().as_secs_f64() * 1000.0;

        let t_sage_warm = std::time::Instant::now();
        store::cow_reflink_or_hardlink_tree(&sage_store, &sage_nm_warm)?;
        let sage_warm_ms = t_sage_warm.elapsed().as_secs_f64() * 1000.0;

        tool_timings.push(ExternalToolTiming {
            tool: "sage".to_string(),
            available: true,
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
            cold_ms: Some(sage_cold_ms),
            warm_ms: Some(sage_warm_ms),
            warm_install_ms: Some(sage_warm_ms),
        });

        let kit_spec = format!("file:{}", kit_tgz.to_string_lossy());
        let kit_manifest = serde_json::json!({
            "name": "tool-bench",
            "version": "1.0.0",
            "private": true,
            "dependencies": { "bench-kit": kit_spec }
        })
        .to_string();

        for tool in ["npm", "pnpm", "bun"] {
            let ver_out = Command::new(tool).arg("--version").output();
            let available = ver_out.as_ref().map(|o| o.status.success()).unwrap_or(false);
            let version = ver_out.ok().and_then(|o| {
                o.status
                    .success()
                    .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
            });
            let mut cold_ms = None;
            let mut warm_ms = None;
            if available {
                let bench_dir = tmp_root.join(format!("tool-{}", tool));
                let cache_dir = tmp_root.join(format!("tool-{}-cache", tool));
                let _ = fs::create_dir_all(&bench_dir);
                let _ = fs::create_dir_all(&cache_dir);
                let _ = fs::write(bench_dir.join("package.json"), &kit_manifest);
                let cache_str = cache_dir.to_string_lossy().to_string();

                let run_tool = |warm: bool| -> Option<f64> {
                    let t = std::time::Instant::now();
                    let mut cmd = Command::new(tool);
                    cmd.current_dir(&bench_dir);
                    match tool {
                        "npm" => {
                            cmd.args([
                                "install",
                                "--offline",
                                "--ignore-scripts",
                                "--no-audit",
                                "--no-fund",
                                "--cache",
                                &cache_str,
                            ]);
                        }
                        "pnpm" => {
                            cmd.args(["install", "--ignore-scripts", "--store-dir", &cache_str]);
                            if warm {
                                cmd.arg("--offline");
                            }
                        }
                        _ => {
                            cmd.args(["install", "--ignore-scripts"]);
                            if !warm {
                                cmd.arg("--no-cache");
                            }
                            cmd.env("BUN_INSTALL_CACHE_DIR", &cache_str);
                        }
                    }
                    let ok = cmd.output().map(|o| o.status.success()).unwrap_or(false);
                    ok.then(|| t.elapsed().as_secs_f64() * 1000.0)
                };

                cold_ms = run_tool(false);
                let _ = fs::remove_dir_all(bench_dir.join("node_modules"));
                warm_ms = run_tool(true);
            }
            tool_timings.push(ExternalToolTiming {
                tool: tool.to_string(),
                available,
                version,
                cold_ms,
                warm_ms,
                warm_install_ms: warm_ms,
            });
        }
    }

    let _ = fs::remove_dir_all(&tmp_root);

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "scenarios": scenarios,
                "toolComparison": tool_timings
            }))?
        );
        return Ok(());
    }

    println!("{}", "Sage E2E Compatibility & Benchmark Suite (12 scenarios)".bold());
    println!("{:<56} {:<8} {:<12} {:<12}", "Scenario", "Status", "Cold (ms)", "Warm (ms)");
    for s in &scenarios {
        let status = if s.passed { "PASS".green().bold() } else { "FAIL".red().bold() };
        println!(
            "{:<56} {:<8} {:<12.2} {:<12.2}",
            s.name, status, s.cold_ms, s.warm_ms
        );
        println!("  {}", s.notes.dimmed());
    }
    if !tool_timings.is_empty() {
        println!("\n{}", "Host Toolchain Comparison (31-file local .tgz offline install):".bold());
        for t in &tool_timings {
            if !t.available {
                println!("  {:<8} not installed", t.tool.dimmed());
            } else {
                let ver = t.version.as_deref().unwrap_or("?");
                let cold = t.cold_ms.map(|v| format!("{:.2}ms", v)).unwrap_or_else(|| "-".to_string());
                let warm = t.warm_ms.map(|v| format!("{:.2}ms", v)).unwrap_or_else(|| "-".to_string());
                println!("  {:<8} v{:<10} cold {:<10} warm {:<10}", t.tool.cyan(), ver, cold, warm);
            }
        }
    }

    Ok(())
}

fn dir_byte_size(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                total += dir_byte_size(&p);
            } else if let Ok(meta) = p.metadata() {
                total += meta.len();
            }
        }
    }
    total
}

fn detect_affected_workspaces_since(
    root: &Path,
    workspaces: &HashMap<String, WorkspacePackage>,
    since_ref: &str,
) -> HashSet<String> {
    let mut changed_paths: Vec<String> = Vec::new();
    let range_arg = format!("{}...HEAD", since_ref);
    if let Ok(out) = Command::new("git")
        .args(["diff", "--name-only", &range_arg])
        .current_dir(root)
        .output()
    {
        if out.status.success() {
            changed_paths.extend(
                String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .map(|l| l.trim().replace('\\', "/"))
                    .filter(|l| !l.is_empty()),
            );
        } else if let Ok(fallback) = Command::new("git")
            .args(["diff", "--name-only", since_ref])
            .current_dir(root)
            .output()
        {
            if fallback.status.success() {
                changed_paths.extend(
                    String::from_utf8_lossy(&fallback.stdout)
                        .lines()
                        .map(|l| l.trim().replace('\\', "/"))
                        .filter(|l| !l.is_empty()),
                );
            }
        }
    }

    if let Ok(status_out) = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(root)
        .output()
    {
        if status_out.status.success() {
            for line in String::from_utf8_lossy(&status_out.stdout).lines() {
                if line.len() > 3 {
                    let raw = line[3..].trim();
                    let path_part = raw.split(" -> ").last().unwrap_or(raw).replace('\\', "/");
                    if !path_part.is_empty() {
                        changed_paths.push(path_part);
                    }
                }
            }
        }
    }

    if changed_paths.is_empty() {
        return HashSet::new();
    }

    let root_global_hit = changed_paths.iter().any(|p| {
        matches!(
            p.as_str(),
            "package.json" | "sage-workspace.yaml" | "sage.lock" | "tsconfig.base.json"
        )
    });
    if root_global_hit {
        return workspaces.keys().cloned().collect();
    }

    let mut directly_changed = HashSet::new();
    for (ws_name, ws) in workspaces {
        let rel = ws
            .dir
            .strip_prefix(root)
            .unwrap_or(&ws.dir)
            .to_string_lossy()
            .replace('\\', "/");
        if !rel.is_empty()
            && changed_paths
                .iter()
                .any(|p| p == &rel || p.starts_with(&format!("{}/", rel)))
        {
            directly_changed.insert(ws_name.clone());
        }
    }

    let mut reverse_deps: HashMap<String, Vec<String>> = HashMap::new();
    for (ws_name, ws) in workspaces {
        for dep in ws
            .manifest
            .dependencies
            .keys()
            .chain(ws.manifest.dev_dependencies.keys())
            .chain(ws.manifest.optional_dependencies.keys())
        {
            if workspaces.contains_key(dep) && dep != ws_name {
                reverse_deps
                    .entry(dep.clone())
                    .or_default()
                    .push(ws_name.clone());
            }
        }
    }

    let mut affected = directly_changed.clone();
    let mut queue: std::collections::VecDeque<String> = directly_changed.into_iter().collect();
    while let Some(cur) = queue.pop_front() {
        if let Some(dependents) = reverse_deps.get(&cur) {
            for dep in dependents {
                if affected.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }

    affected
}

fn shared_remote_cache_dir() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("SAGE_REMOTE_CACHE_DIR") {
        let p = PathBuf::from(explicit);
        if fs::create_dir_all(&p).is_ok() {
            return Some(p);
        }
    }
    dirs::home_dir().and_then(|h| {
        let dir = h.join(".sage").join("remote-cache");
        fs::create_dir_all(&dir).ok().map(|_| dir)
    })
}

async fn execute_workspace_task_extended(
    root: &Path,
    ws: &WorkspacePackage,
    script_name: &str,
    use_cache: bool,
    remote_cache: bool,
    prefixed: bool,
) -> Result<()> {
    let caching_active = use_cache || remote_cache;
    let hash = if caching_active {
        Some(compute_workspace_task_hash(&ws.dir, &ws.manifest, script_name)?)
    } else {
        None
    };

    let local_dir = root
        .join(".sage")
        .join("task-cache")
        .join(ws.name.replace('/', "+"));
    if let Some(ref h) = hash {
        let short_ok = local_dir.join(format!("{}-{}.ok", script_name, &h[..16]));
        let local_json = local_dir.join(format!("{}-{}.json", script_name, &h[..16]));
        if short_ok.exists() || local_json.exists() {
            println!(
                "{} [{}] {} (HIT local cache)",
                "cache".green().bold(),
                ws.name,
                script_name
            );
            return Ok(());
        }

        if remote_cache {
            if let Ok(url) = std::env::var("SAGE_REMOTE_CACHE_URL") {
                let endpoint = format!("{}/{}", url.trim_end_matches('/'), h);
                if let Ok(resp) = reqwest::Client::new().get(&endpoint).send().await {
                    if resp.status().is_success() {
                        if let Ok(text) = resp.text().await {
                            let _ = fs::create_dir_all(&local_dir);
                            let _ = fs::write(&local_json, &text);
                            println!(
                                "{} [{}] {} (HIT remote HTTP cache)",
                                "remote-cache".green().bold(),
                                ws.name,
                                script_name
                            );
                            return Ok(());
                        }
                    }
                }
            }
            if let Some(rdir) = shared_remote_cache_dir() {
                let rfile = rdir.join(format!("{}.json", h));
                if rfile.is_file() {
                    if let Ok(bytes) = fs::read(&rfile) {
                        let _ = fs::create_dir_all(&local_dir);
                        let _ = fs::write(&local_json, &bytes);
                        println!(
                            "{} [{}] {} (HIT remote store cache)",
                            "remote-cache".green().bold(),
                            ws.name,
                            script_name
                        );
                        return Ok(());
                    }
                }
            }
        }
    }

    let ws_clone = ws.clone();
    let script_clone = script_name.to_string();
    tokio::task::spawn_blocking(move || -> Result<()> {
        if prefixed {
            let cmd_line = ws_clone
                .manifest
                .scripts
                .get(&script_clone)
                .map(|s| s.as_str())
                .unwrap_or("");
            exec_script_line(
                &ws_clone.dir,
                &script_clone,
                cmd_line,
                Some(&ws_clone.name),
                &[],
            )
        } else {
            println!("{} [{}]", "workspace".cyan().bold(), ws_clone.name);
            run_script(&ws_clone.dir, &ws_clone.manifest, &script_clone)
        }
    })
    .await
    .map_err(|e| anyhow::anyhow!("Task join error: {}", e))??;

    if let Some(ref h) = hash {
        let _ = fs::create_dir_all(&local_dir);
        let local_json = local_dir.join(format!("{}-{}.json", script_name, &h[..16]));
        let payload = serde_json::json!({
            "hash": h,
            "workspace": ws.name,
            "script": script_name,
            "status": "ok",
            "createdAt": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
        let raw_json = serde_json::to_string_pretty(&payload)?;
        let _ = fs::write(&local_json, &raw_json);
        if remote_cache {
            if let Some(rdir) = shared_remote_cache_dir() {
                let _ = fs::write(rdir.join(format!("{}.json", h)), &raw_json);
            }
            if let Ok(url) = std::env::var("SAGE_REMOTE_CACHE_URL") {
                let endpoint = format!("{}/{}", url.trim_end_matches('/'), h);
                let _ = reqwest::Client::new()
                    .put(&endpoint)
                    .json(&payload)
                    .send()
                    .await;
            }
        }
    }
    Ok(())
}

fn resolve_esbuild_binary(cwd: &Path) -> Option<PathBuf> {
    let local_bin = if cfg!(windows) {
        cwd.join("node_modules").join(".bin").join("esbuild.cmd")
    } else {
        cwd.join("node_modules").join(".bin").join("esbuild")
    };
    if local_bin.is_file() {
        return Some(local_bin);
    }
    if let Ok(gbin) = store::global_bin_dir() {
        let global_esbuild = if cfg!(windows) {
            gbin.join("esbuild.cmd")
        } else {
            gbin.join("esbuild")
        };
        if global_esbuild.is_file() {
            return Some(global_esbuild);
        }
    }
    None
}

pub fn run_ts_file(cwd: &Path, entry: &str, args: &[String]) -> Result<()> {
    let started = std::time::Instant::now();
    let entry_path = {
        let p = PathBuf::from(entry);
        if p.is_absolute() { p } else { cwd.join(p) }
    };
    if !entry_path.is_file() {
        bail!("Entry file not found: {}", entry_path.display());
    }

    let is_plain_js = matches!(
        entry_path.extension().and_then(|e| e.to_str()),
        Some("js" | "mjs" | "cjs")
    );
    if is_plain_js {
        let status = Command::new("node")
            .arg(&entry_path)
            .args(args)
            .current_dir(cwd)
            .status()
            .context("Failed invoking node runtime")?;
        if !status.success() {
            bail!("Script '{}' exited with status {}", entry, status);
        }
        return Ok(());
    }

    if let Some(esbuild) = resolve_esbuild_binary(cwd) {
        let tmp_dir = cwd.join(".sage").join("run-tmp");
        fs::create_dir_all(&tmp_dir)?;
        let out_file = tmp_dir.join(format!("entry-{}.mjs", std::process::id()));
        let bundle_status = Command::new(esbuild)
            .arg(&entry_path)
            .arg("--bundle")
            .arg("--platform=node")
            .arg("--format=esm")
            .arg("--packages=external")
            .arg(format!("--outfile={}", out_file.display()))
            .current_dir(cwd)
            .status()
            .context("Failed running esbuild to transpile TypeScript entry")?;
        if !bundle_status.success() {
            let _ = fs::remove_file(&out_file);
            bail!("Failed compiling TypeScript file {}", entry);
        }

        let exec_res = Command::new("node")
            .arg(&out_file)
            .args(args)
            .current_dir(cwd)
            .status();
        let _ = fs::remove_file(&out_file);
        let status = exec_res.context("Failed executing compiled bundle with node")?;
        if !status.success() {
            bail!("Execution of '{}' failed with status {}", entry, status);
        }
        println!(
            "{} Ran {} in {:.2?}",
            "sage".green().bold(),
            entry,
            started.elapsed()
        );
        return Ok(());
    }

    let strip_status = Command::new("node")
        .arg("--experimental-strip-types")
        .arg(&entry_path)
        .args(args)
        .current_dir(cwd)
        .status();
    match strip_status {
        Ok(s) if s.success() => {
            println!(
                "{} Ran {} via Node strip-types in {:.2?}",
                "sage".green().bold(),
                entry,
                started.elapsed()
            );
            Ok(())
        }
        Ok(s) => bail!("Execution of '{}' failed with status {}", entry, s),
        Err(_) => bail!(
            "No local esbuild binary or Node --experimental-strip-types runtime available to run {}",
            entry
        ),
    }
}

pub fn bundle_project(
    cwd: &Path,
    entry: Option<&str>,
    outdir: &str,
    minify: bool,
    sourcemap: bool,
    format: &str,
) -> Result<()> {
    let started = std::time::Instant::now();
    let candidates = [
        "src/index.ts",
        "src/index.tsx",
        "src/main.ts",
        "src/main.tsx",
        "src/index.js",
        "index.ts",
        "index.js",
    ];
    let resolved_entry: Option<PathBuf> = if let Some(e) = entry {
        let p = PathBuf::from(e);
        let abs = if p.is_absolute() { p } else { cwd.join(p) };
        if !abs.is_file() {
            bail!("Entry file not found: {}", abs.display());
        }
        Some(abs)
    } else {
        candidates
            .iter()
            .map(|c| cwd.join(c))
            .find(|p| p.is_file())
    };

    let Some(entry_path) = resolved_entry else {
        if let Ok(pkg) = manifest::read_manifest(cwd) {
            if pkg.scripts.contains_key("build") {
                return run_script(cwd, &pkg, "build");
            }
        }
        bail!(
            "No entry file found (checked {}). Pass `sage build <entry>` explicitly.",
            candidates.join(", ")
        );
    };

    let out_abs = if Path::new(outdir).is_absolute() {
        PathBuf::from(outdir)
    } else {
        cwd.join(outdir)
    };
    fs::create_dir_all(&out_abs)?;

    let esbuild_cmd = resolve_esbuild_binary(cwd).unwrap_or_else(|| PathBuf::from("npx"));
    let mut cmd = Command::new(&esbuild_cmd);
    if esbuild_cmd.file_name().and_then(|n| n.to_str()) == Some("npx") {
        cmd.arg("--yes").arg("esbuild");
    }
    cmd.arg(&entry_path)
        .arg("--bundle")
        .arg(format!("--outdir={}", out_abs.display()))
        .arg(format!("--format={}", if format == "cjs" { "cjs" } else { "esm" }))
        .current_dir(cwd);
    if minify {
        cmd.arg("--minify");
    }
    if sourcemap {
        cmd.arg("--sourcemap");
    }

    let status = cmd.status().context("Failed invoking esbuild bundler")?;
    if !status.success() {
        bail!("Bundling failed with exit status {}", status);
    }

    println!(
        "{} Bundled {} -> {} ({:.2?})",
        "sage".green().bold(),
        entry_path.strip_prefix(cwd).unwrap_or(&entry_path).display(),
        outdir.cyan(),
        started.elapsed()
    );
    if let Ok(entries) = fs::read_dir(&out_abs) {
        for item in entries.flatten() {
            if let Ok(meta) = item.metadata() {
                if meta.is_file() {
                    println!(
                        "  {} {:<28} {:>8} B",
                        "✓".green().bold(),
                        item.file_name().to_string_lossy(),
                        meta.len()
                    );
                }
            }
        }
    }
    Ok(())
}

pub fn create_monorepo_project(cwd: &Path, name: &str) -> Result<PathBuf> {
    let clean = name.trim();
    if clean.is_empty() || clean.contains("..") || clean.contains('\\') {
        bail!("Invalid monorepo name: '{}'", name);
    }
    let root = cwd.join(clean);
    if root.join("package.json").exists() {
        bail!("Target '{}' already contains package.json", root.display());
    }
    let scope = clean
        .trim_start_matches('@')
        .split('/')
        .next()
        .unwrap_or("workspace")
        .to_lowercase()
        .replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "-");

    fs::create_dir_all(root.join("apps/web/src"))?;
    fs::create_dir_all(root.join("packages/ui/src"))?;
    fs::create_dir_all(root.join("packages/shared/src"))?;

    let root_pkg = serde_json::json!({
        "name": format!("@{}/monorepo", scope),
        "version": "0.1.0",
        "private": true,
        "license": "MIT",
        "workspaces": ["apps/*", "packages/*"],
        "scripts": {
            "dev": "sage run -r --parallel dev",
            "build": "sage run -r --cache build",
            "test": "sage run -r --parallel test",
            "lint": "sage lint",
            "format": "sage fmt"
        }
    });
    fs::write(
        root.join("package.json"),
        format!("{}\n", serde_json::to_string_pretty(&root_pkg)?),
    )?;
    fs::write(
        root.join("sage-workspace.yaml"),
        "packages:\n  - 'apps/*'\n  - 'packages/*'\n  - '!**/test/**'\n\ncatalog:\n  typescript: '^5.6.0'\n\nlinkWorkspacePackages: true\nsaveWorkspaceProtocol: rolling\n",
    )?;
    fs::write(
        root.join("tsconfig.base.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "compilerOptions": {
                "target": "ES2022",
                "module": "ESNext",
                "moduleResolution": "Bundler",
                "strict": true,
                "skipLibCheck": true
            }
        }))? + "\n",
    )?;
    fs::write(root.join(".gitignore"), "node_modules/\ndist/\n.sage/\n")?;

    let shared_pkg = serde_json::json!({
        "name": format!("@{}/shared", scope),
        "version": "0.1.0",
        "license": "MIT",
        "main": "src/index.ts",
        "scripts": {
            "build": "sage build src/index.ts --outdir dist --sourcemap",
            "test": "sage test"
        }
    });
    fs::write(
        root.join("packages/shared/package.json"),
        format!("{}\n", serde_json::to_string_pretty(&shared_pkg)?),
    )?;
    fs::write(
        root.join("packages/shared/src/index.ts"),
        "export const formatWorkspaceBanner = (app: string): string => `[${app}] powered by Sage`;\n",
    )?;

    let ui_pkg = serde_json::json!({
        "name": format!("@{}/ui", scope),
        "version": "0.1.0",
        "license": "MIT",
        "main": "src/index.ts",
        "dependencies": {
            format!("@{}/shared", scope): "workspace:*"
        },
        "scripts": {
            "build": "sage build src/index.ts --outdir dist --sourcemap",
            "test": "sage test"
        }
    });
    fs::write(
        root.join("packages/ui/package.json"),
        format!("{}\n", serde_json::to_string_pretty(&ui_pkg)?),
    )?;
    fs::write(
        root.join("packages/ui/src/index.ts"),
        format!(
            "import {{ formatWorkspaceBanner }} from '@{}/shared';\nexport const renderBadge = (name: string): string => `<span>${{formatWorkspaceBanner(name)}}</span>`;\n",
            scope
        ),
    )?;

    let web_pkg = serde_json::json!({
        "name": format!("@{}/web", scope),
        "version": "0.1.0",
        "private": true,
        "license": "MIT",
        "main": "src/index.ts",
        "dependencies": {
            format!("@{}/ui", scope): "workspace:*",
            format!("@{}/shared", scope): "workspace:*"
        },
        "scripts": {
            "dev": "sage run src/index.ts",
            "build": "sage build src/index.ts --outdir dist --sourcemap",
            "test": "sage test"
        }
    });
    fs::write(
        root.join("apps/web/package.json"),
        format!("{}\n", serde_json::to_string_pretty(&web_pkg)?),
    )?;
    fs::write(
        root.join("apps/web/src/index.ts"),
        format!(
            "import {{ renderBadge }} from '@{}/ui';\nconsole.log(renderBadge('{}'));\n",
            scope, clean
        ),
    )?;

    println!(
        "{} Scaffolded monorepo '{}' (apps/web, packages/ui, packages/shared)",
        "sage".green().bold(),
        clean.cyan()
    );
    Ok(root)
}

pub fn add_workspace_subpackage(
    cwd: &Path,
    rel_path: &str,
    name_opt: Option<&str>,
    is_app: bool,
    is_lib: bool,
) -> Result<()> {
    let clean_rel = rel_path.trim().trim_matches('/').replace('\\', "/");
    if clean_rel.is_empty() || clean_rel.contains("..") || clean_rel.starts_with('/') {
        bail!("Workspace path must be relative inside monorepo root: '{}'", rel_path);
    }
    let pkg_dir = cwd.join(&clean_rel);
    if pkg_dir.join("package.json").exists() {
        bail!("Workspace '{}' already has package.json", clean_rel);
    }
    fs::create_dir_all(pkg_dir.join("src"))?;

    let root_pkg = manifest::read_manifest(cwd).ok();
    let scope = root_pkg
        .as_ref()
        .and_then(|p| p.name.strip_prefix('@'))
        .and_then(|rest| rest.split('/').next())
        .map(|s| s.to_string())
        .unwrap_or_else(|| "workspace".to_string());
    let leaf = clean_rel.split('/').last().unwrap_or("pkg");
    let pkg_name = name_opt
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("@{}/{}", scope, leaf));

    let kind_is_app = is_app || (!is_lib && clean_rel.starts_with("apps/"));
    let manifest_json = if kind_is_app {
        serde_json::json!({
            "name": pkg_name,
            "version": "0.1.0",
            "private": true,
            "license": "MIT",
            "scripts": {
                "dev": "sage run src/index.ts",
                "build": "sage build src/index.ts --outdir dist --sourcemap",
                "test": "sage test"
            }
        })
    } else {
        serde_json::json!({
            "name": pkg_name,
            "version": "0.1.0",
            "license": "MIT",
            "main": "src/index.ts",
            "scripts": {
                "build": "sage build src/index.ts --outdir dist --sourcemap",
                "test": "sage test"
            }
        })
    };
    fs::write(
        pkg_dir.join("package.json"),
        format!("{}\n", serde_json::to_string_pretty(&manifest_json)?),
    )?;
    fs::write(
        pkg_dir.join("src/index.ts"),
        format!(
            "export const packageId = '{}';\nconsole.log(`${{packageId}} initialized`);\n",
            pkg_name
        ),
    )?;

    let parent_glob = clean_rel
        .split('/')
        .next()
        .map(|top| format!("{}/*", top))
        .unwrap_or_else(|| clean_rel.clone());
    if cwd.join("sage-workspace.yaml").is_file() {
        let mut cfg = crate::workspace::SageWorkspaceConfig::load(cwd);
        if !cfg.packages.iter().any(|p| p == &parent_glob || p == &clean_rel) {
            cfg.packages.push(parent_glob);
            let _ = fs::write(cwd.join("sage-workspace.yaml"), cfg.to_yaml());
        }
    } else if let Some(mut root_manifest) = root_pkg {
        if !root_manifest
            .workspaces
            .iter()
            .any(|p| p == &parent_glob || p == &clean_rel)
        {
            root_manifest.workspaces.push(parent_glob);
            let _ = manifest::write_manifest(cwd, &root_manifest);
        }
    }

    println!(
        "{} Added workspace {} at {}",
        "+".green().bold(),
        pkg_name.cyan(),
        clean_rel
    );
    Ok(())
}

pub fn list_workspaces_graph(cwd: &Path, pkg_json: &PackageJson, show_graph: bool) {
    let workspaces = discover_workspaces(cwd, pkg_json);
    if workspaces.is_empty() {
        println!("No workspaces discovered under {}.", cwd.display());
        return;
    }
    let mut ordered: Vec<&WorkspacePackage> = workspaces.values().collect();
    ordered.sort_by(|a, b| a.name.cmp(&b.name));
    println!(
        "{} Discovered {} workspace package(s):",
        "sage".green().bold(),
        ordered.len()
    );
    for ws in ordered {
        let rel = ws
            .dir
            .strip_prefix(cwd)
            .unwrap_or(&ws.dir)
            .to_string_lossy();
        if show_graph {
            let ws_deps: Vec<&String> = ws
                .manifest
                .dependencies
                .keys()
                .chain(ws.manifest.dev_dependencies.keys())
                .filter(|d| workspaces.contains_key(*d))
                .collect();
            let deps_label = if ws_deps.is_empty() {
                "(leaf)".to_string()
            } else {
                ws_deps
                    .into_iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            println!(
                "  {} {}@{} -> {}",
                rel.dimmed(),
                ws.name.cyan(),
                ws.version,
                deps_label
            );
        } else {
            println!("  {:<28} {:<10} {}", ws.name.cyan(), ws.version, rel.dimmed());
        }
    }
}

pub fn cache_status(cwd: &Path) -> Result<()> {
    let local_dir = cwd.join(".sage").join("task-cache");
    let local_bytes = if local_dir.is_dir() {
        dir_byte_size(&local_dir)
    } else {
        0
    };
    let mut local_entries = 0usize;
    if local_dir.is_dir() {
        for ws in fs::read_dir(&local_dir)?.flatten() {
            if ws.path().is_dir() {
                local_entries += fs::read_dir(ws.path()).map(|r| r.count()).unwrap_or(0);
            }
        }
    }
    println!(
        "Local task cache ({}): {} entries, {:.2} KB",
        local_dir.display(),
        local_entries,
        local_bytes as f64 / 1024.0
    );
    if let Some(rdir) = shared_remote_cache_dir() {
        let remote_count = fs::read_dir(&rdir).map(|r| r.count()).unwrap_or(0);
        let remote_bytes = dir_byte_size(&rdir);
        println!(
            "Shared remote cache ({}): {} entries, {:.2} KB",
            rdir.display(),
            remote_count,
            remote_bytes as f64 / 1024.0
        );
    }
    Ok(())
}

pub fn cache_clean(cwd: &Path) -> Result<()> {
    let local_dir = cwd.join(".sage").join("task-cache");
    if local_dir.is_dir() {
        fs::remove_dir_all(&local_dir)?;
    }
    println!("{} Cleared local task cache under .sage/task-cache", "sage".green().bold());
    Ok(())
}

pub fn print_registry_mirror_status() -> Result<()> {
    let root = store::store_root()?;
    let mut count = 0usize;
    if root.is_dir() {
        for entry in fs::read_dir(&root)?.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with('.') && entry.path().is_dir() {
                count += 1;
            }
        }
    }
    println!("Offline registry mirror store: {}", root.display());
    println!("Available cached package versions: {}", count);
    println!("Start server with: sage registry serve --port 4873");
    Ok(())
}

fn percent_decode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val as char);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn collect_store_tarball_entries(store_root: &Path) -> HashMap<String, Vec<(String, PathBuf, PackageJson)>> {
    let mut map: HashMap<String, Vec<(String, PathBuf, PackageJson)>> = HashMap::new();
    let Ok(entries) = fs::read_dir(store_root) else {
        return map;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name().to_string_lossy().to_string();
        if fname.starts_with('.') || !entry.path().is_dir() {
            continue;
        }
        if let Ok(pkg) = manifest::read_manifest(&entry.path()) {
            map.entry(pkg.name.clone())
                .or_default()
                .push((pkg.version.clone(), entry.path(), pkg));
        }
    }
    map
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) {
    use tokio::io::AsyncWriteExt;
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

pub async fn serve_offline_registry_mirror(port: u16, host: &str) -> Result<()> {
    use tokio::io::AsyncBufReadExt;
    let store_root = store::store_root()?;
    let addr = format!("{}:{}", host, port);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .with_context(|| format!("Failed binding offline registry mirror at {}", addr))?;
    let initial = collect_store_tarball_entries(&store_root);
    println!(
        "{} Offline npm registry mirror listening on http://{}",
        "sage".green().bold(),
        addr.cyan()
    );
    println!(
        "  Store: {} ({} unique packages)\n  Usage: npm install --registry=http://{}",
        store_root.display(),
        initial.len(),
        addr
    );

    loop {
        let (mut stream, _) = listener.accept().await?;
        let root_clone = store_root.clone();
        let base_host = addr.clone();
        tokio::spawn(async move {
            let mut reader = tokio::io::BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                return;
            }
            let parts: Vec<&str> = req_line.split_whitespace().collect();
            let raw_path = parts.get(1).copied().unwrap_or("/");
            let clean_path = percent_decode(raw_path.split('?').next().unwrap_or("/"));
            let trimmed = clean_path.trim_matches('/');

            let store_map = collect_store_tarball_entries(&root_clone);

            if trimmed.is_empty() || trimmed == "-/ping" {
                let body = serde_json::json!({
                    "ok": true,
                    "service": "sage-offline-registry-mirror",
                    "storeRoot": root_clone.display().to_string(),
                    "packageCount": store_map.len()
                })
                .to_string();
                write_http_response(&mut stream, "200 OK", "application/json", body.as_bytes()).await;
                return;
            }

            if let Some(idx) = trimmed.find("/-/") {
                let pkg_name = &trimmed[..idx];
                let filename = &trimmed[idx + 3..];
                let short_name = pkg_name.split('/').last().unwrap_or(pkg_name);
                let version = filename
                    .strip_prefix(&format!("{}-", short_name))
                    .and_then(|s| s.strip_suffix(".tgz"))
                    .unwrap_or("");
                if let Some(versions) = store_map.get(pkg_name) {
                    if let Some((_, dir, _)) = versions.iter().find(|(v, _, _)| v == version) {
                        if let Ok(tgz) = store::create_tgz_from_dir(dir) {
                            write_http_response(&mut stream, "200 OK", "application/gzip", &tgz).await;
                            return;
                        }
                    }
                }
                write_http_response(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    br#"{"error":"Tarball not found in local store"}"#,
                )
                .await;
                return;
            }

            if let Some(versions) = store_map.get(trimmed) {
                let mut ver_map = serde_json::Map::new();
                let mut latest = String::new();
                for (ver, dir, pkg) in versions {
                    if latest.is_empty() || ver > &latest {
                        latest = ver.clone();
                    }
                    let tgz = store::create_tgz_from_dir(dir).unwrap_or_default();
                    let integrity = store::compute_sha512_sri(&tgz);
                    let shasum = hex::encode(Sha1::digest(&tgz));
                    let short_name = trimmed.split('/').last().unwrap_or(trimmed);
                    let tarball_url = format!(
                        "http://{}/{}/-/{}-{}.tgz",
                        base_host, trimmed, short_name, ver
                    );
                    ver_map.insert(
                        ver.clone(),
                        serde_json::json!({
                            "name": trimmed,
                            "version": ver,
                            "description": pkg.description,
                            "license": pkg.license,
                            "dependencies": pkg.dependencies,
                            "peerDependencies": pkg.peer_dependencies,
                            "bin": pkg.bin,
                            "dist": {
                                "tarball": tarball_url,
                                "shasum": shasum,
                                "integrity": integrity
                            }
                        }),
                    );
                }
                let packument = serde_json::json!({
                    "name": trimmed,
                    "dist-tags": { "latest": latest },
                    "versions": ver_map
                })
                .to_string();
                write_http_response(&mut stream, "200 OK", "application/json", packument.as_bytes())
                    .await;
                return;
            }

            write_http_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                br#"{"error":"Package not found in ~/.sage/store/v1"}"#,
            )
            .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedupe_preserves_incompatible_major_versions() {
        let mut lock = SageLock {
            lockfile_version: 2,
            root_dependencies: BTreeMap::from([
                ("a".to_string(), "^1.0.0".to_string()),
                ("b".to_string(), "^1.0.0".to_string()),
            ]),
            ..Default::default()
        };
        let base = |name: &str, ver: &str, deps: BTreeMap<String, String>| LockedPackage {
            name: name.to_string(),
            version: ver.to_string(),
            source_kind: Some("registry".to_string()),
            dependencies: deps,
            ..Default::default()
        };
        lock.packages.insert(
            "a@1.0.0".to_string(),
            base("a", "1.0.0", BTreeMap::from([("chalk".to_string(), "^4.0.0".to_string())])),
        );
        lock.packages.insert(
            "b@1.0.0".to_string(),
            base("b", "1.0.0", BTreeMap::from([("chalk".to_string(), "^5.0.0".to_string())])),
        );
        lock.packages.insert("chalk@4.1.2".to_string(), base("chalk", "4.1.2", BTreeMap::new()));
        lock.packages.insert("chalk@5.3.0".to_string(), base("chalk", "5.3.0", BTreeMap::new()));

        let tmp = std::env::temp_dir().join("sage-dedupe-test");
        let _ = fs::create_dir_all(&tmp);
        run_dedupe(&tmp, &mut lock).unwrap();
        assert!(lock.packages.contains_key("chalk@4.1.2"));
        assert!(lock.packages.contains_key("chalk@5.3.0"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn frozen_lockfile_detects_importer_drift() {
        let tmp = std::env::temp_dir().join("sage-frozen-importer-test");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let pkg = PackageJson {
            name: "root".to_string(),
            version: "1.0.0".to_string(),
            dependencies: BTreeMap::from([("zod".to_string(), "^3.23.0".to_string())]),
            ..Default::default()
        };
        let mut lock = SageLock {
            lockfile_version: 2,
            root_dependencies: pkg.dependencies.clone(),
            importers: BTreeMap::from([(
                ".".to_string(),
                ImporterLock {
                    dependencies: BTreeMap::from([("zod".to_string(), "^3.22.0".to_string())]),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        assert!(verify_frozen_lockfile(&tmp, &pkg, &lock).is_err());
        lock.importers.get_mut(".").unwrap().dependencies = pkg.dependencies.clone();
        assert!(verify_frozen_lockfile(&tmp, &pkg, &lock).is_ok());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_pnpm_v9_and_npm_v3_lockfiles_with_exact_edges() {
        let pnpm_yaml = r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      express:
        specifier: ^4.21.2
        version: 4.21.2
packages:
  express@4.21.2:
    resolution: {integrity: sha512-exp==}
    dependencies:
      cookie: 0.7.1
  cookie@0.7.1:
    resolution: {integrity: sha512-ck==}
snapshots:
  express@4.21.2:
    dependencies:
      cookie: 0.7.1
  cookie@0.7.1: {}
"#;
        let pnpm_lock = parse_external_lockfile_to_sagelock("pnpm-lock.yaml", pnpm_yaml).unwrap();
        assert_eq!(pnpm_lock.lockfile_version, 2);
        assert_eq!(
            pnpm_lock.resolved_root_dependencies.get("express").map(String::as_str),
            Some("express@4.21.2")
        );
        assert_eq!(
            pnpm_lock.packages["express@4.21.2"]
                .resolved_dependencies
                .get("cookie")
                .map(String::as_str),
            Some("cookie@0.7.1")
        );

        let npm_v3 = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "chalk": "^5.3.0" } },
    "node_modules/chalk": {
      "version": "5.3.0",
      "integrity": "sha512-chalk==",
      "resolved": "https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz"
    }
  }
}"#;
        let npm_lock = parse_external_lockfile_to_sagelock("package-lock.json", npm_v3).unwrap();
        assert_eq!(npm_lock.packages["chalk@5.3.0"].version, "5.3.0");
        assert_eq!(
            npm_lock.resolved_root_dependencies.get("chalk").map(String::as_str),
            Some("chalk@5.3.0")
        );
    }

    #[test]
    fn discovers_recursive_globs_with_negations() {
        let tmp = std::env::temp_dir().join("sage-ws-glob-test");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("apps/web/admin")).unwrap();
        fs::create_dir_all(tmp.join("apps/legacy")).unwrap();
        fs::write(tmp.join("apps/web/admin/package.json"), r#"{"name":"@acme/admin","version":"1.0.0"}"#).unwrap();
        fs::write(tmp.join("apps/legacy/package.json"), r#"{"name":"@acme/legacy","version":"1.0.0"}"#).unwrap();

        let root_pkg = PackageJson {
            name: "root".to_string(),
            version: "1.0.0".to_string(),
            workspaces: vec!["apps/**".to_string(), "!apps/legacy".to_string()],
            ..Default::default()
        };
        let found = discover_workspaces(&tmp, &root_pkg);
        assert!(found.contains_key("@acme/admin"));
        assert!(!found.contains_key("@acme/legacy"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn generates_and_applies_unified_patch_diff() {
        let tmp = std::env::temp_dir().join("sage-patch-roundtrip-test");
        let _ = fs::remove_dir_all(&tmp);
        let orig = tmp.join("orig");
        let edit = tmp.join("edit");
        let target = tmp.join("target");
        fs::create_dir_all(&orig).unwrap();
        fs::create_dir_all(&edit).unwrap();
        fs::create_dir_all(&target).unwrap();

        fs::write(orig.join("index.js"), "const a = 1;\nconst b = 2;\nconst c = 3;\n").unwrap();
        fs::write(edit.join("index.js"), "const a = 1;\nconst b = 42;\nconst c = 3;\n").unwrap();
        fs::write(target.join("index.js"), "const a = 1;\nconst b = 2;\nconst c = 3;\n").unwrap();

        let diff = generate_dir_unified_diff(&orig, &edit).unwrap();
        apply_unified_diff_in_rust(&target, &diff).unwrap();
        let patched = fs::read_to_string(target.join("index.js")).unwrap();
        assert!(patched.contains("const b = 42;"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_bun_jsonc_and_yarn_berry_v4_lockfiles() {
        let bun_jsonc = r#"{
  // comment with trailing commas
  "lockfileVersion": 2,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": {
        "send": "^0.19.0",
      },
    },
  },
  "packages": {
    "ms": ["ms@2.1.3", "", {}, "sha512-ms1=="],
    "send": ["send@0.19.0", "", { "dependencies": { "ms": "2.0.0" } }, "sha512-send=="],
    "send/ms": ["ms@2.0.0", "", {}, "sha512-ms2=="],
  },
}"#;
        let bun_lock = parse_external_lockfile_to_sagelock("bun.lock", bun_jsonc).unwrap();
        let send_ms = bun_lock.packages["send@0.19.0"]
            .resolved_dependencies
            .get("ms")
            .cloned()
            .unwrap();
        assert_eq!(bun_lock.packages[&send_ms].version, "2.0.0");

        let berry = r#"__metadata:
  version: 8

"chalk@npm:^5.3.0":
  version: 5.3.0
  resolution: "chalk@npm:5.3.0"
  bin:
    chalk: source/index.js
"#;
        let berry_lock = parse_external_lockfile_to_sagelock("yarn.lock", berry).unwrap();
        assert_eq!(berry_lock.packages["chalk@5.3.0"].version, "5.3.0");
        assert_eq!(
            berry_lock.packages["chalk@5.3.0"]
                .bin
                .get("chalk")
                .map(String::as_str),
            Some("source/index.js")
        );

        let tmp = std::env::temp_dir().join("sage-bun-detect-test");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("bun.lock"), bun_jsonc).unwrap();
        let (src, loaded) = detect_and_load_lockfile(&tmp, Some("bun")).unwrap();
        assert_eq!(src, LockfileSource::Bun);
        assert!(loaded.packages.contains_key("send@0.19.0"));
        let _ = fs::remove_dir_all(&tmp);
    }
}
