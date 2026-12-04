use anyhow::Result;
use clap::{CommandFactory, Parser};
use colored::Colorize;
use sage_pm::{
    cli::{CacheCommands, Cli, Commands, RegistryCommands, StoreCommands, WorkspaceCommands},
    enterprise, installer, linter, lockfile, manifest, npmrc, registry, resolver, store, tester,
    workspace,
};
use std::path::PathBuf;
use std::time::Instant;

fn is_runnable_entry_file(spec: &str) -> bool {
    let lower = spec.to_lowercase();
    lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cwd = std::env::current_dir()?;

    match cli.command {
        Commands::Init {
            name,
            workspace: with_workspace,
            yes,
        } => {
            manifest::init_manifest(&cwd, name, yes)?;
            if with_workspace && !cwd.join("sage-workspace.yaml").exists() {
                let pkg = manifest::read_manifest(&cwd).ok();
                workspace::init_workspace_yaml(&cwd, pkg.as_ref(), false)?;
            }
        }
        Commands::Create { kind, name, extra } => {
            if kind.eq_ignore_ascii_case("monorepo") {
                let target = name.unwrap_or_else(|| "sage-monorepo".to_string());
                enterprise::create_monorepo_project(&cwd, &target)?;
            } else {
                let npmrc_cfg = npmrc::NpmrcConfig::load(&cwd);
                let client = registry::RegistryClient::with_npmrc(npmrc_cfg)?;

                // Parse optional @version suffix from kind
                let (pkg_base, version_suffix) = if let Some(at) = kind.find('@') {
                    let (base, ver) = kind.split_at(at);
                    (base.to_string(), ver.to_string())
                } else {
                    (kind.clone(), "@latest".to_string())
                };

                // Handle scoped create packages like @nuxt/cli, @angular/cli
                // If kind starts with @, use as-is; otherwise prefix with create-
                let create_pkg = if pkg_base.starts_with('@') {
                    format!("{}{}", pkg_base, version_suffix)
                } else {
                    format!("create-{}{}", pkg_base, version_suffix)
                };

                let mut dlx_args: Vec<String> = Vec::new();
                if let Some(n) = name {
                    dlx_args.push(n);
                }
                dlx_args.extend(extra);

                println!(
                    "{} Running: sage dlx {} {}",
                    "sage".green().bold(),
                    create_pkg,
                    dlx_args.join(" ")
                );

                enterprise::run_dlx(&create_pkg, &dlx_args, &client).await?;
            }
        }
        Commands::Build {
            entry,
            outdir,
            no_minify,
            sourcemap,
            format,
        } => {
            enterprise::bundle_project(
                &cwd,
                entry.as_deref(),
                &outdir,
                !no_minify,
                sourcemap,
                &format,
            )?;
        }
        Commands::Workspace { command } => match command {
            WorkspaceCommands::Init { force } => {
                let pkg = manifest::read_manifest(&cwd).ok();
                workspace::init_workspace_yaml(&cwd, pkg.as_ref(), force)?;
            }
            WorkspaceCommands::Show => {
                let pkg = manifest::read_manifest(&cwd).ok();
                workspace::print_workspace_config(&cwd, pkg.as_ref());
            }
            WorkspaceCommands::Add {
                path,
                name,
                app,
                lib,
            } => {
                enterprise::add_workspace_subpackage(&cwd, &path, name.as_deref(), app, lib)?;
            }
            WorkspaceCommands::List => {
                let pkg = manifest::read_manifest(&cwd)?;
                enterprise::list_workspaces_graph(&cwd, &pkg, false);
            }
            WorkspaceCommands::Graph => {
                let pkg = manifest::read_manifest(&cwd)?;
                enterprise::list_workspaces_graph(&cwd, &pkg, true);
            }
        },
        Commands::Add {
            packages,
            dev,
            global,
            filter,
        } => {
            run_add_packages(&cwd, packages, dev, global, filter).await?;
        }
        Commands::Remove {
            packages,
            global,
            filter,
        } => {
            let started = Instant::now();
            if global && filter.is_some() {
                anyhow::bail!("Cannot combine --global and --filter");
            }
            let target_dir = if global {
                store::global_root()?
            } else {
                cwd.clone()
            };
            let mut root_pkg = manifest::read_manifest(&target_dir)?;

            let mut target_dirs: Vec<(String, PathBuf)> = Vec::new();
            if let Some(ref pat) = filter {
                let needle = pat.trim_matches('*').to_lowercase();
                let workspaces = enterprise::discover_workspaces(&target_dir, &root_pkg);
                let mut matched: Vec<_> = workspaces
                    .into_values()
                    .filter(|ws| {
                        let rel = ws
                            .dir
                            .strip_prefix(&target_dir)
                            .unwrap_or(&ws.dir)
                            .to_string_lossy()
                            .to_lowercase();
                        ws.name.to_lowercase().contains(&needle) || rel.contains(&needle)
                    })
                    .collect();
                matched.sort_by(|a, b| a.name.cmp(&b.name));
                if matched.is_empty() {
                    anyhow::bail!("No workspace matching filter '{}'", pat);
                }
                for ws in matched {
                    target_dirs.push((ws.name, ws.dir));
                }
            } else {
                target_dirs.push((root_pkg.name.clone(), target_dir.clone()));
            }

            for (ws_label, dir) in &target_dirs {
                let mut pkg_json = manifest::read_manifest(dir)?;
                for name in &packages {
                    let removed_dep = pkg_json.dependencies.remove(name).is_some();
                    let removed_dev = pkg_json.dev_dependencies.remove(name).is_some();
                    let removed_opt = pkg_json.optional_dependencies.remove(name).is_some();
                    if removed_dep || removed_dev || removed_opt {
                        println!("{} {} ({})", "-".red().bold(), name, ws_label.cyan());
                    } else {
                        println!(
                            "{} {} not found in {} package.json",
                            "!".yellow(),
                            name,
                            ws_label
                        );
                    }
                }
                manifest::write_manifest(dir, &pkg_json)?;
            }

            root_pkg = manifest::read_manifest(&target_dir)?;
            let npmrc_cfg = npmrc::NpmrcConfig::load(&target_dir);
            let client = registry::RegistryClient::with_npmrc(npmrc_cfg)?;
            run_install(&target_dir, &root_pkg, &client, started).await?;
            if global {
                let gbin = store::global_bin_dir()?;
                enterprise::link_global_bins(&target_dir, &gbin)?;
            }
        }
        Commands::Update {
            packages,
            latest,
            interactive,
        } => {
            let started = Instant::now();
            let mut pkg_json = manifest::read_manifest(&cwd)?;
            let npmrc_cfg = npmrc::NpmrcConfig::load(&cwd);
            let client = registry::RegistryClient::with_npmrc(npmrc_cfg)?;

            if interactive {
                let lock = lockfile::read_lockfile(&cwd)?;
                if !enterprise::run_interactive_update(&cwd, &mut pkg_json, &lock, &client).await? {
                    return Ok(());
                }
            } else if latest {
                let ws_cfg = workspace::SageWorkspaceConfig::load(&cwd);
                let filter_set: std::collections::HashSet<&str> =
                    packages.iter().map(|s| s.as_str()).collect();
                for section in [
                    &mut pkg_json.dependencies,
                    &mut pkg_json.dev_dependencies,
                    &mut pkg_json.optional_dependencies,
                ] {
                    let keys: Vec<String> = section.keys().cloned().collect();
                    for name in keys {
                        if !filter_set.is_empty() && !filter_set.contains(name.as_str()) {
                            continue;
                        }
                        if let Some(cur) = section.get(&name).cloned() {
                            if cur.starts_with("workspace:")
                                || cur.starts_with("file:")
                                || cur.starts_with("link:")
                                || cur.starts_with("portal:")
                                || cur.starts_with("patch:")
                                || cur.starts_with("catalog:")
                                || registry::is_git_spec(&cur)
                            {
                                continue;
                            }
                            let meta_res = if ws_cfg.minimum_release_age > 0 {
                                client.fetch_package_full(&name).await
                            } else {
                                client.fetch_package(&name).await
                            };
                            if let Ok(meta) = meta_res {
                                if let Some(ver) = resolver::pick_best_version(
                                    &meta,
                                    "latest",
                                    ws_cfg.minimum_release_age,
                                ) {
                                    let next_range = format!("^{}", ver);
                                    if next_range != cur {
                                        println!(
                                            "{} {} {} -> {}",
                                            "↑".green().bold(),
                                            name.bold(),
                                            cur.dimmed(),
                                            next_range.green()
                                        );
                                        section.insert(name, next_range);
                                    }
                                }
                            }
                        }
                    }
                }
                manifest::write_manifest(&cwd, &pkg_json)?;
            } else if !packages.is_empty() {
                println!(
                    "{} Refreshing lockfile resolution for: {}",
                    "sage".green().bold(),
                    packages.join(", ")
                );
            }

            run_install(&cwd, &pkg_json, &client, started).await?;
        }
        Commands::Exec { command, args } => {
            enterprise::exec_in_project(&cwd, &command, &args)?;
        }
        Commands::Ls { global } => {
            let target_dir = if global {
                store::global_root()?
            } else {
                cwd.clone()
            };
            let pkg_json = manifest::read_manifest(&target_dir)?;
            let lock = lockfile::read_lockfile(&target_dir).ok();
            enterprise::list_dependencies(&pkg_json, lock.as_ref(), global);
        }
        Commands::Install {
            packages,
            dev,
            global,
            filter,
            frozen_lockfile,
            offline,
            prod,
            shamefully_hoist,
            lockfile: lockfile_mode,
            refresh,
        } => {
            if !packages.is_empty() {
                run_add_packages(&cwd, packages, dev, global, filter).await?;
                return Ok(());
            }
            let started = Instant::now();
            let pkg_json = manifest::read_manifest(&cwd)?;
            let npmrc_cfg = npmrc::NpmrcConfig::load(&cwd);
            let client = registry::RegistryClient::with_npmrc(npmrc_cfg)?;

            let explicit_external = !matches!(lockfile_mode.as_str(), "auto" | "sage");
            if frozen_lockfile || offline || explicit_external {
                let (source, lock) =
                    enterprise::detect_and_load_lockfile(&cwd, Some(&lockfile_mode))?;
                if frozen_lockfile || explicit_external {
                    enterprise::verify_frozen_lockfile(&cwd, &pkg_json, &lock)?;
                }
                installer::install_from_lockfile_with_full_options(
                    &cwd,
                    &pkg_json,
                    &lock,
                    offline,
                    prod,
                    shamefully_hoist,
                )
                .await?;
                println!(
                    "{} Installed {} packages from {} in {:.2?}",
                    "sage".green().bold(),
                    lock.packages.len(),
                    source.filename(),
                    started.elapsed()
                );
            } else {
                let existing_lock = if refresh {
                    None
                } else {
                    enterprise::detect_and_load_lockfile(&cwd, Some("auto"))
                        .ok()
                        .map(|(_, l)| l)
                };
                let (lock, stats) = resolver::resolve_graph_with_lockfile(
                    &cwd,
                    &pkg_json,
                    &client,
                    prod,
                    existing_lock.as_ref(),
                    refresh,
                )
                .await?;
                lockfile::write_lockfile(&cwd, &lock)?;
                installer::install_from_lockfile_with_full_options(
                    &cwd,
                    &pkg_json,
                    &lock,
                    false,
                    prod,
                    shamefully_hoist,
                )
                .await?;
                println!(
                    "{} Resolved & linked {} packages ({} reused from lockfile, {} newly resolved) in {:.2?}",
                    "sage".green().bold(),
                    lock.packages.len(),
                    stats.reused_from_lockfile,
                    stats.newly_resolved,
                    started.elapsed()
                );
            }
        }
        Commands::Ci { lockfile: lockfile_mode } => {
            let started = Instant::now();
            let pkg_json = manifest::read_manifest(&cwd)?;
            let (source, lock) = enterprise::detect_and_load_lockfile(&cwd, Some(&lockfile_mode))?;
            enterprise::verify_frozen_lockfile(&cwd, &pkg_json, &lock)?;
            installer::install_from_lockfile(&cwd, &pkg_json, &lock).await?;
            println!(
                "{} CI verified & installed {} packages from {} in {:.2?}",
                "sage".green().bold(),
                lock.packages.len(),
                source.filename(),
                started.elapsed()
            );
        }
        Commands::Tree => {
            let pkg_json = manifest::read_manifest(&cwd)?;
            let lock = lockfile::read_lockfile(&cwd)?;
            resolver::print_tree(&pkg_json, &lock);
        }
        Commands::Why { package } => {
            let pkg_json = manifest::read_manifest(&cwd)?;
            let lock = lockfile::read_lockfile(&cwd)?;
            resolver::print_why(&pkg_json, &lock, &package);
        }
        Commands::Store { command } => match command {
            StoreCommands::Path => {
                println!("{}", store::store_root()?.display());
            }
            StoreCommands::Status => {
                let stats = store::store_stats()?;
                println!("Store path: {}", stats.path.display());
                println!("Cached packages: {}", stats.package_count);
                println!("Disk usage: {:.2} MB", stats.total_bytes as f64 / (1024.0 * 1024.0));
            }
            StoreCommands::Prune => {
                let removed = store::prune_store()?;
                println!("{} Removed {} cached entries", "sage".green().bold(), removed);
            }
            StoreCommands::Gc => {
                let (removed, freed, kept) = store::gc_store(&cwd)?;
                println!(
                    "{} Garbage-collected {} unreferenced store package(s) ({:.2} MB freed, {} referenced kept)",
                    "sage".green().bold(),
                    removed,
                    freed as f64 / (1024.0 * 1024.0),
                    kept
                );
            }
        },
        Commands::Test {
            filter,
            bail,
            timeout,
            verbose,
        } => {
            tester::run_tests(&cwd, filter, bail, timeout, verbose).await?;
        }
        Commands::Audit { fix } => {
            let mut pkg_json = manifest::read_manifest(&cwd)?;
            let lock = lockfile::read_lockfile(&cwd)?;
            let npmrc_cfg = npmrc::NpmrcConfig::load(&cwd);
            let client = registry::RegistryClient::with_npmrc(npmrc_cfg)?;
            enterprise::run_audit(&cwd, &mut pkg_json, &lock, &client, fix).await?;
        }
        Commands::Outdated => {
            let pkg_json = manifest::read_manifest(&cwd)?;
            let lock = lockfile::read_lockfile(&cwd)?;
            let npmrc_cfg = npmrc::NpmrcConfig::load(&cwd);
            let client = registry::RegistryClient::with_npmrc(npmrc_cfg)?;
            enterprise::run_outdated(&pkg_json, &lock, &client).await?;
        }
        Commands::Run {
            script,
            recursive,
            filter,
            since,
            parallel,
            cache,
            remote_cache,
            args,
        } => {
            if !recursive
                && filter.is_none()
                && !parallel
                && !cache
                && !remote_cache
                && since.is_none()
                && is_runnable_entry_file(&script)
            {
                enterprise::run_ts_file(&cwd, &script, &args)?;
            } else {
                let pkg_json = manifest::read_manifest(&cwd)?;
                if recursive
                    || filter.is_some()
                    || parallel
                    || since.is_some()
                    || remote_cache
                {
                    enterprise::run_recursive_script_extended(
                        &cwd,
                        &pkg_json,
                        &script,
                        filter.as_deref(),
                        parallel,
                        cache,
                        remote_cache,
                        since.as_deref(),
                    )
                    .await?;
                } else {
                    enterprise::run_script_with_args(&cwd, &pkg_json, &script, &args)?;
                }
            }
        }
        Commands::Cache { command } => match command {
            CacheCommands::Status => {
                enterprise::cache_status(&cwd)?;
            }
            CacheCommands::Clean => {
                enterprise::cache_clean(&cwd)?;
            }
        },
        Commands::Registry { command } => match command {
            RegistryCommands::Serve { port, host } => {
                enterprise::serve_offline_registry_mirror(port, &host).await?;
            }
            RegistryCommands::Status => {
                enterprise::print_registry_mirror_status()?;
            }
        },
        Commands::Dlx { spec, args } => {
            let npmrc_cfg = npmrc::NpmrcConfig::load(&cwd);
            let client = registry::RegistryClient::with_npmrc(npmrc_cfg)?;
            enterprise::run_dlx(&spec, &args, &client).await?;
        }
        Commands::Pack => {
            let pkg_json = manifest::read_manifest(&cwd)?;
            enterprise::pack_tarball(&cwd, &pkg_json)?;
        }
        Commands::Publish {
            tag,
            dry_run,
            recursive,
            bump,
            otp,
        } => {
            let pkg_json = manifest::read_manifest(&cwd)?;
            let npmrc_cfg = npmrc::NpmrcConfig::load(&cwd);
            let client = registry::RegistryClient::with_npmrc(npmrc_cfg)?;
            if recursive {
                enterprise::publish_monorepo_recursive(
                    &cwd,
                    &pkg_json,
                    &bump,
                    &tag,
                    dry_run,
                    otp.as_deref(),
                    &client,
                )
                .await?;
            } else {
                enterprise::publish_package(&cwd, &pkg_json, &tag, dry_run, otp.as_deref(), &client)
                    .await?;
            }
        }
        Commands::Login {
            registry,
            token,
            username,
            otp,
        } => {
            enterprise::run_login(
                registry.as_deref(),
                token.as_deref(),
                username.as_deref(),
                otp.as_deref(),
                &cwd,
            )
            .await?;
        }
        Commands::Whoami { registry } => {
            enterprise::run_whoami(registry.as_deref(), &cwd).await?;
        }
        Commands::ApproveBuilds { all, packages } => {
            let mut pkg_json = manifest::read_manifest(&cwd)?;
            let lock = lockfile::read_lockfile(&cwd)?;
            enterprise::run_approve_builds(&cwd, &mut pkg_json, &lock, all, &packages)?;
        }
        Commands::Import { file } => {
            enterprise::import_external_lockfile(&cwd, &file)?;
        }
        Commands::Patch { package } => {
            let lock = lockfile::read_lockfile(&cwd)?;
            enterprise::prepare_patch_workspace(&cwd, &lock, &package)?;
        }
        Commands::PatchCommit { path } => {
            let mut pkg_json = manifest::read_manifest(&cwd)?;
            enterprise::commit_patch_workspace(&cwd, &mut pkg_json, &path)?;
            let npmrc_cfg = npmrc::NpmrcConfig::load(&cwd);
            let client = registry::RegistryClient::with_npmrc(npmrc_cfg)?;
            run_install(&cwd, &pkg_json, &client, Instant::now()).await?;
        }
        Commands::VerifyProvenance => {
            let lock = lockfile::read_lockfile(&cwd)?;
            let npmrc_cfg = npmrc::NpmrcConfig::load(&cwd);
            let client = registry::RegistryClient::with_npmrc(npmrc_cfg)?;
            enterprise::verify_provenance_and_signatures(&lock, &client).await?;
        }
        Commands::PeerAudit => {
            let lock = lockfile::read_lockfile(&cwd)?;
            enterprise::run_peer_audit(&lock)?;
        }
        Commands::Dedupe => {
            let mut lock = lockfile::read_lockfile(&cwd)?;
            enterprise::run_dedupe(&cwd, &mut lock)?;
        }
        Commands::Sarif => {
            let pkg_json = manifest::read_manifest(&cwd)?;
            let lock = lockfile::read_lockfile(&cwd)?;
            enterprise::export_sarif(&cwd, &pkg_json, &lock)?;
        }
        Commands::Licenses { deny } => {
            let pkg_json = manifest::read_manifest(&cwd)?;
            let lock = lockfile::read_lockfile(&cwd)?;
            enterprise::print_licenses_with_policy(&pkg_json, &lock, deny.as_deref())?;
        }
        Commands::Sbom => {
            let pkg_json = manifest::read_manifest(&cwd)?;
            let lock = lockfile::read_lockfile(&cwd)?;
            enterprise::export_sbom(&cwd, &pkg_json, &lock)?;
        }
        Commands::Gate {
            deny,
            no_frozen,
            offline,
            allow_untrusted_scripts,
            fail_on,
            sarif,
            sbom,
            lockfile: lockfile_mode,
        } => {
            let pkg_json = manifest::read_manifest(&cwd)?;
            let npmrc_cfg = npmrc::NpmrcConfig::load(&cwd);
            let client = registry::RegistryClient::with_npmrc(npmrc_cfg)?;
            enterprise::run_compliance_gate(
                &cwd,
                &pkg_json,
                &client,
                enterprise::ComplianceGateOptions {
                    deny_csv: deny,
                    frozen: !no_frozen,
                    offline,
                    allow_untrusted_scripts,
                    fail_on,
                    emit_sarif: sarif,
                    emit_sbom: sbom,
                    lockfile_mode: Some(lockfile_mode),
                },
            )
            .await?;
        }
        Commands::Bench { compare, json } => {
            enterprise::run_compat_benchmarks(&cwd, compare, json).await?;
        }
        Commands::Lint {
            paths,
            fix,
            max_warnings,
            json,
        } => {
            linter::run_lint(&cwd, paths, fix, max_warnings, json).await?;
        }
        Commands::Fmt {
            paths,
            check,
            write: _,
            json,
        } => {
            linter::run_format(&cwd, paths, check, json).await?;
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "sage", &mut std::io::stdout());
        }
        Commands::External(raw_args) => {
            let Some(script_name) = raw_args.first() else {
                anyhow::bail!("No command specified. Run `sage --help` for usage.");
            };
            if is_runnable_entry_file(script_name) {
                enterprise::run_ts_file(&cwd, script_name, &raw_args[1..])?;
            } else {
                let pkg_json = manifest::read_manifest(&cwd)?;
                if pkg_json.scripts.contains_key(script_name) {
                    enterprise::run_script_with_args(&cwd, &pkg_json, script_name, &raw_args[1..])?;
                } else {
                    anyhow::bail!(
                        "Unknown command, entry file, or package.json script '{}'. Run `sage --help` for built-in commands.",
                        script_name
                    );
                }
            }
        }
    }

    Ok(())
}

async fn run_add_packages(
    cwd: &PathBuf,
    packages: Vec<String>,
    dev: bool,
    global: bool,
    filter: Option<String>,
) -> Result<()> {
    let started = Instant::now();
    if global && filter.is_some() {
        anyhow::bail!("Cannot combine --global and --filter");
    }
    let target_dir = if global {
        let gdir = store::global_root()?;
        if !gdir.join("package.json").exists() {
            manifest::write_manifest(
                &gdir,
                &manifest::PackageJson {
                    name: "sage-global".to_string(),
                    version: "0.1.0".to_string(),
                    license: Some("MIT".to_string()),
                    ..Default::default()
                },
            )?;
        }
        gdir
    } else {
        cwd.clone()
    };

    let mut root_pkg = manifest::read_manifest(&target_dir)?;
    let npmrc_cfg = npmrc::NpmrcConfig::load(&target_dir);
    let client = registry::RegistryClient::with_npmrc(npmrc_cfg)?;

    let mut target_dirs: Vec<(String, PathBuf)> = Vec::new();
    if let Some(ref pat) = filter {
        let needle = pat.trim_matches('*').to_lowercase();
        let workspaces = enterprise::discover_workspaces(&target_dir, &root_pkg);
        let mut matched: Vec<_> = workspaces
            .into_values()
            .filter(|ws| {
                let rel = ws
                    .dir
                    .strip_prefix(&target_dir)
                    .unwrap_or(&ws.dir)
                    .to_string_lossy()
                    .to_lowercase();
                ws.name.to_lowercase().contains(&needle) || rel.contains(&needle)
            })
            .collect();
        matched.sort_by(|a, b| a.name.cmp(&b.name));
        if matched.is_empty() {
            anyhow::bail!("No workspace matching filter '{}'", pat);
        }
        for ws in matched {
            target_dirs.push((ws.name, ws.dir));
        }
    } else {
        target_dirs.push((root_pkg.name.clone(), target_dir.clone()));
    }

    let ws_cfg = workspace::SageWorkspaceConfig::load(&target_dir);
    let local_workspaces = enterprise::discover_workspaces(&target_dir, &root_pkg);
    let mut resolved_specs: Vec<(String, String)> = Vec::new();
    for spec in &packages {
        let trimmed_spec = spec.trim();
        let (name, range) = resolver::parse_package_spec(trimmed_spec);

        if range.is_none() && trimmed_spec.starts_with("patch:") {
            if let Some((patched_name, _, _)) = resolver::parse_patch_protocol(trimmed_spec) {
                resolved_specs.push((patched_name, trimmed_spec.to_string()));
                continue;
            }
        }

        if range.is_none()
            && (trimmed_spec.starts_with("file:")
                || trimmed_spec.starts_with("link:")
                || trimmed_spec.starts_with("portal:")
                || trimmed_spec.starts_with("./")
                || trimmed_spec.starts_with("../")
                || trimmed_spec.starts_with('/')
                || trimmed_spec.ends_with(".tgz")
                || trimmed_spec.ends_with(".tar.gz"))
        {
            let (proto, rel_part) = if let Some(r) = trimmed_spec.strip_prefix("file:") {
                ("file:", r.trim())
            } else if let Some(r) = trimmed_spec.strip_prefix("link:") {
                ("link:", r.trim())
            } else if let Some(r) = trimmed_spec.strip_prefix("portal:") {
                ("portal:", r.trim())
            } else {
                ("file:", trimmed_spec)
            };
            let base_dir = target_dirs
                .first()
                .map(|(_, d)| d.as_path())
                .unwrap_or_else(|| target_dir.as_path());
            let abs_target = base_dir.join(rel_part);
            let pkg_name = if abs_target.is_dir() && abs_target.join("package.json").exists() {
                manifest::read_manifest(&abs_target)?.name
            } else if abs_target.is_file() {
                store::read_package_json_from_tgz_file(&abs_target)?.name
            } else {
                anyhow::bail!(
                    "Cannot infer package name: local target '{}' does not exist",
                    abs_target.display()
                );
            };
            if pkg_name.is_empty() {
                anyhow::bail!(
                    "Local package manifest at '{}' is missing a \"name\" field",
                    abs_target.display()
                );
            }
            let formatted_range = if trimmed_spec.starts_with("file:")
                || trimmed_spec.starts_with("link:")
                || trimmed_spec.starts_with("portal:")
            {
                trimmed_spec.to_string()
            } else {
                format!("{}{}", proto, rel_part)
            };
            resolved_specs.push((pkg_name, formatted_range));
            continue;
        }

        if range.is_none() && registry::is_git_spec(trimmed_spec) {
            let bytes = client.fetch_git_tarball(trimmed_spec).await?;
            let git_pkg = store::read_package_json_from_tgz(&bytes)?;
            if git_pkg.name.is_empty() {
                anyhow::bail!(
                    "Git package at '{}' is missing a \"name\" field in package.json",
                    trimmed_spec
                );
            }
            resolved_specs.push((git_pkg.name, trimmed_spec.to_string()));
            continue;
        }

        let is_non_registry = range.as_deref().is_some_and(|r| {
            r.starts_with("file:")
                || r.starts_with("link:")
                || r.starts_with("portal:")
                || r.starts_with("patch:")
                || r.starts_with("npm:")
                || r.starts_with("workspace:")
                || registry::is_git_spec(r)
        });
        let resolved_range = match range {
            Some(r) if is_non_registry => r,
            Some(r) => r,
            None => {
                if let Some(ws) = ws_cfg
                    .link_workspace_packages
                    .then(|| local_workspaces.get(&name))
                    .flatten()
                {
                    match ws_cfg.save_workspace_protocol.as_str() {
                        "strict" => format!("workspace:^{}", ws.version),
                        "false" => format!("^{}", ws.version),
                        _ => "workspace:*".to_string(),
                    }
                } else {
                    let meta = if ws_cfg.minimum_release_age > 0 {
                        client.fetch_package_full(&name).await?
                    } else {
                        client.fetch_package(&name).await?
                    };
                    let latest = resolver::pick_best_version(
                        &meta,
                        "latest",
                        ws_cfg.minimum_release_age,
                    )
                    .ok_or_else(|| anyhow::anyhow!("No eligible latest version for {}", name))?;
                    format!("^{}", latest)
                }
            }
        };
        resolved_specs.push((name, resolved_range));
    }

    for (ws_label, dir) in &target_dirs {
        let mut pkg_json = manifest::read_manifest(dir)?;
        for (name, resolved_range) in &resolved_specs {
            if dev && !global {
                pkg_json
                    .dev_dependencies
                    .insert(name.clone(), resolved_range.clone());
            } else {
                pkg_json
                    .dependencies
                    .insert(name.clone(), resolved_range.clone());
            }
            println!(
                "{} {}@{} -> {}",
                "+".green().bold(),
                name.bold(),
                resolved_range,
                ws_label.cyan()
            );
        }
        manifest::write_manifest(dir, &pkg_json)?;
    }

    root_pkg = manifest::read_manifest(&target_dir)?;
    run_install(&target_dir, &root_pkg, &client, started).await?;
    if global {
        let gbin = store::global_bin_dir()?;
        let linked = enterprise::link_global_bins(&target_dir, &gbin)?;
        println!(
            "{} Linked {} global executable(s) into {}",
            "sage".green().bold(),
            linked,
            gbin.display()
        );
    }
    Ok(())
}

async fn run_install(
    cwd: &PathBuf,
    pkg_json: &manifest::PackageJson,
    client: &registry::RegistryClient,
    started: Instant,
) -> Result<()> {
    let existing_lock = lockfile::read_lockfile(cwd).ok();
    let (lock, stats) = resolver::resolve_graph_with_lockfile(
        cwd,
        pkg_json,
        client,
        false,
        existing_lock.as_ref(),
        false,
    )
    .await?;
    lockfile::write_lockfile(cwd, &lock)?;
    installer::install_from_lockfile(cwd, pkg_json, &lock).await?;
    println!(
        "{} Resolved & linked {} packages ({} reused, {} new) in {:.2?}",
        "sage".green().bold(),
        lock.packages.len(),
        stats.reused_from_lockfile,
        stats.newly_resolved,
        started.elapsed()
    );
    Ok(())
}
