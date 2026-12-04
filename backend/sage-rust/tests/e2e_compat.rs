use sage_pm::{
    enterprise::{
        detect_and_load_lockfile, run_compliance_gate, run_recursive_script_with_options,
        verify_frozen_lockfile, ComplianceGateOptions, LockfileSource,
    },
    installer::install_from_lockfile_with_full_options,
    lockfile::{read_lockfile, write_lockfile, LockedPackage, SageLock},
    manifest::{LicensePolicy, PackageJson},
    npmrc::NpmrcConfig,
    registry::RegistryClient,
    resolver::resolve_graph_with_lockfile,
    store,
};
use std::collections::BTreeMap;
use std::fs;

fn unique_tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sage-e2e-{}-{}-{}",
        name,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn e2e_lockfile_first_incremental_reuse_and_pruning() {
    let dir = unique_tmp("incremental-reuse");
    fs::create_dir_all(dir.join("pkgs/alpha")).unwrap();
    fs::create_dir_all(dir.join("pkgs/beta")).unwrap();
    fs::write(
        dir.join("pkgs/alpha/package.json"),
        r#"{"name":"alpha","version":"1.0.0","dependencies":{"chalk":"^5.3.0"}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("pkgs/beta/package.json"),
        r#"{"name":"beta","version":"2.0.0"}"#,
    )
    .unwrap();

    let pkg_v1 = PackageJson {
        name: "e2e-app".to_string(),
        version: "1.0.0".to_string(),
        dependencies: BTreeMap::from([("alpha".to_string(), "file:./pkgs/alpha".to_string())]),
        ..Default::default()
    };

    let seed_lock = SageLock {
        lockfile_version: 2,
        packages: BTreeMap::from([
            (
                "chalk@5.3.0".to_string(),
                LockedPackage {
                    name: "chalk".to_string(),
                    version: "5.3.0".to_string(),
                    tarball: "https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz".to_string(),
                    integrity: Some("sha512-seed==".to_string()),
                    source_kind: Some("registry".to_string()),
                    ..Default::default()
                },
            ),
            (
                "stale-unused@0.1.0".to_string(),
                LockedPackage {
                    name: "stale-unused".to_string(),
                    version: "0.1.0".to_string(),
                    tarball: "https://registry.npmjs.org/stale-unused/-/stale-unused-0.1.0.tgz"
                        .to_string(),
                    source_kind: Some("registry".to_string()),
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    };

    let client = RegistryClient::with_npmrc(NpmrcConfig::default()).unwrap();
    let (lock1, stats1) =
        resolve_graph_with_lockfile(&dir, &pkg_v1, &client, false, Some(&seed_lock), false)
            .await
            .unwrap();

    assert_eq!(lock1.lockfile_version, 2);
    assert_eq!(stats1.reused_from_lockfile, 1);
    assert!(lock1.packages.contains_key("chalk@5.3.0"));
    assert!(!lock1.packages.contains_key("stale-unused@0.1.0"));
    assert_eq!(
        lock1
            .resolved_root_dependencies
            .get("alpha")
            .map(String::as_str),
        Some("alpha@1.0.0")
    );
    assert_eq!(
        lock1.packages["alpha@1.0.0"]
            .resolved_dependencies
            .get("chalk")
            .map(String::as_str),
        Some("chalk@5.3.0")
    );

    // Add a second local package without touching existing chalk lock node
    let mut pkg_v2 = pkg_v1.clone();
    pkg_v2
        .dependencies
        .insert("beta".to_string(), "file:./pkgs/beta".to_string());
    let (lock2, stats2) =
        resolve_graph_with_lockfile(&dir, &pkg_v2, &client, false, Some(&lock1), false)
            .await
            .unwrap();

    assert_eq!(stats2.reused_from_lockfile, 1);
    assert!(lock2.packages.contains_key("beta@2.0.0"));
    assert!(lock2.packages.contains_key("chalk@5.3.0"));

    write_lockfile(&dir, &lock2).unwrap();
    let roundtrip = read_lockfile(&dir).unwrap();
    assert_eq!(roundtrip.lockfile_version, 2);
    assert_eq!(
        roundtrip.resolved_root_dependencies.get("beta").map(String::as_str),
        Some("beta@2.0.0")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_isolated_peer_splits_and_cow_linking_work_offline() {
    let dir = unique_tmp("peer-split-cow");
    for (rel, pkg_json_str, index_str) in [
        (
            "fixtures/react18",
            r#"{"name":"react","version":"18.3.1"}"#,
            "exports.ver = '18.3.1';\n",
        ),
        (
            "fixtures/react19",
            r#"{"name":"react","version":"19.0.0"}"#,
            "exports.ver = '19.0.0';\n",
        ),
        (
            "fixtures/ui18",
            r#"{"name":"ui-kit","version":"1.2.0","peerDependencies":{"react":"^18.3.1"}}"#,
            "exports.peer = require('react').ver;\n",
        ),
        (
            "fixtures/ui19",
            r#"{"name":"ui-kit","version":"1.2.0","peerDependencies":{"react":"^19.0.0"}}"#,
            "exports.peer = require('react').ver;\n",
        ),
    ] {
        let p = dir.join(rel);
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("package.json"), pkg_json_str).unwrap();
        fs::write(p.join("index.js"), index_str).unwrap();
    }

    let root_pkg = PackageJson {
        name: "next-peer-host".to_string(),
        version: "1.0.0".to_string(),
        dependencies: BTreeMap::from([("ui-kit".to_string(), "file:./fixtures/ui18".to_string())]),
        ..Default::default()
    };

    let lock = SageLock {
        lockfile_version: 2,
        root_dependencies: BTreeMap::from([("ui-kit".to_string(), "file:./fixtures/ui18".to_string())]),
        resolved_root_dependencies: BTreeMap::from([("ui-kit".to_string(), "ui-kit@1.2.0".to_string())]),
        packages: BTreeMap::from([
            (
                "react@18.3.1".to_string(),
                LockedPackage {
                    name: "react".to_string(),
                    version: "18.3.1".to_string(),
                    tarball: "file:./fixtures/react18".to_string(),
                    source_kind: Some("file".to_string()),
                    workspace_path: Some("fixtures/react18".to_string()),
                    ..Default::default()
                },
            ),
            (
                "react@19.0.0".to_string(),
                LockedPackage {
                    name: "react".to_string(),
                    version: "19.0.0".to_string(),
                    tarball: "file:./fixtures/react19".to_string(),
                    source_kind: Some("file".to_string()),
                    workspace_path: Some("fixtures/react19".to_string()),
                    ..Default::default()
                },
            ),
            (
                "ui-kit@1.2.0".to_string(),
                LockedPackage {
                    name: "ui-kit".to_string(),
                    version: "1.2.0".to_string(),
                    tarball: "file:./fixtures/ui18".to_string(),
                    source_kind: Some("file".to_string()),
                    workspace_path: Some("fixtures/ui18".to_string()),
                    peer_id: Some("react@^18.3.1".to_string()),
                    peer_dependencies: BTreeMap::from([("react".to_string(), "^18.3.1".to_string())]),
                    resolved_peer_dependencies: BTreeMap::from([(
                        "react".to_string(),
                        "react@18.3.1".to_string(),
                    )]),
                    ..Default::default()
                },
            ),
            (
                "ui-kit@1.2.0(react@^19.0.0)".to_string(),
                LockedPackage {
                    name: "ui-kit".to_string(),
                    version: "1.2.0".to_string(),
                    tarball: "file:./fixtures/ui19".to_string(),
                    source_kind: Some("file".to_string()),
                    workspace_path: Some("fixtures/ui19".to_string()),
                    peer_id: Some("react@^19.0.0".to_string()),
                    peer_dependencies: BTreeMap::from([("react".to_string(), "^19.0.0".to_string())]),
                    resolved_peer_dependencies: BTreeMap::from([(
                        "react".to_string(),
                        "react@19.0.0".to_string(),
                    )]),
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    };

    install_from_lockfile_with_full_options(&dir, &root_pkg, &lock, true, false, false)
        .await
        .unwrap();

    // Verify exact peer resolution links inside isolated .sage/<id>/node_modules/react
    let peer18_react = fs::read_to_string(
        dir.join("node_modules/.sage/ui-kit@1.2.0/node_modules/react/package.json"),
    )
    .unwrap();
    let peer19_react = fs::read_to_string(
        dir.join("node_modules/.sage/ui-kit@1.2.0(react@^19.0.0)/node_modules/react/package.json"),
    )
    .unwrap();
    assert!(peer18_react.contains("18.3.1"));
    assert!(peer19_react.contains("19.0.0"));

    // Verify streaming tarball extraction + CoW/hardlink tree
    let tgz_bytes = store::create_tgz_from_dir(&dir.join("fixtures/react19")).unwrap();
    let tgz_path = dir.join("react19.tgz");
    fs::write(&tgz_path, &tgz_bytes).unwrap();
    let sri = store::compute_file_sha512_sri(&tgz_path).unwrap();
    store::verify_file_integrity(&tgz_path, Some(&sri), None).unwrap();
    let store_dst = dir.join("local-store/react@19.0.0");
    assert_eq!(store::extract_tgz_file_to_store(&tgz_path, &store_dst).unwrap(), 2);
    let cow_stats =
        store::cow_reflink_or_hardlink_tree(&store_dst, &dir.join("cow-linked")).unwrap();
    assert_eq!(cow_stats.total(), 2);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_turborepo_monorepo_topological_cache_and_native_pnpm_gate() {
    let dir = unique_tmp("turbo-gate");
    fs::create_dir_all(dir.join("packages/shared")).unwrap();
    fs::create_dir_all(dir.join("apps/portal")).unwrap();
    fs::write(
        dir.join("packages/shared/package.json"),
        r#"{"name":"@repo/shared","version":"1.0.0","scripts":{"build":"echo built-shared > out.txt"}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("apps/portal/package.json"),
        r#"{"name":"@repo/portal","version":"1.0.0","dependencies":{"@repo/shared":"workspace:*"},"scripts":{"build":"echo built-portal > out.txt"}}"#,
    )
    .unwrap();

    let root_pkg = PackageJson {
        name: "turbo-e2e".to_string(),
        version: "1.0.0".to_string(),
        workspaces: vec!["packages/*".to_string(), "apps/*".to_string()],
        license_policy: Some(LicensePolicy {
            deny: vec!["GPL-3.0".to_string()],
        }),
        ..Default::default()
    };

    run_recursive_script_with_options(&dir, &root_pkg, "build", None, true, true).unwrap();
    assert!(dir.join("packages/shared/out.txt").exists());
    assert!(dir.join("apps/portal/out.txt").exists());
    assert!(dir.join(".sage/task-cache").exists());

    // Write native pnpm-lock.yaml and verify zero-config detection + compliance gate
    let gate_dir = unique_tmp("pnpm-gate");
    let gate_pkg = PackageJson {
        name: "compliant-service".to_string(),
        version: "1.2.3".to_string(),
        dependencies: BTreeMap::from([("zod".to_string(), "^3.23.8".to_string())]),
        license_policy: Some(LicensePolicy {
            deny: vec!["GPL-3.0".to_string()],
        }),
        ..Default::default()
    };
    fs::write(
        gate_dir.join("pnpm-lock.yaml"),
        r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      zod:
        specifier: ^3.23.8
        version: 3.23.8
packages:
  zod@3.23.8:
    resolution: {integrity: sha512-validzod==}
    requiresBuild: true
snapshots:
  zod@3.23.8: {}
"#,
    )
    .unwrap();

    let (source, loaded_lock) = detect_and_load_lockfile(&gate_dir, Some("pnpm")).unwrap();
    assert_eq!(source, LockfileSource::Pnpm);
    verify_frozen_lockfile(&gate_dir, &gate_pkg, &loaded_lock).unwrap();

    let client = RegistryClient::with_npmrc(NpmrcConfig::default()).unwrap();

    // Should FAIL default-deny install script gate when zod is untrusted
    let denied_res = run_compliance_gate(
        &gate_dir,
        &gate_pkg,
        &client,
        ComplianceGateOptions {
            deny_csv: None,
            frozen: true,
            offline: true,
            allow_untrusted_scripts: false,
            fail_on: "high".to_string(),
            emit_sarif: true,
            emit_sbom: true,
            lockfile_mode: Some("pnpm".to_string()),
        },
    )
    .await;
    assert!(denied_res.is_err());

    // Should PASS once zod is explicitly trusted in trustedDependencies
    let mut trusted_pkg = gate_pkg.clone();
    trusted_pkg.trusted_dependencies.push("zod".to_string());
    run_compliance_gate(
        &gate_dir,
        &trusted_pkg,
        &client,
        ComplianceGateOptions {
            deny_csv: None,
            frozen: true,
            offline: true,
            allow_untrusted_scripts: false,
            fail_on: "high".to_string(),
            emit_sarif: true,
            emit_sbom: true,
            lockfile_mode: Some("pnpm".to_string()),
        },
    )
    .await
    .unwrap();

    assert!(gate_dir.join("sage-report.sarif.json").exists());
    assert!(gate_dir.join("sage-sbom.cdx.json").exists());

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&gate_dir);
}

#[test]
fn e2e_imports_pnpm_v9_edge_features_and_npm_v3_links() {
    use sage_pm::enterprise::parse_external_lockfile_to_sagelock;
    use sage_pm::registry::{github_tarball_url, is_git_spec};

    let pnpm_v9_edge = r#"lockfileVersion: '9.0'
overrides:
  minimist: '>=1.2.8'
patchedDependencies:
  chalk@5.3.0:
    hash: abc123
    path: patches/chalk@5.3.0.patch
importers:
  .:
    dependencies:
      chalk:
        specifier: ^5.3.0
        version: 5.3.0
  apps/web:
    dependencies:
      '@repo/sdk':
        specifier: workspace:*
        version: link:../../packages/sdk
packages:
  chalk@5.3.0:
    resolution: {integrity: sha512-chalkedge==, tarball: git+ssh://git@github.com/chalk/chalk.git#v5.3.0}
    hasBin: true
    optional: false
snapshots:
  chalk@5.3.0: {}
"#;
    let pnpm_lock = parse_external_lockfile_to_sagelock("pnpm-lock.yaml", pnpm_v9_edge).unwrap();
    assert_eq!(pnpm_lock.overrides.get("minimist").map(String::as_str), Some(">=1.2.8"));
    let chalk = &pnpm_lock.packages["chalk@5.3.0"];
    assert!(chalk.patched);
    assert_eq!(chalk.source_kind.as_deref(), Some("git"));
    assert!(pnpm_lock.importers.contains_key("apps/web"));
    assert!(!chalk.bin.is_empty());

    let npm_v3_edge = r#"{
  "name": "edge-v3",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": { "dependencies": { "@acme/local": "file:packages/local", "esbuild": "^0.24.0" } },
    "node_modules/@acme/local": { "link": true, "resolved": "packages/local" },
    "node_modules/esbuild": {
      "version": "0.24.2",
      "integrity": "sha512-esbuild==",
      "license": "MIT",
      "hasInstallScript": true,
      "optional": true
    }
  }
}"#;
    let npm_lock = parse_external_lockfile_to_sagelock("package-lock.json", npm_v3_edge).unwrap();
    let local_node = &npm_lock.packages["@acme/local@0.0.0-link"];
    assert!(local_node.is_local_link);
    assert!(local_node.is_workspace);
    assert_eq!(local_node.workspace_path.as_deref(), Some("packages/local"));
    let esbuild = &npm_lock.packages["esbuild@0.24.2"];
    assert!(esbuild.has_install_script);
    assert!(esbuild.is_optional);
    assert_eq!(esbuild.license.as_deref(), Some("MIT"));

    assert_eq!(
        github_tarball_url("git+ssh://git@github.com/chalk/chalk.git#v5.3.0").as_deref(),
        Some("https://codeload.github.com/chalk/chalk/tar.gz/v5.3.0")
    );
    assert!(is_git_spec("git+ssh://git@github.com/chalk/chalk.git#v5.3.0"));
}

#[tokio::test]
async fn e2e_bun_jsonc_and_yarn_berry_v4_gate() {
    let bun_dir = unique_tmp("bun-jsonc-gate");
    let bun_pkg = PackageJson {
        name: "bun-e2e".to_string(),
        version: "1.0.0".to_string(),
        dependencies: BTreeMap::from([("zod".to_string(), "^3.23.8".to_string())]),
        license_policy: Some(LicensePolicy {
            deny: vec!["GPL-3.0".to_string()],
        }),
        ..Default::default()
    };
    fs::write(
        bun_dir.join("bun.lock"),
        r#"{
  // trailing comma JSONC lockfile
  "lockfileVersion": 2,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "bun-e2e",
      "dependencies": {
        "zod": "^3.23.8",
      },
    },
  },
  "packages": {
    "zod": ["zod@3.23.8", "", {}, "sha512-bunzod=="],
  },
}"#,
    )
    .unwrap();

    let (bun_src, bun_lock) = detect_and_load_lockfile(&bun_dir, Some("bun")).unwrap();
    assert_eq!(bun_src, LockfileSource::Bun);
    verify_frozen_lockfile(&bun_dir, &bun_pkg, &bun_lock).unwrap();

    let client = RegistryClient::with_npmrc(NpmrcConfig::default()).unwrap();
    run_compliance_gate(
        &bun_dir,
        &bun_pkg,
        &client,
        ComplianceGateOptions {
            deny_csv: None,
            frozen: true,
            offline: true,
            allow_untrusted_scripts: false,
            fail_on: "high".to_string(),
            emit_sarif: true,
            emit_sbom: true,
            lockfile_mode: Some("bun".to_string()),
        },
    )
    .await
    .unwrap();
    assert!(bun_dir.join("sage-report.sarif.json").exists());
    assert!(bun_dir.join("sage-sbom.cdx.json").exists());

    let yarn_dir = unique_tmp("berry-v4-gate");
    let berry_pkg = PackageJson {
        name: "berry-app".to_string(),
        version: "1.0.0".to_string(),
        dependencies: BTreeMap::from([("zod".to_string(), "^3.23.8".to_string())]),
        ..Default::default()
    };
    fs::write(
        yarn_dir.join("yarn.lock"),
        r#"__metadata:
  version: 8
  cacheKey: 10c0

"berry-app@workspace:.":
  version: 0.0.0-use.local
  resolution: "berry-app@workspace:."
  dependencies:
    zod: "npm:^3.23.8"

"zod@npm:^3.23.8":
  version: 3.23.8
  resolution: "zod@npm:3.23.8"
"#,
    )
    .unwrap();
    let (yarn_src, berry_lock) = detect_and_load_lockfile(&yarn_dir, Some("yarn")).unwrap();
    assert_eq!(yarn_src, LockfileSource::Yarn);
    verify_frozen_lockfile(&yarn_dir, &berry_pkg, &berry_lock).unwrap();
    assert!(berry_lock.packages.contains_key("zod@3.23.8"));

    let _ = fs::remove_dir_all(&bun_dir);
    let _ = fs::remove_dir_all(&yarn_dir);
}

#[tokio::test]
async fn e2e_workspace_yaml_policies_enforced_in_install_and_gate() {
    let dir = unique_tmp("workspace-yaml-policies");
    fs::write(
        dir.join("sage-workspace.yaml"),
        r#"packages:
  - 'packages/*'
onlyBuiltDependencies:
  - esbuild
neverBuiltDependencies:
  - blocked-addon
strictPeerDependencies: true
"#,
    )
    .unwrap();

    let pkg = PackageJson {
        name: "ws-policy-app".to_string(),
        version: "1.0.0".to_string(),
        dependencies: BTreeMap::from([
            ("esbuild".to_string(), "0.24.2".to_string()),
            ("blocked-addon".to_string(), "1.0.0".to_string()),
        ]),
        trusted_dependencies: vec!["blocked-addon".to_string()],
        ..Default::default()
    };

    let lock = SageLock {
        lockfile_version: 2,
        root_dependencies: pkg.dependencies.clone(),
        resolved_root_dependencies: BTreeMap::from([
            ("esbuild".to_string(), "esbuild@0.24.2".to_string()),
            ("blocked-addon".to_string(), "blocked-addon@1.0.0".to_string()),
        ]),
        packages: BTreeMap::from([
            (
                "esbuild@0.24.2".to_string(),
                LockedPackage {
                    name: "esbuild".to_string(),
                    version: "0.24.2".to_string(),
                    integrity: Some("sha512-esbuild==".to_string()),
                    has_install_script: true,
                    ..Default::default()
                },
            ),
            (
                "blocked-addon@1.0.0".to_string(),
                LockedPackage {
                    name: "blocked-addon".to_string(),
                    version: "1.0.0".to_string(),
                    integrity: Some("sha512-blocked==".to_string()),
                    has_install_script: true,
                    peer_dependencies: BTreeMap::from([(
                        "missing-peer".to_string(),
                        "^1.0.0".to_string(),
                    )]),
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    };
    write_lockfile(&dir, &lock).unwrap();

    let client = RegistryClient::with_npmrc(NpmrcConfig::default()).unwrap();
    let gate_res = run_compliance_gate(
        &dir,
        &pkg,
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
    .await;
    assert!(gate_res.is_err());
    let msg = gate_res.unwrap_err().to_string();
    assert!(msg.contains("blocked-addon") || msg.contains("peer dependency"));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_long_tail_protocols_and_lifecycle_builds() {
    let dir = unique_tmp("long-tail-protocols");

    // 1. Local .tgz tarball + inline patch + trusted postinstall marker
    let pkg_src = dir.join("src-tgz-pkg");
    fs::create_dir_all(&pkg_src).unwrap();
    fs::write(
        pkg_src.join("package.json"),
        r#"{"name":"local-tgz-mod","version":"1.2.3","scripts":{"postinstall":"echo built > built.marker"}}"#,
    )
    .unwrap();
    fs::write(pkg_src.join("index.js"), "exports.val = 'unpatched';\n").unwrap();
    let tgz_bytes = store::create_tgz_from_dir(&pkg_src).unwrap();
    fs::write(dir.join("local-tgz-mod-1.2.3.tgz"), &tgz_bytes).unwrap();
    fs::create_dir_all(dir.join("patches")).unwrap();
    fs::write(
        dir.join("patches/local-tgz-mod.patch"),
        "--- a/index.js\n+++ b/index.js\n@@ -1,1 +1,1 @@\n-exports.val = 'unpatched';\n+exports.val = 'patched';\n",
    )
    .unwrap();

    // 2. Yarn portal: package + binding.gyp native detection fixture
    let portal_src = dir.join("portal-sdk");
    fs::create_dir_all(&portal_src).unwrap();
    fs::write(
        portal_src.join("package.json"),
        r#"{"name":"@acme/portal-sdk","version":"0.4.0","dependencies":{"untrusted-addon":"file:../addon-pkg"}}"#,
    )
    .unwrap();
    fs::write(portal_src.join("index.js"), "exports.ok = true;\n").unwrap();

    let addon_src = dir.join("addon-pkg");
    fs::create_dir_all(&addon_src).unwrap();
    fs::write(
        addon_src.join("package.json"),
        r#"{"name":"untrusted-addon","version":"0.1.0"}"#,
    )
    .unwrap();
    fs::write(addon_src.join("binding.gyp"), "{ \"targets\": [] }\n").unwrap();

    // 3. Real local bare git repo via git+file://
    let git_work = dir.join("git-work");
    let git_bare = dir.join("git-remote.git");
    fs::create_dir_all(&git_work).unwrap();
    fs::write(
        git_work.join("package.json"),
        r#"{"name":"git-fixture-pkg","version":"2.0.0","scripts":{"prepare":"echo prepared > prep.txt"}}"#,
    )
    .unwrap();
    fs::write(git_work.join("index.js"), "exports.fromGit = true;\n").unwrap();
    let run_git = |cwd: &std::path::Path, args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env("GIT_AUTHOR_NAME", "Sage")
            .env("GIT_AUTHOR_EMAIL", "sage@example.com")
            .env("GIT_COMMITTER_NAME", "Sage")
            .env("GIT_COMMITTER_EMAIL", "sage@example.com")
            .status()
            .unwrap();
        assert!(status.success(), "git {:?} failed", args);
    };
    run_git(&git_work, &["init", "-b", "main"]);
    run_git(&git_work, &["add", "."]);
    run_git(&git_work, &["commit", "-m", "initial"]);
    run_git(
        &dir,
        &[
            "clone",
            "--bare",
            git_work.to_str().unwrap(),
            git_bare.to_str().unwrap(),
        ],
    );
    let git_spec = format!("git+file://{}#main", git_bare.display());

    let root_pkg = PackageJson {
        name: "long-tail-host".to_string(),
        version: "1.0.0".to_string(),
        dependencies: BTreeMap::from([
            (
                "local-tgz-mod".to_string(),
                "patch:local-tgz-mod@file:./local-tgz-mod-1.2.3.tgz#./patches/local-tgz-mod.patch"
                    .to_string(),
            ),
            (
                "@acme/portal-sdk".to_string(),
                "portal:./portal-sdk".to_string(),
            ),
            ("git-fixture-pkg".to_string(), git_spec),
        ]),
        trusted_dependencies: vec!["local-tgz-mod".to_string(), "git-fixture-pkg".to_string()],
        ..Default::default()
    };

    let client = RegistryClient::with_npmrc(NpmrcConfig::default()).unwrap();
    let (lock, _) = resolve_graph_with_lockfile(&dir, &root_pkg, &client, false, None, true)
        .await
        .unwrap();

    assert!(lock.packages["local-tgz-mod@1.2.3"].patched);
    assert_eq!(
        lock.packages["local-tgz-mod@1.2.3"].source_kind.as_deref(),
        Some("tarball")
    );
    assert_eq!(
        lock.packages["@acme/portal-sdk@0.4.0"].source_kind.as_deref(),
        Some("portal")
    );
    assert!(lock.packages["@acme/portal-sdk@0.4.0"].is_local_link);
    assert!(lock.packages["untrusted-addon@0.1.0"].has_install_script);
    assert!(lock
        .packages
        .keys()
        .any(|k| k.starts_with("git-fixture-pkg@2.0.0+git.")));

    install_from_lockfile_with_full_options(&dir, &root_pkg, &lock, false, false, false)
        .await
        .unwrap();

    let patched_js = fs::read_to_string(dir.join("node_modules/local-tgz-mod/index.js")).unwrap();
    assert!(patched_js.contains("patched"));
    assert!(dir.join("node_modules/local-tgz-mod/built.marker").exists());
    assert!(dir.join("node_modules/git-fixture-pkg/prep.txt").exists());
    assert!(dir.join("node_modules/@acme/portal-sdk/index.js").exists());

    let _ = fs::remove_dir_all(&dir);
}

