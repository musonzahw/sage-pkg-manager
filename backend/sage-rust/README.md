# Sage (`sage`)

A fast, content-addressable JavaScript/npm package manager written in Rust.

## Features

- **Async Registry Client + ETag Disk Cache**: Queries `https://registry.npmjs.org` using abbreviated install manifests (`application/vnd.npm.install-v1+json`) with on-disk `ETag` / `If-None-Match` (`304 Not Modified`) caching and concurrent metadata fetching.
- **SemVer Resolution**: Resolves direct and transitive dependency ranges using `semver` with deterministic highest-compatible version selection and peer-context splits.
- **Deterministic Lockfile (`sage.lock`)**: Locks exact versions, tarball URLs, SRI `sha512` / `sha1` integrity digests, and transitive dependency edges.
- **Global Content-Addressable Store (`~/.sage/store/v1`)**: Advisory store locking for multi-process safety, extracts `.tgz` archives once, verifies cryptographic checksums, links via hardlinks/symlinks, supports `--shamefully-hoist` / `public-hoist-pattern[]`, and includes safe `sage store gc`.
- **Bin Linking**: Automatically exposes package `bin` scripts in `node_modules/.bin/`.
- **Inbuilt Test Runner (`sage test`)**: Zero-config Bun/Jest-compatible test runner supporting TypeScript/JavaScript, `sage:test` / `bun:test` imports, `describe`/`test`/`expect`, `mock`/`spyOn`, `--bail`, and parallel file execution.
- **Built-in Default Linter & Prettier Formatter (`sage lint`, `sage fmt` / `sage prettier`)**: Zero-config linting across JS/TS/JSON (`--fix`, `--max-warnings`, `--json`) and Prettier-compatible formatting (`.prettierrc` / `package.json#prettier`, `--check`, `--write`, `--json`).
- **Enterprise Governance & Workspaces**: Supports `sage-workspace.yaml` (monorepo globs, default/named `catalog:`/`catalogs:`, `onlyBuiltDependencies`/`neverBuiltDependencies`, `overrides`, `patchedDependencies`, `shamefullyHoist`/`publicHoistPattern`, `linkWorkspacePackages`, `minimumReleaseAge`), `.npmrc` scoped/private registries, `sage login` / `sage whoami` + 2FA `--otp`, proxies (`proxy`/`https-proxy`), mTLS (`cafile`/`cert`/`key`), `catalog:` / `catalogs:`, deep `**` + `!exclude` workspace globs, `overrides`/`resolutions`, 2-step `sage patch` -> `sage patch-commit`, post-link `trustedDependencies` + `sage approve-builds`, `--offline`, `--prod`, `sage update -i`, `sage audit [--fix]`, real NIST P-256 ECDSA + Sigstore SLSA `sage verify-provenance`, `sage sarif`, `sage peer-audit`, `sage dedupe`, `sage outdated`, `sage run -r --parallel --cache --filter <glob> <script>`, `sage dlx`, filtered `sage pack`, `sage publish [-r --bump patch|minor|major]`, `sage import`, `sage licenses --deny`, CycloneDX SBOM (`sage sbom`), `sage completions <shell>`, and strict `sage ci` / `--frozen-lockfile`.

## Build & Install

One-line installers (once tagged releases are published):

```bash
curl -fsSL https://raw.githubusercontent.com/musonzahw/sage/main/scripts/install.sh | sh
```

Or build from source with Rust 1.75+:

```bash
cargo build --release
cargo install --path .
```

## Usage

```bash
sage init
sage workspace init
sage login
sage whoami
sage add --filter @acme/app express zod
sage add -D typescript
sage install --prod --shamefully-hoist
sage install --offline
sage ci
sage test
sage lint --fix
sage fmt --check
sage gate --sarif --sbom
sage bench --compare
sage approve-builds --all
sage update -i
sage audit --fix
sage verify-provenance
sage sarif
sage peer-audit
sage dedupe
sage outdated
sage run -r --parallel --cache --filter "@acme/*" build
sage dlx cowsay hello
sage pack
sage publish -r --bump minor --dry-run
sage import package-lock.json
sage patch chalk@5.3.0
sage patch-commit node_modules/.sage/patches-work/chalk@5.3.0
sage licenses --deny GPL-3.0
sage sbom
sage tree
sage why ms
sage remove zod
sage store status
sage store gc
sage completions zsh
```

## Zero-Config CI Gate (`sage gate` & GitHub Action)

Run supply-chain governance directly against `sage.lock`, `pnpm-lock.yaml` v9, `package-lock.json` v2/v3, `yarn.lock` (Classic v1 & Berry v2–v4 YAML), or `bun.lock` JSONC without changing your local package manager:

```yaml
- uses: musonzahw/sage@v0.1.0
  with:
    lockfile-mode: auto
    fail-on: high
    deny-licenses: GPL-2.0,GPL-3.0,AGPL-3.0
```

See `../docs/BENCHMARKS_AND_MIGRATION.md` for full adoption workflows and `../scripts/oss-sweep.sh` for live OSS compatibility sweeps.

