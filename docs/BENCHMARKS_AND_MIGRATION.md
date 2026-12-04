# Sage Benchmarks & Zero-Disruption Migration Guide

Sage pairs deterministic Node module installation with built-in supply-chain governance (`sage gate`): cryptographic integrity verification, ECDSA + Sigstore SLSA provenance verification, default-deny lifecycle script guards, SPDX license enforcement, CycloneDX 1.5 SBOM generation, and SARIF 2.1.0 CI reporting.

---

## 1. Reproducible E2E Compatibility & Performance Benchmarks

Sage includes a self-contained 12-scenario E2E benchmark and compatibility suite (`sage bench --compare`) plus portable shell harnesses (`./scripts/bench.sh` and `./scripts/oss-sweep.sh`).

### Covered E2E Scenarios

1. **Vite + React Incremental Lockfile v2 & Pruning**: Walks `resolvedRootDependencies` and node `resolvedDependencies` exact edges, reuses matched nodes, and prunes orphaned packages.
2. **Next.js SSR Dual React Peer-Context Isolation**: Isolates `next@15.1.0(react@19.0.0)` and `legacy-widget@1.0.0(react@18.3.1)` simultaneously without hoisting collisions.
3. **Streaming `.tgz` Extract + CoW Reflink / Hardlink**: Streams SHA-512 verification (`verify_reader_integrity`) and extracts tarballs directly to store before linking:
   - macOS (APFS): `clonefile` CoW reflinks with hardlink/copy fallback.
   - Linux (Btrfs / XFS / overlayfs): `ioctl(FICLONE)` CoW reflinks with hardlink/copy fallback.
   - Windows (NTFS / Dev Drive): Unprivileged NTFS directory junctions (`mklink /J`) and hardlink fallback.
4. **Turborepo Monorepo Topological Execution & SHA-256 Cache**: Executes workspace packages in topological dependency order (`@bench/core -> @bench/ui -> @bench/web`) and hits the content-addressed task cache on warm runs.
5. **`pnpm-lock.yaml` v9 Full Interop**: Parses `overrides`, `patchedDependencies`, `catalogs`, multi-importers (`apps/*`), inline `resolution`, `requiresBuild`, `optional`, and `hasBin`.
6. **`package-lock.json` v2/v3 Hoisting & Links**: Resolves nested `node_modules/*/node_modules/*` overrides, `link: true` local workspace targets, `hasInstallScript`, and `{ type }` license objects.
7. **Yarn Lock Import & Incompatible-Major Dedupe**: Imports `yarn.lock` entries and consolidates compatible minors while preserving incompatible majors (`chalk@4.1.2` vs `chalk@5.3.0`).
8. **Native Addon Default-Deny Gate & CycloneDX SBOM**: Blocks untrusted `esbuild` and `sharp` `postinstall` hooks until approved via `trustedDependencies` (`sage approve-builds`) and exports `sage-sbom.cdx.json`.
9. **Scoped `.npmrc` Redaction, Policy Denial & SARIF 2.1.0**: Resolves scoped registry auth headers, redacts secrets, enforces SPDX license denies (`GPL-3.0`), and exports SARIF 2.1.0 (`sage-report.sarif.json`).
10. **Offline CI Frozen Parity & Manifest Drift**: Verifies zero-drift parity across root manifests and multi-importers and fails deterministically on undeclared dependency drift.
11. **`bun.lock` JSONC Interop**: Strips JSONC comments and trailing commas, resolves nested `"send/ms"` paths, workspace importers, `overrides`, `patchedDependencies`, `hasInstallScript`, and platform-conditional `os`/`cpu` entries.
12. **Yarn Berry v2–v4 YAML Interop**: Parses `__metadata:`, multi-descriptor headers, `@npm:` / `@patch:` / `workspace:.` protocols, `peerDependencies`, `bin:`, and exact resolved dependency edges.

### Running Locally

```bash
# Using the compiled Rust binary:
cd backend/sage-rust
cargo build --release
./target/release/sage bench --compare

# Machine-readable JSON output (used in release CI validation):
./target/release/sage bench --compare --json

# Portable shell harness (measures host npm, pnpm, and bun on a shared 31-file .tgz fixture):
./scripts/bench.sh

# Live OSS ecosystem sweep (Express, Vite+React+TS, Turborepo, Next.js, esbuild, sage-workspace.yaml, and repo /bun.lock):
./scripts/oss-sweep.sh
```

In `--compare` mode, Sage builds a shared 31-file `bench-kit-1.0.0.tgz` archive and runs **cold** (empty cache/store + clean `node_modules`) and **warm** (populated cache + clean `node_modules`) offline installs across `sage`, `npm`, `pnpm`, and `bun` with lifecycle scripts disabled (`--ignore-scripts`).

---

## 2. Adoption Path A — Zero-Migration CI Supply-Chain Gate (Recommended First Step)

You do **not** have to replace `npm`, `pnpm`, `yarn`, or `bun` locally to get immediate security value from Sage. Keep your existing local workflow and add the composite GitHub Action (`/action.yml`, wired up in `.github/workflows/sage-gate.yml`) to enforce policy gates in CI directly against your existing `pnpm-lock.yaml`, `package-lock.json`, `yarn.lock` (v1–v4), or `bun.lock`.

```yaml
# .github/workflows/sage-gate.yml
name: Sage Supply-Chain Gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  supply-chain-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Sage Zero-Config Gate
        uses: musonzahw/sage@v0.1.0
        with:
          lockfile-mode: auto # auto-detects sage.lock, pnpm-lock.yaml, package-lock.json, yarn.lock (v1-v4), or bun.lock
          fail-on: high       # fail on high/critical security advisories
          deny-licenses: GPL-2.0,GPL-3.0,AGPL-3.0
          sarif-file: sage-report.sarif.json
          sbom-file: sage-sbom.cdx.json

      - name: Upload SARIF to GitHub Security
        if: always() && steps.gate.outputs.sarif-file != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.gate.outputs.sarif-file }}
```

### Enforcing `sage-workspace.yaml` Policies & Lifecycle Trust (`default-deny`)

Because `sage gate` blocks arbitrary lifecycle scripts (`preinstall`, `install`, `postinstall`) by default, approve vetted packages like `esbuild` or `sharp` in `sage-workspace.yaml` (see root `/sage-workspace.yaml`) or `package.json`:

```yaml
# sage-workspace.yaml
onlyBuiltDependencies:
  - esbuild
neverBuiltDependencies:
  - sharp
strictPeerDependencies: true
autoInstallPeers: true
minimumReleaseAge: 1440      # 24h npm release cooldown (in minutes)
saveWorkspaceProtocol: strict # rolling | strict | false
```

Sage's zero-dependency YAML parser supports standard blocks, document markers (`---` / `...`), anchors and aliases (`&anchor` / `*alias`), merge keys (`<<: *anchor`), flow lists (`[...]`) and flow maps (`{...}`), and multi-line block scalars (`|`, `|-`, `>`, `>-`). You can also approve scripts via `package.json` `trustedDependencies` or run `sage approve-builds` interactively.

### Prebuilt Release Binaries & Fallback Source Builds

Prebuilt platform archives (`sage-linux-x86_64.tar.gz`, `sage-linux-aarch64.tar.gz`, `sage-darwin-x86_64.tar.gz`, `sage-darwin-aarch64.tar.gz`, `sage-windows-x86_64.zip`) and `SHA256SUMS.txt` are built and published by `.github/workflows/release.yml` whenever a `v*` release tag is pushed. Until a tag is published, `/action.yml` automatically falls back to building `sage-rust/` from source with Cargo (using `--locked` when `Cargo.lock` is present).

---

## 3. Adoption Path B — Full Migration to `sage.lock` v2

Once teams want lockfile-first incremental resolution, exact node-key edges, and streaming CoW installs locally:

1. **Install Sage CLI** (macOS / Linux / Windows):
   ```bash
   # macOS / Linux (verifies SHA256SUMS.txt before extracting)
   curl -fsSL https://raw.githubusercontent.com/musonzahw/sage/main/scripts/install.sh | sh

   # Homebrew
   brew install musonzahw/tap/sage
   ```
2. **Convert your existing lockfile to `sage.lock` v2** without touching resolved versions:
   ```bash
   sage import pnpm-lock.yaml      # or package-lock.json / yarn.lock / bun.lock
   ```
3. **Verify frozen CI parity locally**:
   ```bash
   sage install --frozen-lockfile
   sage gate --sarif --sbom
   ```
4. **Configure optional license rules in `package.json`**:
   ```json
   {
     "licensePolicy": {
       "deny": ["GPL-2.0", "GPL-3.0", "AGPL-3.0"]
     }
   }
   ```
