# Sage Package Manager (`sage`)

A fast, content-addressable JavaScript package manager written in Rust — paired with an interactive registry resolver, dependency graph explorer, test runner, default linter & Prettier-compatible formatter, and supply-chain compliance workbench.

## Install the CLI (`v0.1.0`)

**macOS / Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/musonzahw/sage/main/scripts/install.sh | sh
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/musonzahw/sage/main/scripts/install.ps1 | iex
```

**Homebrew:**

```bash
brew install musonzahw/tap/sage
```

**From source (Rust 1.75+):**

```bash
cd backend/sage-rust
cargo install --path .
```

## Zero-Config CI Supply-Chain Gate

Enforce lockfile parity, default-deny lifecycle script guards, SPDX license policies, ECDSA/Sigstore provenance checks, CycloneDX 1.5 SBOMs, and SARIF 2.1.0 reporting across `sage.lock`, `pnpm-lock.yaml`, `package-lock.json`, `yarn.lock` (v1–v4), and `bun.lock`:

```yaml
- uses: musonzahw/sage@v0.1.0
  with:
    lockfile-mode: auto
    fail-on: high
    deny-licenses: GPL-2.0,GPL-3.0,AGPL-3.0
```

See [`docs/INSTALL_AND_USAGE.md`](docs/INSTALL_AND_USAGE.md), [`docs/BENCHMARKS_AND_MIGRATION.md`](docs/BENCHMARKS_AND_MIGRATION.md), and [`backend/sage-rust/README.md`](backend/backend/sage-rust/README.md) for installation steps, full CLI commands, benchmarks, and migration guides.

## Interactive Web Workbench

Run the local web workbench and npm registry resolver API:

```bash
npm install
npm run dev
```

Open `http://localhost:3000` to explore the CLI workbench, built-in test runner, linter (`sage lint [--fix]`) & formatter (`sage fmt [--check]`), dependency graph, lockfile converter, supply-chain audit tools, and Rust crate source.

## Release Verification

```bash
# TypeScript & Web UI build
npm run lint
npm run build

# Offline OSS & protocol sweep against the local server
./scripts/oss-sweep.sh --api-only --offline

# Rust unit + E2E compatibility suite
cd backend/sage-rust
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo test --test e2e_compat
```

## Versioning & Releases

Sage uses Semantic Versioning (`MAJOR.MINOR.PATCH`). When pushing a new version tag (`vX.Y.Z`), [`.github/workflows/release.yml`](.github/workflows/release.yml) runs cross-platform tests, compiles Linux/macOS/Windows release binaries, generates `SHA256SUMS.txt`, and publishes a GitHub Release automatically.

```bash
# Bump patch, minor, major, or an explicit version (e.g. 0.1.1)
npm run release:bump -- patch

# Commit, tag, and push to trigger GitHub Release builds
git add -A
git commit -m "chore(release): v0.1.1"
git tag -a v0.1.1 -m "Sage v0.1.1"
git push origin main --tags
```

## License

[MIT](LICENSE)
