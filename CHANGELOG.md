# Changelog

All notable changes to Sage Package Manager will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-03

### Added
- **Rust CLI (`sage-pm`)**: Content-addressable global store (`~/.sage/store/v1`), deterministic `sage.lock`, SemVer resolver with peer splits, workspace monorepo & `catalog:` / `catalogs:` support, `sage add`, `sage remove`, `sage install`, `sage update`, `sage run -r --parallel --cache`, `sage dlx`, `sage pack`, `sage publish`, `sage patch` / `sage patch-commit`, `sage import`, `sage audit`, `sage verify-provenance`, `sage gate`, `sage sbom`, `sage sarif`, and `sage bench`.
- **Built-in Test Runner (`sage test`)**: Zero-config TypeScript/JavaScript runner with `sage:test` / `bun:test` compatibility.
- **Built-in Default Linter & Prettier-Compatible Formatter (`sage lint`, `sage fmt` / `sage prettier`)**: Zero-config JS/TS/JSON linting (`--fix`, `--max-warnings`) and formatting (`.prettierrc` / `package.json#prettier`, `--check`, `--write`), plus default `test`, `lint`, and `format` scripts on `sage init`.
- **CI / Distribution**: Multi-OS GitHub Actions release workflow (`.github/workflows/release.yml`), reusable supply-chain gate action (`action.yml`), cross-platform installers (`scripts/install.sh`, `scripts/install.ps1`), Homebrew formula (`Formula/sage.rb`), and interactive React + Express Workbench.
