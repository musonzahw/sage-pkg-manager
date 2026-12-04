# Sage — Setup & Build Guide (Windows)

This guide walks you through installing the Rust toolchain and compiling the `sage` CLI from source. It also covers the one-liner install if a prebuilt release is available on GitHub.

---

## Option 1: Install from a prebuilt release (easiest)

If a release tag (e.g. `v1.0.0`) has been published on GitHub, just run in **PowerShell**:

```powershell
irm https://raw.githubusercontent.com/musonzahw/sage/main/scripts/install.ps1 | iex
```

The script downloads `sage-windows-x86_64.zip` from the latest release, verifies its SHA-256 checksum, and installs `sage.exe` to `%USERPROFILE%\.sage\bin` (added to your PATH automatically). Open a new terminal and run:

```
sage --version
```

If no release exists yet, the script falls back to building from source (Option 2 below).

---

## Option 2: Build from source

### Step 1 — Install Rust

1. Download the Rust installer for Windows:
   - Direct link: https://win.rustup.rs/x86_64 (save as `rustup-init.exe`), or
   - Visit https://rustup.rs and follow the prompts.
2. Run it in **Command Prompt** (cmd), not PowerShell 5 (older PowerShell lacks `&&` and uses a different `curl` alias):

```cmd
rustup-init.exe -y --default-toolchain stable --profile minimal
```

3. Open a **new terminal** so `%USERPROFILE%\.cargo\bin` is on your PATH, then verify:

```cmd
cargo --version
rustc --version
```

> **Important:** On Windows, Rust defaults to the **MSVC** toolchain, which requires the
> Visual Studio C++ Build Tools for its linker. You have two ways to satisfy this:

**A. Install Visual Studio Build Tools (MSVC route)**

1. Download from https://visualstudio.microsoft.com/visual-studio-build-tools/ (~2 GB).
2. In the installer, check **"Desktop development with C++"** (includes `link.exe`).
3. Continue to Step 2.

**B. Or use the GNU toolchain instead (no Visual Studio needed, ~150 MB)**

```cmd
rustup toolchain install stable-x86_64-pc-windows-gnu --profile minimal
rustup default stable-x86_64-pc-windows-gnu
```

This bundles its own MinGW linker, so nothing else is required.

### Step 2 — Compile Sage

From the repo root (this folder):

```cmd
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -FromSource
```

Or build directly with Cargo:

```cmd
cd backend/sage-rust
cargo build --release
```

- The first build downloads all dependencies from crates.io (needs internet).
- Release build output: `sage-rust\target\release\sage.exe`

### Step 3 — Install and use

The install script copies the binary to `%USERPROFILE%\.sage\bin\sage.exe` and adds it to your user PATH. If you built manually, copy it yourself:

```cmd
copy sage-rust\target\release\sage.exe "%USERPROFILE%\.sage\bin\sage.exe"
```

Open a new terminal and verify:

```cmd
sage --version
```

Useful commands:

```cmd
sage workspace init     :: create sage-workspace.yaml
sage workspace show     :: display workspace policy
sage gate --offline --lockfile pnpm --sarif --sbom
sage bench --compare --json
```

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `'irm' is not recognized` | You ran a PowerShell command in cmd. Use `powershell -Command "..."` or open PowerShell. |
| `link.exe not found` | MSVC toolchain without VS Build Tools. Either install Build Tools (Option A) or switch to the GNU toolchain (Option B). |
| `could not rename 'component' file` during rustup install | Two rustup installs ran at once. Re-run `rustup-init.exe -y` after closing other installers. |
| Release download 404 | No `v*` tag published yet. Build from source (Option 2), or push a tag to trigger the release workflow. |
| Very slow downloads | Use a stable connection; toolchain downloads are ~100–150 MB. |

## Releasing prebuilt binaries (maintainers)

The GitHub Actions workflow `.github/workflows/release.yml` builds and publishes binaries when a `v*` tag is pushed:

```cmd
git tag v1.0.0
git push origin v1.0.0
```

It runs the full test suite (fmt, clippy, unit + E2E tests on Linux/macOS/Windows) first, then publishes `sage-windows-x86_64.zip`, plus Linux and macOS tarballs with a `SHA256SUMS.txt` file. After that, the one-liner in Option 1 works for everyone.
