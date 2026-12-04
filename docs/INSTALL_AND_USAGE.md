# Installing and Running Sage Package Manager (`sage`)

This guide covers installing the native `sage` CLI, running it on JavaScript/TypeScript projects, and starting the interactive Web Workbench locally.

## 1. Install the `sage` CLI

### macOS & Linux

```bash
curl -fsSL https://raw.githubusercontent.com/musonzahw/sage/main/scripts/install.sh | sh
```

If `~/.sage/bin` is not yet on your `PATH`, add it to `~/.zshrc` or `~/.bashrc`:

```bash
export PATH="$HOME/.sage/bin:$PATH"
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/musonzahw/sage/main/scripts/install.ps1 | iex
```

Restart your terminal after installation, then verify:

```bash
sage --version
```

### Homebrew (macOS / Linux)

```bash
brew install musonzahw/tap/sage
```

### From Source (Rust 1.75+)

```bash
git clone https://github.com/musonzahw/sage.git
cd sage/backend/sage-rust
cargo install --path .
```

---

## 2. Quickstart: Using `sage` in a Project

### Initialize a project

```bash
mkdir my-app && cd my-app
sage init --name my-app
```

`sage init` creates `package.json` with default scripts:

- `"test": "sage test"`
- `"lint": "sage lint"`
- `"format": "sage fmt"`

### Add, update, and remove packages

```bash
# Runtime dependencies
sage add express zod

# Dev dependencies
sage add -D typescript

# Install from package.json / sage.lock
sage install

# Remove a dependency
sage remove zod
```

### Lint, format, and test (zero config)

```bash
# Run default linter (supports --fix, --max-warnings <n>, --json)
sage lint
sage lint --fix

# Format code with built-in Prettier-compatible formatter (aliases: format, prettier)
sage fmt
sage fmt --check

# Run built-in TypeScript/JS test runner
sage test
```

If a `.prettierrc`, `.prettierrc.json`, or `"prettier"` field in `package.json` exists, `sage fmt` respects `tabWidth`, `useTabs`, `semi`, `singleQuote`, and `endOfLine`.

### Run scripts & ephemeral binaries

```bash
sage run lint
sage run -r --parallel --cache build
sage dlx cowsay hello
```

### Security & compliance checks

```bash
sage gate               # Zero-config 6-gate check (lockfile parity, scripts, peers, licenses, provenance, advisories)
sage audit --fix        # Advisory scan with suggested overrides
sage verify-provenance  # Verify Sigstore SLSA & ECDSA registry signatures
sage sbom               # Export CycloneDX 1.5 SBOM
sage sarif              # Export SARIF 2.1.0 security report
```

---

## 3. Running the Interactive Web Workbench

Requires Node.js 20+:

```bash
git clone https://github.com/musonzahw/sage.git
cd sage
npm install
npm run dev
```

Open `http://localhost:3000` in your browser. From the sidebar you can switch between:

- **Docs & Install** — interactive install snippets, quickstart, and searchable command reference
- **CLI Workbench** — browser terminal executing `sage` commands against npm
- **Test Runner** — run and edit workspace TypeScript/JS tests live
- **Dependency Graph** — inspect resolved packages, trees, and store savings
- **Manifest & Lockfile** — edit `package.json`, `sage-workspace.yaml`, or convert `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock` / `bun.lock`
- **Enterprise & Audit** — compliance gates, provenance verification, and benchmarks
- **Rust Crate Source** — browse or download the `sage-rust` crate archive
