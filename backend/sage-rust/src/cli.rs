use clap::{Parser, Subcommand};
use clap_complete::Shell;

#[derive(Parser, Debug)]
#[command(
    name = "sage",
    version,
    about = "A fast, content-addressable JavaScript package manager written in Rust\nAuthored by Witness Musonza the CreativeSage",
    after_help = "Popular shortcuts:\n  sage i [pkg...]          Install dependencies or add packages (alias for install / add)\n  sage rm <pkg...>         Remove packages (alias for remove)\n  sage up [pkg...]         Update packages (alias for update)\n  sage <file.ts> [args]    Execute a TypeScript or JavaScript file directly without tsx/ts-node\n  sage build [entry]       Bundle JS/TS/CSS assets with minification & sourcemaps\n  sage create monorepo <n> Scaffold a full multi-package monorepo with sage-workspace.yaml\n  sage dev [--port <n>]    Run package.json \"dev\" script directly (also works for start, preview, or any script)\n  sage t [filter]          Run tests (alias for test)\n  sage r <script> [args]   Run a package.json script (alias for run)\n  sage registry serve      Serve ~/.sage/store/v1 as an offline npm registry mirror\n  sage x <cmd> [args...]   Execute binary with node_modules/.bin in PATH (alias for exec)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Initialize a new package.json in the current directory
    Init {
        /// Optional package name
        #[arg(long)]
        name: Option<String>,
        /// Also scaffold sage-workspace.yaml for monorepo workspaces
        #[arg(short = 'w', long)]
        workspace: bool,
        /// Accept defaults without prompting
        #[arg(short, long)]
        yes: bool,
    },
    /// Scaffold a project: `sage create monorepo <name>` or `sage create next-app@latest my-app`
    /// For framework scaffolding, runs `create-<kind>` via dlx (e.g. create-next-app, create-vite, @nuxt/cli, @angular/cli, create-vue)
    Create {
        /// Template kind or package (e.g., monorepo, next-app@latest, vite@latest, nuxt@latest, vue@latest)
        kind: String,
        /// Optional target directory / project name
        name: Option<String>,
        /// Extra args passed to the scaffolder after `--`
        #[arg(last = true)]
        extra: Vec<String>,
    },
    /// Bundle TypeScript, JavaScript, and CSS entrypoints for production
    #[command(alias = "bundle")]
    Build {
        /// Optional entry file path (auto-detects src/index.ts, src/main.ts, etc.)
        entry: Option<String>,
        /// Output directory for bundled artifacts
        #[arg(long, default_value = "dist")]
        outdir: String,
        /// Disable JS/CSS minification
        #[arg(long)]
        no_minify: bool,
        /// Emit .map sourcemaps alongside output bundles
        #[arg(long)]
        sourcemap: bool,
        /// Output module format (esm|cjs)
        #[arg(long, default_value = "esm")]
        format: String,
    },
    /// Manage sage-workspace.yaml monorepo and policy configuration
    Workspace {
        #[command(subcommand)]
        command: WorkspaceCommands,
    },
    /// Add one or more packages to package.json and install them
    #[command(alias = "a")]
    Add {
        /// Package specs (e.g., express, zod@^3.23.0, or github:user/repo#v1.0.0)
        #[arg(required = true)]
        packages: Vec<String>,
        /// Save to devDependencies
        #[arg(short = 'D', long = "save-dev")]
        dev: bool,
        /// Install globally into ~/.sage/global and link binaries to ~/.sage/bin
        #[arg(short = 'g', long)]
        global: bool,
        /// Target specific monorepo workspace(s) by name or substring
        #[arg(long)]
        filter: Option<String>,
    },
    /// Remove one or more packages from package.json and update node_modules
    #[command(aliases = ["rm", "uninstall", "un"])]
    Remove {
        /// Package names to remove
        #[arg(required = true)]
        packages: Vec<String>,
        /// Remove from global ~/.sage/global packages
        #[arg(short = 'g', long)]
        global: bool,
        /// Target specific monorepo workspace(s) by name or substring
        #[arg(long)]
        filter: Option<String>,
    },
    /// Update dependencies to latest matching SemVer versions (or --latest / -i interactive)
    #[command(aliases = ["up", "upgrade"])]
    Update {
        /// Optional package names to update (defaults to all)
        packages: Vec<String>,
        /// Upgrade package.json ranges to registry latest dist-tag
        #[arg(long)]
        latest: bool,
        /// Interactively choose packages to upgrade
        #[arg(short = 'i', long)]
        interactive: bool,
    },
    /// Execute a binary or command with node_modules/.bin and ~/.sage/bin in PATH
    #[command(alias = "x")]
    Exec {
        /// Executable or command name
        command: String,
        /// Arguments passed to the command
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// List installed dependencies in the current project or global store
    #[command(aliases = ["list", "l"])]
    Ls {
        /// List globally installed packages (~/.sage/global)
        #[arg(short = 'g', long)]
        global: bool,
    },
    /// Resolve dependencies, update sage.lock, and link node_modules (also supports `sage i <pkg...>`)
    #[command(alias = "i")]
    Install {
        /// Optional package specs to add and install (e.g., `sage i express zod`)
        packages: Vec<String>,
        /// Save added packages to devDependencies
        #[arg(short = 'D', long = "save-dev")]
        dev: bool,
        /// Install added packages globally into ~/.sage/global
        #[arg(short = 'g', long)]
        global: bool,
        /// Target specific monorepo workspace(s) when adding packages
        #[arg(long)]
        filter: Option<String>,
        /// Fail if sage.lock is missing or out of sync
        #[arg(long)]
        frozen_lockfile: bool,
        /// Resolve strictly from ~/.sage/store/v1 without network access
        #[arg(long)]
        offline: bool,
        /// Skip devDependencies for production installs
        #[arg(long)]
        prod: bool,
        /// Hoist all transitive packages into root node_modules for legacy tool compatibility
        #[arg(long)]
        shamefully_hoist: bool,
        /// Lockfile format to load/respect (auto, sage, pnpm, npm, yarn, bun)
        #[arg(long, default_value = "auto")]
        lockfile: String,
        /// Bypass incremental lockfile reuse and re-resolve all packages from registry
        #[arg(long)]
        refresh: bool,
    },
    /// Print the resolved dependency tree
    Tree,
    /// Show why a package is installed in the dependency graph
    Why {
        /// Package name to inspect
        package: String,
    },
    /// Manage the global content-addressable store (~/.sage/store/v1)
    Store {
        #[command(subcommand)]
        command: StoreCommands,
    },
    /// Run built-in TypeScript and JavaScript tests (Bun/Jest-compatible)
    #[command(alias = "t")]
    Test {
        /// Optional substring filter for test file names or test titles
        filter: Option<String>,
        /// Stop immediately after the first failing test
        #[arg(long)]
        bail: bool,
        /// Per-test timeout in milliseconds
        #[arg(long, default_value_t = 5000)]
        timeout: u64,
        /// Print console output captured during tests
        #[arg(short, long)]
        verbose: bool,
    },
    /// Check locked packages against npm security advisories
    Audit {
        /// Automatically add patched overrides to package.json
        #[arg(long)]
        fix: bool,
    },
    /// Show outdated direct dependencies compared to registry latest dist-tags
    Outdated,
    /// Execute a script defined in package.json or run a .ts/.tsx/.js file directly
    #[command(alias = "r")]
    Run {
        /// Script name from package.json or entry file path (e.g. src/index.ts)
        script: String,
        /// Run across all workspace packages in topological order
        #[arg(short = 'r', long)]
        recursive: bool,
        /// Filter workspace packages by name or glob
        #[arg(long)]
        filter: Option<String>,
        /// Only run workspaces changed since Git ref (plus reverse dependents)
        #[arg(long)]
        since: Option<String>,
        /// Run independent workspaces concurrently within each topological wave
        #[arg(long)]
        parallel: bool,
        /// Cache workspace task outputs by content hash under .sage/task-cache
        #[arg(long)]
        cache: bool,
        /// Share hashed build and test outputs across CI & teammates (SAGE_REMOTE_CACHE_URL / shared store)
        #[arg(long)]
        remote_cache: bool,
        /// Extra arguments passed to the script (e.g. `sage run dev -- --port 3000`)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Inspect or clean local & shared CI remote task caches (.sage/task-cache)
    Cache {
        #[command(subcommand)]
        command: CacheCommands,
    },
    /// Serve cached packages from ~/.sage/store/v1 as an offline npm registry mirror
    Registry {
        #[command(subcommand)]
        command: RegistryCommands,
    },
    /// Run an npm package binary temporarily without adding it to package.json
    Dlx {
        /// Package spec (e.g., cowsay or semver@7.6.3)
        spec: String,
        /// Arguments forwarded to the binary
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Pack the current package into a deterministic .tgz tarball
    Pack,
    /// Publish the package tarball (or all workspaces with -r) to the configured npm registry
    Publish {
        /// Distribution tag (default: latest)
        #[arg(long, default_value = "latest")]
        tag: String,
        /// Validate and pack without uploading
        #[arg(long)]
        dry_run: bool,
        /// Coordinated topological release across all monorepo workspaces
        #[arg(short = 'r', long)]
        recursive: bool,
        /// SemVer bump for recursive monorepo releases (patch|minor|major)
        #[arg(long, default_value = "patch")]
        bump: String,
        /// Two-factor authentication one-time password (OTP)
        #[arg(long)]
        otp: Option<String>,
    },
    /// Authenticate with an npm registry and save _authToken to ~/.npmrc
    Login {
        /// Target registry URL (defaults to .npmrc registry)
        #[arg(long)]
        registry: Option<String>,
        /// Save an existing npm auth token directly
        #[arg(long)]
        token: Option<String>,
        /// Registry username for password login
        #[arg(long)]
        username: Option<String>,
        /// Two-factor authentication one-time password
        #[arg(long)]
        otp: Option<String>,
    },
    /// Display the authenticated username for the configured npm registry
    Whoami {
        /// Target registry URL (defaults to .npmrc registry)
        #[arg(long)]
        registry: Option<String>,
    },
    /// Review and approve packages allowed to run preinstall/install/postinstall scripts
    ApproveBuilds {
        /// Approve all packages currently declaring install scripts
        #[arg(long)]
        all: bool,
        /// Specific package names to trust
        packages: Vec<String>,
    },
    /// Import package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lock into sage.lock
    Import {
        /// Path to external lockfile
        file: String,
    },
    /// Extract an editable copy of a dependency into .sage/patches-work for patching
    Patch {
        /// Package key (e.g., chalk@5.3.0)
        package: String,
    },
    /// Generate a unified diff patch from an edited patch directory and register it
    PatchCommit {
        /// Path returned by `sage patch <pkg@ver>`
        path: String,
    },
    /// Verify Sigstore provenance attestations and npm ECDSA registry signatures
    VerifyProvenance,
    /// Audit peerDependencies across sage.lock for missing or mismatched ranges
    PeerAudit,
    /// Consolidate duplicate SemVer versions in sage.lock
    Dedupe,
    /// Export security and license findings as SARIF 2.1.0 JSON
    Sarif,
    /// Print license breakdown and enforce --deny license gates
    Licenses {
        /// Comma-separated denied licenses (e.g., GPL-3.0,AGPL-3.0)
        #[arg(long)]
        deny: Option<String>,
    },
    /// Generate a CycloneDX 1.5 SBOM file (sage-sbom.cdx.json)
    Sbom,
    /// Strict CI install verifying lockfile has zero drift from package.json
    Ci {
        /// Lockfile format to verify and install from (auto, sage, pnpm, npm, yarn, bun)
        #[arg(long, default_value = "auto")]
        lockfile: String,
    },
    /// Zero-config supply-chain compliance gate (parity, scripts, licenses, ECDSA/Sigstore provenance, advisories)
    #[command(alias = "check")]
    Gate {
        /// Comma-separated denied licenses (e.g., GPL-3.0,AGPL-3.0)
        #[arg(long)]
        deny: Option<String>,
        /// Skip strict lockfile parity check
        #[arg(long)]
        no_frozen: bool,
        /// Skip remote provenance and advisory checks
        #[arg(long)]
        offline: bool,
        /// Allow packages with install/postinstall scripts not listed in trustedDependencies
        #[arg(long)]
        allow_untrusted_scripts: bool,
        /// Minimum advisory severity threshold to fail on (critical, high, moderate, low, none)
        #[arg(long, default_value = "high")]
        fail_on: String,
        /// Write SARIF 2.1.0 report (sage-report.sarif.json)
        #[arg(long)]
        sarif: bool,
        /// Write CycloneDX 1.5 SBOM (sage-sbom.cdx.json)
        #[arg(long)]
        sbom: bool,
        /// Lockfile format to inspect (auto, sage, pnpm, npm, yarn, bun)
        #[arg(long, default_value = "auto")]
        lockfile: String,
    },
    /// Run reproducible E2E compatibility scenarios and cold/warm benchmarks
    #[command(alias = "compat")]
    Bench {
        /// Benchmark available host package managers (npm, pnpm, bun) alongside Sage
        #[arg(long)]
        compare: bool,
        /// Output benchmark results as machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Run built-in default linter across JS/TS/JSON files
    Lint {
        /// Optional files or directories to lint (defaults to current project)
        paths: Vec<String>,
        /// Automatically fix safe lint issues (no-var, no-debugger, trailing whitespace)
        #[arg(long)]
        fix: bool,
        /// Fail if warning count exceeds this threshold
        #[arg(long)]
        max_warnings: Option<usize>,
        /// Output lint report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Format files using Sage's built-in Prettier-compatible formatter
    #[command(alias = "format", alias = "prettier")]
    Fmt {
        /// Optional files or directories to format (defaults to current project)
        paths: Vec<String>,
        /// Check whether files are formatted without writing changes
        #[arg(long)]
        check: bool,
        /// Write formatted output to disk (default)
        #[arg(long)]
        write: bool,
        /// Output formatting report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Generate shell completion scripts (bash, zsh, fish, powershell, elvish)
    Completions {
        /// Target shell
        shell: Shell,
    },
    /// Direct script shortcut (e.g. `sage dev`, `sage start`, `sage build`, `sage dev --port 3000`)
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[derive(Subcommand, Debug)]
pub enum StoreCommands {
    /// Print the global store directory path
    Path,
    /// Show cached package count and disk size
    Status,
    /// Remove all cached packages from the global store
    Prune,
    /// Garbage-collect only unreferenced packages across active Sage projects
    Gc,
}

#[derive(Subcommand, Debug)]
pub enum WorkspaceCommands {
    /// Create sage-workspace.yaml in the current directory
    Init {
        /// Overwrite an existing sage-workspace.yaml
        #[arg(short, long)]
        force: bool,
    },
    /// Print active sage-workspace.yaml configuration (or default template)
    Show,
    /// Scaffold a new sub-package (`apps/*` or `packages/*`) into the monorepo
    Add {
        /// Relative path (e.g. packages/utils or apps/admin)
        path: String,
        /// Optional npm package name override
        #[arg(long)]
        name: Option<String>,
        /// Scaffold as an application template
        #[arg(long)]
        app: bool,
        /// Scaffold as a shared library template
        #[arg(long)]
        lib: bool,
    },
    /// List discovered monorepo workspace packages
    #[command(alias = "ls")]
    List,
    /// Print workspace dependency graph edges
    Graph,
}

#[derive(Subcommand, Debug)]
pub enum CacheCommands {
    /// Show task cache entry count and disk footprint
    Status,
    /// Purge all cached task outputs under .sage/task-cache
    Clean,
}

#[derive(Subcommand, Debug)]
pub enum RegistryCommands {
    /// Start an offline npm-compatible registry server backed by ~/.sage/store/v1
    Serve {
        /// TCP port to listen on
        #[arg(long, default_value_t = 4873)]
        port: u16,
        /// Host address to bind
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
    },
    /// Inspect cached store package availability for offline mirroring
    Status,
}

