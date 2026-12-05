import React, { useMemo, useState } from 'react';
import { Check, Copy, Play, Search, Terminal } from 'lucide-react';
import { MotionConfig, motion } from 'motion/react';

interface DocsViewProps {
  onTryCommand: (command: string) => void;
}

type InstallPlatform = 'unix' | 'windows' | 'homebrew' | 'source';
type CommandCategory = 'all' | 'packages' | 'quality' | 'monorepo' | 'security';

interface CommandRefItem {
  command: string;
  category: Exclude<CommandCategory, 'all'>;
  summary: string;
  tryable?: boolean;
}

const INSTALL_OPTIONS: Record<
  InstallPlatform,
  {
    label: string;
    requirement: string;
    snippet: string;
    verify: string;
    note: string;
  }
> = {
  unix: {
    label: 'macOS / Linux',
    requirement: 'curl + sh (macOS x64/ARM64, Linux x64/ARM64)',
    snippet: 'curl -fsSL https://raw.githubusercontent.com/musonzahw/sage/main/scripts/install.sh | sh',
    verify: 'export PATH="$HOME/.sage/bin:$PATH" && sage --version',
    note: 'Downloads the prebuilt release archive, verifies SHA256SUMS.txt, and installs to ~/.sage/bin/sage.',
  },
  windows: {
    label: 'Windows (PowerShell)',
    requirement: 'Windows 10/11 PowerShell 5.1+ or pwsh',
    snippet: 'irm https://raw.githubusercontent.com/musonzahw/sage/main/scripts/install.ps1 | iex',
    verify: 'sage --version',
    note: 'Installs sage.exe into %USERPROFILE%\\.sage\\bin, verifies SHA-256, and adds it to your user PATH.',
  },
  homebrew: {
    label: 'Homebrew',
    requirement: 'macOS or Linuxbrew',
    snippet: 'brew install musonzahw/tap/sage',
    verify: 'sage --version',
    note: 'Installs the release binary via Formula/sage.rb along with shell completions.',
  },
  source: {
    label: 'From Source (Cargo)',
    requirement: 'Rust 1.75+ & Cargo',
    snippet: 'git clone https://github.com/musonzahw/sage.git\ncd sage/backend/sage-rust\ncargo install --path .',
    verify: 'sage --version',
    note: 'Compiles the native sage binary directly from backend/sage-rust/ and places it in ~/.cargo/bin.',
  },
};

const SOURCE_BUILD_STEPS: Array<{
  step: string;
  title: string;
  description: string;
  command: string;
  altCommand?: string;
  verify: string;
  warning?: { title: string; fix: string; fixCommand: string };
}> = [
  {
    step: '01',
    title: 'Install the Rust toolchain',
    description:
      'Download rustup-init.exe from win.rustup.rs (or https://rustup.rs) and run it. Use Command Prompt, not PowerShell 5 — older PowerShell lacks && and aliases curl differently. Then open a new terminal so %USERPROFILE%\\.cargo\\bin is on PATH.',
    command: 'rustup-init.exe -y --default-toolchain stable --profile minimal',
    verify: 'cargo --version',
  },
  {
    step: '02',
    title: 'Satisfy the linker requirement',
    description:
      'The default MSVC toolchain needs link.exe from Visual Studio Build Tools (~2 GB, "Desktop development with C++"). The lighter alternative (~150 MB) is the GNU toolchain, which bundles its own MinGW linker — install it with the two commands below.',
    command: 'rustup toolchain install stable-x86_64-pc-windows-gnu --profile minimal\nrustup default stable-x86_64-pc-windows-gnu',
    verify: 'rustc --version',
    warning: {
      title: '⚠️ GNU toolchain — dlltool issue on Windows',
      fix: 'The bundled dlltool.exe inside the Rust GNU toolchain may fail with "CreateProcess" or "dlltool could not create import library" errors. This happens because the bundled binary needs MinGW runtime DLLs that are not present on a bare Windows install. Fix: install the full MinGW-w64 toolchain from Chocolatey (~100 MB). Open a new terminal afterwards so C:\\ProgramData\\mingw64\\mingw64\\bin is on PATH, then retry the build.',
      fixCommand: 'choco install mingw -y',
    },
  },
  {
    step: '03',
    title: 'Compile the sage binary',
    description:
      'Clone the repo (or use your local checkout) and run the install script with -FromSource, or build directly with Cargo. The first build downloads all crates from crates.io — needs internet.',
    command: 'powershell -ExecutionPolicy Bypass -File scripts\\install.ps1 -FromSource',
    altCommand: 'cd backend/sage-rust && cargo build --release',
    verify: 'backend\\sage-rust\\target\\release\\sage.exe --version',
  },
  {
    step: '04',
    title: 'Install and verify',
    description:
      'The script copies sage.exe to %USERPROFILE%\\.sage\\bin and adds it to your user PATH. If you built manually, copy the binary there yourself, then open a new terminal and verify.',
    command: 'copy backend\\sage-rust\\target\\release\\sage.exe "%USERPROFILE%\\.sage\\bin\\sage.exe"',
    verify: 'sage --version',
  },
];

const QUICKSTART_STEPS = [
  {
    step: '01',
    title: 'Initialize a project manifest',
    description:
      'Creates package.json with MIT license and default test, lint, and format scripts.',
    command: 'sage init --name my-app',
  },
  {
    step: '02',
    title: 'Add and link dependencies',
    description:
      'Resolves SemVer ranges concurrently, caches tarballs in ~/.sage/store/v1, and writes sage.lock.',
    command: 'sage add express zod',
  },
  {
    step: '03',
    title: 'Lint and format code',
    description:
      'Runs the built-in zero-config linter and Prettier-compatible formatter across JS, TS, JSON, CSS, and Markdown.',
    command: 'sage lint --fix && sage fmt',
    tryCommand: 'sage lint',
  },
  {
    step: '04',
    title: 'Run tests & supply-chain gate',
    description:
      'Executes TypeScript/JS tests via sage:test / bun:test and verifies lockfile parity, licenses, and advisories.',
    command: 'sage test && sage gate',
    tryCommand: 'sage test',
  },
];

const COMMAND_REFERENCE: CommandRefItem[] = [
  {
    command: 'sage init [--name <name>] [--workspace]',
    category: 'packages',
    summary: 'Create package.json (with default test/lint/format scripts) and optional sage-workspace.yaml.',
    tryable: false,
  },
  {
    command: 'sage add | sage a [-D|-g] [--filter <ws>] <pkg...>',
    category: 'packages',
    summary: 'Install npm, github:, file:, link:, or workspace:* packages and update sage.lock (also supports `sage i <pkg>`).',
    tryable: false,
  },
  {
    command: 'sage remove | sage rm | un [-g] <pkg...>',
    category: 'packages',
    summary: 'Remove packages from manifest, lockfile, and node_modules.',
    tryable: false,
  },
  {
    command: 'sage install | sage i',
    category: 'packages',
    summary: 'Resolve and hardlink/reflink all dependencies from manifest or existing lockfile.',
    tryable: true,
  },
  {
    command: 'sage update | sage up [pkg...] [--latest] [-i]',
    category: 'packages',
    summary: 'Upgrade dependencies within SemVer ranges or interactively.',
    tryable: false,
  },
  {
    command: 'sage lint [paths...] [--fix] [--max-warnings <n>]',
    category: 'quality',
    summary: 'Zero-config JS/TS/JSON linter checking syntax, no-var, no-debugger, eqeqeq, no-eval, and trailing spaces.',
    tryable: true,
  },
  {
    command: 'sage fmt [paths...] [--check]',
    category: 'quality',
    summary: 'Prettier-compatible formatter (aliases: format, prettier) honoring .prettierrc and package.json#prettier.',
    tryable: true,
  },
  {
    command: 'sage test | sage t [filter] [--bail]',
    category: 'quality',
    summary: 'Built-in TypeScript/JavaScript test runner compatible with sage:test, bun:test, and Jest/Vitest matchers.',
    tryable: true,
  },
  {
    command: 'sage run <file.ts|tsx> | sage <file.ts>',
    category: 'quality',
    summary: 'Execute TypeScript and ESM/CJS files directly without ts-node or tsx using built-in zero-config transpilation.',
    tryable: false,
  },
  {
    command: 'sage build | bundle [entry] [--outdir dist] [--sourcemap]',
    category: 'monorepo',
    summary: 'Bundle production JS/TS/CSS assets with tree-shaking, minification, ESM/CJS output, and sourcemaps.',
    tryable: true,
  },
  {
    command: 'sage create monorepo <name>',
    category: 'monorepo',
    summary: 'Scaffold a complete monorepo with sage-workspace.yaml, apps/web, packages/ui, packages/shared, and tsconfig.base.json.',
    tryable: false,
  },
  {
    command: 'sage create next-app@latest <name>',
    category: 'monorepo',
    summary: 'Scaffold a new Next.js project using create-next-app. Runs the official scaffolder via dlx.',
    tryable: false,
  },
  {
    command: 'sage create vite@latest <name> -- --template react',
    category: 'monorepo',
    summary: 'Scaffold a Vite project with any template (react, react-ts, vue, svelte, solid, lit, vanilla). Extra args after -- are forwarded to create-vite.',
    tryable: false,
  },
  {
    command: 'sage create nuxt@latest <name>',
    category: 'monorepo',
    summary: 'Scaffold a new Nuxt 3 application using the official Nuxt scaffolder.',
    tryable: false,
  },
  {
    command: 'sage create vue@latest <name>',
    category: 'monorepo',
    summary: 'Scaffold a new Vue 3 project using create-vue with TypeScript, Router, and Pinia options.',
    tryable: false,
  },
  {
    command: 'sage create @angular/cli@latest <name>',
    category: 'monorepo',
    summary: 'Scaffold a new Angular workspace using the Angular CLI. Scoped packages (starting with @) are used as-is.',
    tryable: false,
  },
  {
    command: 'sage dev [--port <n>] | sage ps | sage stop <id|port>',
    category: 'monorepo',
    summary: 'Launch and manage background dev servers (e.g. ports 5173, 5000, 4173) with live stdout/stderr log streaming.',
    tryable: true,
  },
  {
    command: 'sage run | sage r <script> [args...]',
    category: 'monorepo',
    summary: 'Run package.json scripts with automatic pre/post hooks and local node_modules/.bin lookup.',
    tryable: false,
  },
  {
    command: 'sage run -r [--parallel] [--cache] [--remote-cache] [--since <ref>] <script>',
    category: 'monorepo',
    summary: 'Topological & Git-affected workspace task runner with local and CI-shared remote artifact caching.',
    tryable: false,
  },
  {
    command: 'sage cache status | clean',
    category: 'monorepo',
    summary: 'Inspect or purge shared .sage/task-cache artifacts and remote CI build cache entries.',
    tryable: true,
  },
  {
    command: 'sage dlx | sage x <pkg[@version]> [args...]',
    category: 'monorepo',
    summary: 'Execute a local node_modules/.bin binary (sage x) or an ephemeral npm package without installing it (sage dlx). Resolves dist-tags like @latest automatically.',
    tryable: false,
  },
  {
    command: 'sage workspace init | add <path> [--app|--lib] | list | graph',
    category: 'monorepo',
    summary: 'Manage sage-workspace.yaml, scaffold new apps or libraries into the monorepo, and inspect workspace dependency edges.',
    tryable: true,
  },
  {
    command: 'sage registry serve [--port 4873] | status | stop',
    category: 'security',
    summary: 'Serve cached packages and npm-compatible packuments directly from ~/.sage/store/v1 for air-gapped environments.',
    tryable: true,
  },
  {
    command: 'sage gate',
    category: 'security',
    summary: 'Run the 6-check supply-chain compliance gate (parity, scripts, peers, licenses, provenance, advisories).',
    tryable: true,
  },
  {
    command: 'sage audit',
    category: 'security',
    summary: 'Audit dependency graph against npm security advisories (supports --fix overrides).',
    tryable: true,
  },
  {
    command: 'sage verify-provenance',
    category: 'security',
    summary: 'Verify Sigstore SLSA Rekor attestations and npm ECDSA registry signatures.',
    tryable: true,
  },
  {
    command: 'sage bench --compare',
    category: 'security',
    summary: 'Run E2E compatibility scenarios and cold/warm install benchmarks.',
    tryable: true,
  },
];

const WORKBENCH_LOCAL_SNIPPET = `git clone https://github.com/musonzahw/sage.git
cd sage
npm install
npm run dev
# Open http://localhost:3000`;

const CI_ACTION_SNIPPET = `name: Sage Supply-Chain Gate
on: [push, pull_request]

jobs:
  sage-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: musonzahw/sage@v0.1.0
        with:
          lockfile-mode: auto
          fail-on: high
          deny-licenses: GPL-2.0,GPL-3.0,AGPL-3.0`;

function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Ignore clipboard failures
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
    >
      {copied ? (
        <>
          <Check className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" />
          <span className="text-emerald-700 dark:text-emerald-400">Copied</span>
        </>
      ) : (
        <>
          <Copy className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}

export function DocsView({ onTryCommand }: DocsViewProps) {
  const [platform, setPlatform] = useState<InstallPlatform>('unix');
  const [category, setCategory] = useState<CommandCategory>('all');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const PAGE_SIZE = 8;

  const activeInstall = INSTALL_OPTIONS[platform];

  const filteredCommands = useMemo(() => {
    setPage(1);
    const q = search.trim().toLowerCase();
    return COMMAND_REFERENCE.filter((item) => {
      if (category !== 'all' && item.category !== category) return false;
      if (!q) return true;
      return (
        item.command.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q)
      );
    });
  }, [category, search]);

  const totalPages = Math.ceil(filteredCommands.length / PAGE_SIZE);
  const pagedCommands = filteredCommands.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);
  const revealProps = {
    initial: { opacity: 0, y: 18 },
    whileInView: { opacity: 1, y: 0 },
    viewport: { once: true, amount: 0.12 },
    transition: { duration: 0.45, ease: 'easeOut' as const },
  };

  return (
    <MotionConfig reducedMotion="user">
      <div className="space-y-8">
      {/* Header / Overview */}
      <motion.section {...revealProps} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
        <div className="flex flex-wrap items-start justify-between gap-6">
          <div className="max-w-2xl space-y-2">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              <span>Sage v0.1.0</span>
              <span aria-hidden="true">·</span>
              <span>Rust CLI + Web Workbench</span>
              <span aria-hidden="true">·</span>
              <span>MIT License</span>
            </div>
            <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white text-balance">
              Install and run Sage Package Manager
            </h1>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              Install the native Rust CLI binary globally for your OS, bootstrap projects with zero-config linting, Prettier formatting, and tests, or launch this interactive web workbench locally.
            </p>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onTryCommand('help')}
              className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-800 transition-colors whitespace-nowrap shrink-0"
            >
              <Terminal className="h-3.5 w-3.5" />
              Open CLI Workbench
            </button>
          </div>
        </div>
      </motion.section>

      {/* Section 1: Install CLI */}
      <motion.section {...revealProps} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              01. Install the Sage CLI
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Choose your operating system or package source.
            </p>
          </div>

          <div
            role="tablist"
            aria-label="Installation platform"
            className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-800 p-1"
          >
            {(Object.keys(INSTALL_OPTIONS) as InstallPlatform[]).map((key) => {
              const active = platform === key;
              return (
                <button
                  key={key}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setPlatform(key)}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                      : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  {INSTALL_OPTIONS[key].label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600 dark:text-slate-300">
            <span>
              <strong className="font-medium text-slate-800 dark:text-slate-100">Requirements:</strong>{' '}
              {activeInstall.requirement}
            </span>
            <CopyButton text={activeInstall.snippet} label="Copy install command" />
          </div>

          <pre className="overflow-x-auto rounded-md bg-slate-900 dark:bg-slate-950 px-4 py-3.5 text-xs leading-relaxed text-slate-100 font-mono">
            <code>{activeInstall.snippet}</code>
          </pre>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-1">
            <div className="space-y-1.5">
              <div className="text-xs font-medium text-slate-700 dark:text-slate-200">
                Verify installation
              </div>
              <div className="flex items-center justify-between gap-2 rounded-md bg-slate-50 dark:bg-slate-800 px-3 py-2 border border-slate-200 dark:border-slate-700">
                <code className="text-xs font-mono text-slate-800 dark:text-slate-100 truncate">
                  {activeInstall.verify}
                </code>
                <CopyButton text={activeInstall.verify} />
              </div>
            </div>
            <div className="space-y-1.5">
              <div className="text-xs font-medium text-slate-700 dark:text-slate-200">
                What this does
              </div>
              <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                {activeInstall.note}
              </p>
            </div>
          </div>
        </div>
      </motion.section>

      {/* Section 2: Build from Source (Installation Steps) */}
      <motion.section {...revealProps} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              02. Installation Steps: Build from Source (Windows)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              When no prebuilt release is available (or you want a debug build), follow these steps to install Rust and compile the sage CLI yourself. Mirrors the repo&rsquo;s SETUP.md guide.
            </p>
          </div>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {SOURCE_BUILD_STEPS.map((item) => (
            <div
              key={item.step}
              className="px-6 py-4 space-y-3"
            >
              <div className="flex items-start gap-2.5">
                <span className="font-mono text-xs font-semibold text-emerald-700 dark:text-emerald-400 tabular-nums mt-0.5">
                  {item.step}
                </span>
                <div className="space-y-1 min-w-0 flex-1">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                    {item.title}
                  </h3>
                  <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                    {item.description}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 pl-7">
                <pre className="flex-1 min-w-64 overflow-x-auto rounded-md bg-slate-900 dark:bg-slate-950 px-3.5 py-2.5 text-xs leading-relaxed text-slate-100 font-mono">
                  <code>{item.command}</code>
                </pre>
                <div className="flex flex-col gap-1.5 shrink-0">
                  <CopyButton text={item.command} label="Copy" />
                  <button
                    type="button"
                    onClick={() => onTryCommand(item.verify)}
                    className="inline-flex items-center gap-1 rounded-md bg-emerald-50 dark:bg-emerald-950/60 px-2.5 py-1.5 text-xs font-medium text-emerald-800 dark:text-emerald-300 hover:bg-emerald-100 dark:hover:bg-emerald-900/60 transition-colors whitespace-nowrap shrink-0"
                  >
                    <Play className="h-3 w-3" />
                    Verify
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3 pl-7 text-xs">
                <span className="text-slate-500 dark:text-slate-400">Verify:</span>
                <code className="rounded-md bg-slate-50 dark:bg-slate-800 px-2.5 py-1 font-mono text-slate-800 dark:text-slate-100">
                  {item.verify}
                </code>
                {'altCommand' in item && item.altCommand && (
                  <span className="text-slate-500 dark:text-slate-400">
                    or <code className="rounded-md bg-slate-50 dark:bg-slate-800 px-2.5 py-1 font-mono text-slate-800 dark:text-slate-100">{item.altCommand}</code>
                  </span>
                )}
              </div>

              {'warning' in item && item.warning && (
                <div className="ml-7 mt-2 rounded-md border border-amber-300 dark:border-amber-700 bg-amber-50 dark:bg-amber-950/40 px-4 py-3 space-y-2">
                  <p className="text-xs font-semibold text-amber-800 dark:text-amber-300">{item.warning.title}</p>
                  <p className="text-xs leading-relaxed text-amber-700 dark:text-amber-400">{item.warning.fix}</p>
                  <div className="flex items-center gap-2">
                    <code className="rounded-md bg-amber-100 dark:bg-amber-900/50 px-3 py-1.5 text-xs font-mono text-amber-900 dark:text-amber-200">
                      {item.warning.fixCommand}
                    </code>
                    <CopyButton text={item.warning.fixCommand} label="Copy fix" />
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>

        <div className="border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/50 px-6 py-3">
          <p className="text-xs text-slate-600 dark:text-slate-300">
            <strong className="font-medium text-slate-800 dark:text-slate-100">Maintainers:</strong>{' '}
            to publish prebuilt binaries (which makes the one-liner install in section 01 work), push a{' '}
            <code className="rounded bg-slate-100 dark:bg-slate-700 px-1.5 py-0.5 font-mono">v*</code> tag (e.g.{' '}
            <code className="rounded bg-slate-100 dark:bg-slate-700 px-1.5 py-0.5 font-mono">git tag v1.0.0 &amp;&amp; git push origin v1.0.0</code>).
            The release workflow runs the full test suite on Linux, macOS, and Windows, then publishes platform archives with SHA256SUMS.txt.
          </p>
        </div>
      </motion.section>

      {/* Section 3: Quickstart Workflow */}
      <motion.section {...revealProps} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            03. Quickstart: Run Sage in a project
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Initialize, install packages, lint/format with zero config, and run tests or compliance checks.
          </p>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {QUICKSTART_STEPS.map((item) => (
            <div
              key={item.step}
              className="px-6 py-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4"
            >
              <div className="space-y-1 max-w-xl">
                <div className="flex items-center gap-2.5">
                  <span className="font-mono text-xs font-semibold text-emerald-700 dark:text-emerald-400 tabular-nums">
                    {item.step}
                  </span>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                    {item.title}
                  </h3>
                </div>
                <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                  {item.description}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <code className="rounded-md bg-slate-900 dark:bg-slate-950 px-3 py-2 text-xs font-mono text-slate-100">
                  {item.command}
                </code>
                <CopyButton text={item.command} />
                <button
                  type="button"
                  onClick={() => onTryCommand(item.tryCommand ?? item.command)}
                  className="inline-flex items-center gap-1 rounded-md bg-emerald-50 dark:bg-emerald-950/60 px-3 py-1.5 text-xs font-medium text-emerald-800 dark:text-emerald-300 hover:bg-emerald-100 dark:hover:bg-emerald-900/60 transition-colors whitespace-nowrap shrink-0"
                >
                  <Play className="h-3 w-3" />
                  Try
                </button>
              </div>
            </div>
          ))}
        </div>
      </motion.section>

      {/* Section 3: Run Local Workbench + GitHub Action */}
      <motion.section {...revealProps} className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 flex flex-col justify-between space-y-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-3">
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                04. Run the Interactive Web Workbench
              </h2>
              <CopyButton text={WORKBENCH_LOCAL_SNIPPET} />
            </div>
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
              Start the Express API server and React UI locally on port 3000 to inspect dependency graphs, convert lockfiles, and run tests or lint checks in the browser. Requires Node.js 20+.
            </p>
          </div>

          <pre className="overflow-x-auto rounded-md bg-slate-900 dark:bg-slate-950 px-4 py-3.5 text-xs leading-relaxed text-slate-100 font-mono">
            <code>{WORKBENCH_LOCAL_SNIPPET}</code>
          </pre>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 flex flex-col justify-between space-y-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-3">
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                05. Run Sage Gate in GitHub Actions
              </h2>
              <CopyButton text={CI_ACTION_SNIPPET} />
            </div>
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
              Enforce frozen lockfile parity, license rules, install-script allowlists, and Sigstore/ECDSA provenance checks on any npm, pnpm, yarn, bun, or sage repository.
            </p>
          </div>

          <pre className="overflow-x-auto rounded-md bg-slate-900 dark:bg-slate-950 px-4 py-3.5 text-xs leading-relaxed text-slate-100 font-mono">
            <code>{CI_ACTION_SNIPPET}</code>
          </pre>
        </div>
      </motion.section>

      {/* Section 4: Filterable Command Reference */}
      <motion.section {...revealProps} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              06. CLI Command Reference
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
              Showing {(page - 1) * PAGE_SIZE + 1}–{Math.min(page * PAGE_SIZE, filteredCommands.length)} of {filteredCommands.length} commands
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter commands..."
                aria-label="Filter CLI commands"
                className="w-48 sm:w-56 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 pl-8 pr-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-emerald-600"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-800 p-1">
              {(
                [
                  ['all', 'All'],
                  ['packages', 'Packages'],
                  ['quality', 'Lint & Test'],
                  ['monorepo', 'Monorepo'],
                  ['security', 'Security & CI'],
                ] as Array<[CommandCategory, string]>
              ).map(([id, label]) => {
                const active = category === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setCategory(id)}
                    className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                      active
                        ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                        : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                    }`}
                  >
                    {label}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {filteredCommands.length === 0 ? (
          <div className="p-8 text-center space-y-2">
            <p className="text-sm font-medium text-slate-700 dark:text-slate-200">
              No commands match &ldquo;{search}&rdquo;.
            </p>
            <button
              type="button"
              onClick={() => {
                setSearch('');
                setCategory('all');
              }}
              className="inline-flex items-center rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700"
            >
              Reset filters
            </button>
          </div>
        ) : (
          <div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/50 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-6">Command</th>
                  <th className="py-2.5 px-4">Purpose</th>
                  <th className="py-2.5 px-6 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {pagedCommands.map((item) => (
                  <tr
                    key={item.command}
                    className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="py-3 px-6 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {item.command}
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300">
                      {item.summary}
                    </td>
                    <td className="py-3 px-6 text-right">
                      <div className="inline-flex items-center gap-2">
                        <CopyButton text={item.command} />
                        {item.tryable && (
                          <button
                            type="button"
                            onClick={() => onTryCommand(item.command)}
                            className="inline-flex items-center gap-1 rounded-md bg-emerald-50 dark:bg-emerald-950/60 px-2.5 py-1.5 text-xs font-medium text-emerald-800 dark:text-emerald-300 hover:bg-emerald-100 dark:hover:bg-emerald-900/60 transition-colors whitespace-nowrap shrink-0"
                          >
                            <Play className="h-3 w-3" />
                            Run
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {totalPages > 1 && (
            <div className="border-t border-slate-200 dark:border-slate-800 px-6 py-3 flex items-center justify-between gap-4">
              <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                Page {page} of {totalPages}
              </span>
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => setPage(1)}
                  disabled={page === 1}
                  className="rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 disabled:opacity-40 hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors"
                >
                  «
                </button>
                <button
                  type="button"
                  onClick={() => setPage(p => Math.max(1, p - 1))}
                  disabled={page === 1}
                  className="rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 disabled:opacity-40 hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors"
                >
                  ‹ Prev
                </button>
                {Array.from({ length: totalPages }, (_, i) => i + 1).map(n => (
                  <button
                    key={n}
                    type="button"
                    onClick={() => setPage(n)}
                    className={`rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                      n === page
                        ? 'border-emerald-600 bg-emerald-600 text-white'
                        : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700'
                    }`}
                  >
                    {n}
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => setPage(p => Math.min(totalPages, p + 1))}
                  disabled={page === totalPages}
                  className="rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 disabled:opacity-40 hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors"
                >
                  Next ›
                </button>
                <button
                  type="button"
                  onClick={() => setPage(totalPages)}
                  disabled={page === totalPages}
                  className="rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 disabled:opacity-40 hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors"
                >
                  »
                </button>
              </div>
            </div>
          )}
        </div>
        )}
      </motion.section>
      </div>
    </MotionConfig>
  );
}
