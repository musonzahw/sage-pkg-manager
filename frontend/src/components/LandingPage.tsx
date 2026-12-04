import React, { useState } from 'react';
import {
  ArrowRight,
  Check,
  Copy,
  Download,
  Lock,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type { ThemeMode } from '../lib/theme';
import { ThemeToggleButton } from './ThemeToggleButton';
import type { LegalTab } from './LegalView';

interface LandingPageProps {
  theme: ThemeMode;
  onToggleTheme: (event: React.MouseEvent<HTMLButtonElement>) => void;
  onOpenWorkbench: (
    view?: 'cli' | 'tests' | 'graph' | 'manifests' | 'enterprise' | 'rust' | 'docs' | 'legal',
    legalTab?: LegalTab,
  ) => void;
  onRunCommandInWorkbench: (command: string) => void;
}

type ShowcaseTab = 'install' | 'lint' | 'gate';
type InstallMethod = 'unix' | 'windows' | 'homebrew' | 'cargo';

const SHOWCASE_DEMOS: Record<
  ShowcaseTab,
  {
    label: string;
    command: string;
    summary: string;
    lines: string[];
  }
> = {
  install: {
    label: 'Install & Link',
    command: 'sage add express zod',
    summary: '34 packages resolved & linked via CoW/hardlinks in 184ms',
    lines: [
      '$ sage add express zod',
      'sage resolving 34 packages (24x concurrent HTTP/2)...',
      'sage store hit ~/.sage/store/v1 (31 reused, 3 fetched)',
      'sage verified SHA-512 SRI integrity for 34/34 tarballs',
      'sage linked node_modules/.bin and updated sage.lock in 184ms',
    ],
  },
  lint: {
    label: 'Lint & Prettier',
    command: 'sage lint --fix && sage fmt --check',
    summary: 'Zero-config JS/TS/JSON linter and Prettier-compatible formatter',
    lines: [
      '$ sage lint --fix && sage fmt --check',
      'sage lint v0.1.0 (default linter)',
      '  Auto-fixed 3 issue(s) (no-var, no-debugger, trailing-spaces)',
      'Checked 14 file(s) in 4.2ms: 0 error(s), 0 warning(s)',
      'sage fmt v0.1.0 (Prettier-compatible) — 14/14 files formatted',
    ],
  },
  gate: {
    label: 'Supply-Chain Gate',
    command: 'sage gate --sarif --sbom',
    summary: '6 compliance gates + ECDSA/Sigstore provenance + CycloneDX SBOM',
    lines: [
      '$ sage gate --sarif --sbom',
      '[PASS] Lockfile Parity        0 drift across sage.lock',
      '[PASS] Lifecycle Scripts      0 untrusted install scripts',
      '[PASS] SPDX License Policy    0 denied licenses (GPL/AGPL)',
      '[PASS] ECDSA & Sigstore       34/34 SRI + provenance verified',
      'Wrote sage-report.sarif.json and sage-sbom.cdx.json',
    ],
  },
};

const INSTALL_TABS: Record<
  InstallMethod,
  { label: string; cmd: string; detail: string }
> = {
  unix: {
    label: 'macOS / Linux',
    cmd: 'curl -fsSL https://raw.githubusercontent.com/musonzahw/sage/main/scripts/install.sh | sh',
    detail: 'Verifies SHA256SUMS.txt and installs sage to ~/.sage/bin/sage',
  },
  windows: {
    label: 'Windows',
    cmd: 'irm https://raw.githubusercontent.com/musonzahw/sage/main/scripts/install.ps1 | iex',
    detail: 'Installs sage.exe into %USERPROFILE%\\.sage\\bin and updates PATH',
  },
  homebrew: {
    label: 'Homebrew',
    cmd: 'brew install musonzahw/tap/sage',
    detail: 'Installs release binary and shell completions via Formula/sage.rb',
  },
  cargo: {
    label: 'From Source',
    cmd: 'git clone https://github.com/musonzahw/sage.git && cd sage/backend/sage-rust && cargo install --path .',
    detail: 'Builds directly from the sage-pm Rust crate (Rust 1.75+)',
  },
};

export function LandingPage({
  theme,
  onToggleTheme,
  onOpenWorkbench,
  onRunCommandInWorkbench,
}: LandingPageProps) {
  const [showcaseTab, setShowcaseTab] = useState<ShowcaseTab>('install');
  const [installMethod, setInstallMethod] = useState<InstallMethod>('unix');
  const [copiedCmd, setCopiedCmd] = useState(false);

  const activeDemo = SHOWCASE_DEMOS[showcaseTab];
  const activeInstall = INSTALL_TABS[installMethod];

  const handleCopyInstall = async () => {
    try {
      await navigator.clipboard.writeText(activeInstall.cmd);
      setCopiedCmd(true);
      window.setTimeout(() => setCopiedCmd(false), 1600);
    } catch {
      // Ignore clipboard failures
    }
  };

  return (
    <div className="min-h-screen bg-white dark:bg-[#070B16] text-[#0B122C] dark:text-slate-100">
      {/* Top Bar Contract: Brand wordmark — 5 nav links — Theme Toggle + 1 Primary CTA */}
      <header className="sticky top-0 z-30 border-b border-slate-200/80 dark:border-slate-800/80 bg-white/90 dark:bg-[#070B16]/90 backdrop-blur-md">
        <div className="max-w-[1240px] mx-auto px-5 sm:px-8 h-16 flex items-center justify-between gap-8">
          <button
            type="button"
            onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
            className="flex items-center gap-2.5 text-left whitespace-nowrap shrink-0 cursor-pointer"
          >
            <span className="h-8 w-8 rounded-md bg-emerald-700 text-white flex items-center justify-center shrink-0">
              <svg
                viewBox="0 0 24 24"
                className="h-4 w-4"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.2"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M12 2L4 6.5v11L12 22l8-4.5v-11L12 2z" />
                <path d="M12 22V12" />
                <path d="M20 6.5L12 12 4 6.5" />
              </svg>
            </span>
            <span className="font-display text-lg font-bold tracking-tight text-[#0B122C] dark:text-white">
              Sage
            </span>
          </button>

          <nav
            aria-label="Primary navigation"
            className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-600 dark:text-slate-300"
          >
            <a
              href="#capabilities"
              className="hover:text-[#0B122C] dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Capabilities
            </a>
            <a
              href="#metrics"
              className="hover:text-[#0B122C] dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Architecture
            </a>
            <a
              href="#install"
              className="hover:text-[#0B122C] dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Install
            </a>
            <button
              type="button"
              onClick={() => onOpenWorkbench('docs')}
              className="hover:text-[#0B122C] dark:hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Docs
            </button>
            <button
              type="button"
              onClick={() => onOpenWorkbench('enterprise')}
              className="hover:text-[#0B122C] dark:hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Enterprise
            </button>
          </nav>

          <div className="flex items-center gap-3 shrink-0">
            <ThemeToggleButton theme={theme} onToggle={onToggleTheme} showLabel />
            <button
              type="button"
              onClick={() => onOpenWorkbench('cli')}
              className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>Open Workbench</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </header>

      <main>
        {/* Hero Section */}
        <section className="max-w-[1240px] mx-auto px-5 sm:px-8 pt-10 sm:pt-14 pb-16">
          <div className="text-xs font-medium text-emerald-700 dark:text-emerald-400 mb-3 tabular-nums">
            Sage Package Manager · v0.1.0 · Written in Rust
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-end mb-8">
            <div className="lg:col-span-7">
              <h1 className="font-display text-4xl sm:text-5xl lg:text-[3.4rem] font-bold tracking-tight text-[#0B122C] dark:text-white text-balance leading-[1.06]">
                Trusted Dependencies That Drive Modern Teams
              </h1>
            </div>
            <div className="lg:col-span-5 lg:pb-1 space-y-4 lg:text-right">
              <p className="text-sm sm:text-base leading-relaxed text-slate-600 dark:text-slate-300 max-w-md lg:ml-auto">
                Content-addressable storage, built-in linting and Prettier formatting, and cryptographic supply-chain gates in a single binary.
              </p>
              <div className="flex flex-wrap items-center lg:justify-end gap-2.5">
                <button
                  type="button"
                  onClick={() => onOpenWorkbench('cli')}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Terminal className="h-3.5 w-3.5" />
                  <span>Open Workbench</span>
                </button>
                <button
                  type="button"
                  onClick={() => onOpenWorkbench('docs')}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <span>Install Guide</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          </div>

          {/* Full-Width Hero Showcase (restored position, changed to chamfered silhouette) */}
          <div className="sage-hero-chamfer bg-slate-200 dark:bg-slate-800 p-px">
            <div className="sage-hero-chamfer bg-[#0B1020] dark:bg-[#0C1326] text-slate-100 px-7 sm:px-12 py-9 sm:py-12 grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
              {/* Interactive Terminal Preview */}
              <div className="lg:col-span-7 space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-1.5 rounded-md bg-white/5 p-1 border border-white/10">
                    {(Object.keys(SHOWCASE_DEMOS) as ShowcaseTab[]).map((key) => {
                      const active = showcaseTab === key;
                      return (
                        <button
                          key={key}
                          type="button"
                          onClick={() => setShowcaseTab(key)}
                          className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                            active
                              ? 'bg-emerald-700 text-white'
                              : 'text-slate-300 hover:text-white hover:bg-white/5'
                          }`}
                        >
                          {SHOWCASE_DEMOS[key].label}
                        </button>
                      );
                    })}
                  </div>
                  <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                    MIT License · Dec 2026
                  </span>
                </div>

                <div className="rounded-xl border border-white/10 bg-[#060913] p-5 font-mono text-xs sm:text-[13px] leading-relaxed space-y-1.5 min-h-[160px]">
                  {activeDemo.lines.map((line, idx) => (
                    <div
                      key={line}
                      className={
                        idx === 0
                          ? 'text-white font-semibold'
                          : line.includes('[PASS]') || line.includes('0 error')
                            ? 'text-emerald-400'
                            : 'text-slate-300'
                      }
                    >
                      {line}
                    </div>
                  ))}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
                  <p className="text-xs text-slate-300">{activeDemo.summary}</p>
                  <button
                    type="button"
                    onClick={() => onRunCommandInWorkbench(activeDemo.command.split('&&')[0].trim())}
                    className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Terminal className="h-3.5 w-3.5" />
                    <span>Run Live in Workbench</span>
                  </button>
                </div>
              </div>

              {/* Right Brand Visual & Store Topology */}
              <div className="lg:col-span-5 flex flex-col items-center justify-center gap-5 rounded-xl border border-white/10 bg-gradient-to-br from-[#111A36] to-[#080C18] p-6 sm:p-8">
                <img
                  src="/assets/aistudio/image_2b9efe8b.png"
                  alt="Creative Sage wizard emblem"
                  className="h-24 w-24 sm:h-28 sm:w-28 rounded-xl object-cover border border-white/15 bg-black"
                />
                <div className="text-center space-y-0.5">
                  <div className="text-sm font-semibold text-white">Witness Musonza</div>
                  <div className="text-xs text-slate-400">Creative Sage · Lead Author</div>
                </div>
                <div className="w-full space-y-2.5 text-xs pt-1">
                  <div className="flex items-center justify-between border-b border-white/10 pb-2">
                    <span className="text-slate-400">Global Store</span>
                    <span className="font-mono text-slate-100">~/.sage/store/v1</span>
                  </div>
                  <div className="flex items-center justify-between border-b border-white/10 pb-2">
                    <span className="text-slate-400">Linking Strategy</span>
                    <span className="font-mono text-slate-100">CoW Reflink / Hardlink</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">Supported Lockfiles</span>
                    <span className="font-mono text-slate-100 tabular-nums">
                      sage · pnpm · npm · yarn · bun
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Capabilities Bento Section */}
        <section
          id="capabilities"
          className="border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B1020] py-16"
        >
          <div className="max-w-[1240px] mx-auto px-5 sm:px-8 space-y-10">
            <div className="max-w-2xl space-y-2">
              <div className="text-xs font-medium text-emerald-700 dark:text-emerald-400">
                Core Architecture
              </div>
              <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-[#0B122C] dark:text-white text-balance">
                Everything needed from first install to production release
              </h2>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
              <div className="lg:col-span-7 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 sm:p-7 space-y-3">
                <div className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                  01. Content-Addressable Global Store
                </div>
                <h3 className="font-display text-lg font-semibold text-[#0B122C] dark:text-white">
                  Deduplicated packages with cryptographic verification
                </h3>
                <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  Every tarball is unpacked once into <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">~/.sage/store/v1</code>, checked against SHA-512 SRI integrity hashes, and linked into projects via CoW reflinks or hardlinks with advisory locking and <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">sage store gc</code>.
                </p>
              </div>

              <div className="lg:col-span-5 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 sm:p-7 space-y-3">
                <div className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                  02. Built-in Linter & Prettier
                </div>
                <h3 className="font-display text-lg font-semibold text-[#0B122C] dark:text-white">
                  Zero-config <code className="font-mono text-base">sage lint</code> & <code className="font-mono text-base">sage fmt</code>
                </h3>
                <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  Catches syntax issues, <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">var</code>, <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">debugger</code>, loose equality, and invalid JSON with <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">--fix</code>, and formats projects honoring <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">.prettierrc</code>.
                </p>
              </div>

              <div className="lg:col-span-5 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 sm:p-7 space-y-3">
                <div className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                  03. Built-in TypeScript Test Runner
                </div>
                <h3 className="font-display text-lg font-semibold text-[#0B122C] dark:text-white">
                  Drop-in <code className="font-mono text-base">sage test</code> compatibility
                </h3>
                <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  Executes TypeScript and JavaScript suites with <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">sage:test</code> and <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">bun:test</code> syntax, mocks, spies, and live workbench streaming.
                </p>
              </div>

              <div className="lg:col-span-7 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 sm:p-7 space-y-3">
                <div className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                  04. Zero-Config Supply-Chain Gate
                </div>
                <h3 className="font-display text-lg font-semibold text-[#0B122C] dark:text-white">
                  Lockfile parity, provenance & SARIF across ecosystems
                </h3>
                <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  Enforce frozen lockfiles, default-deny install scripts, SPDX license allow/deny policies, and Sigstore/ECDSA verification directly on <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">pnpm-lock.yaml</code>, <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">package-lock.json</code>, <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">yarn.lock</code>, and <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">bun.lock</code>.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Quantitative Metrics Strip */}
        <section
          id="metrics"
          className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-[#070B16] py-12"
        >
          <div className="max-w-[1240px] mx-auto px-5 sm:px-8 grid grid-cols-2 lg:grid-cols-4 gap-8">
            <div className="space-y-1">
              <div className="font-display text-3xl font-bold text-[#0B122C] dark:text-white tabular-nums">
                5 Formats
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                sage, pnpm, npm, yarn (v1–v4), and bun lockfiles
              </div>
            </div>
            <div className="space-y-1">
              <div className="font-display text-3xl font-bold text-[#0B122C] dark:text-white tabular-nums">
                6 Gates
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Parity, scripts, peers, SPDX licenses, provenance, advisories
              </div>
            </div>
            <div className="space-y-1">
              <div className="font-display text-3xl font-bold text-[#0B122C] dark:text-white tabular-nums">
                24x HTTP/2
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Concurrent registry resolution with ETag disk caching
              </div>
            </div>
            <div className="space-y-1">
              <div className="font-display text-3xl font-bold text-[#0B122C] dark:text-white tabular-nums">
                3 Targets
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Native binaries for Linux, macOS, and Windows
              </div>
            </div>
          </div>
        </section>

        {/* Install & Action Section */}
        <section
          id="install"
          className="border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B1020] py-16"
        >
          <div className="max-w-[1240px] mx-auto px-5 sm:px-8">
            <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 sm:p-8 space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="font-display text-xl font-bold text-[#0B122C] dark:text-white">
                    Install Sage CLI & Launch Workbench
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                    {activeInstall.detail}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-800 p-1">
                  {(Object.keys(INSTALL_TABS) as InstallMethod[]).map((method) => {
                    const active = installMethod === method;
                    return (
                      <button
                        key={method}
                        type="button"
                        onClick={() => setInstallMethod(method)}
                        className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                          active
                            ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                            : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                        }`}
                      >
                        {INSTALL_TABS[method].label}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl bg-[#0B1020] px-4 py-3.5 text-slate-100 font-mono text-xs">
                <code className="overflow-x-auto whitespace-nowrap">{activeInstall.cmd}</code>
                <button
                  type="button"
                  onClick={handleCopyInstall}
                  className="inline-flex items-center justify-center gap-1.5 rounded-md border border-white/15 bg-white/10 hover:bg-white/15 px-3 py-1.5 text-xs font-sans font-medium text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {copiedCmd ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={() => onOpenWorkbench('cli')}
                    className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Terminal className="h-3.5 w-3.5" />
                    Open CLI Workbench
                  </button>
                  <button
                    type="button"
                    onClick={() => onOpenWorkbench('docs')}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 px-3.5 py-2 text-xs font-medium text-slate-800 dark:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <ShieldCheck className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" />
                    Read Full Docs
                  </button>
                </div>

                <a
                  href="/api/sage/download-bundle"
                  download="sage-rust-0.1.0.tar.gz"
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-emerald-700 dark:hover:text-emerald-400 transition-colors whitespace-nowrap"
                >
                  <Download className="h-3.5 w-3.5" />
                  Download Rust Crate (.tar.gz)
                </a>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Quiet Footer */}
      <footer className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-[#070B16] px-5 sm:px-8 py-6 text-xs text-slate-500 dark:text-slate-400">
        <div className="max-w-[1240px] mx-auto flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <Lock className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
            <span>Property of Witness Musonza (Creative Sage)</span>
          </div>

          <nav aria-label="Footer navigation" className="flex flex-wrap items-center gap-5">
            <button
              type="button"
              onClick={() => onOpenWorkbench('cli')}
              className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap cursor-pointer"
            >
              Workbench
            </button>
            <button
              type="button"
              onClick={() => onOpenWorkbench('docs')}
              className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap cursor-pointer"
            >
              Docs & Install
            </button>
            <button
              type="button"
              onClick={() => onOpenWorkbench('legal', 'cookies')}
              className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap cursor-pointer"
            >
              Cookie Policy
            </button>
            <button
              type="button"
              onClick={() => onOpenWorkbench('legal', 'terms')}
              className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap cursor-pointer"
            >
              Terms & Conditions
            </button>
          </nav>
        </div>
      </footer>
    </div>
  );
}
