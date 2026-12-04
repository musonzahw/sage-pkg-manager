import React, { useCallback, useEffect, useState } from 'react';
import {
  Terminal,
  FlaskConical,
  GitBranch,
  FileJson,
  Code2,
  Download,
  Menu,
  X,
  ShieldCheck,
  BookOpen,
  Scale,
  Home,
} from 'lucide-react';
import type {
  BundleResult,
  CompatBenchReport,
  ComplianceGateReport,
  DedupeReport,
  DlxResult,
  FormatReport,
  GateSeverityThreshold,
  ImportLockfileResult,
  InstallProgressItem,
  InstallProgressState,
  LintReport,
  LockfileSourceMode,
  ManagedDevServerSnapshot,
  MonorepoReleaseReport,
  OutdatedPackageItem,
  PackResult,
  PackageJson,
  PeerAuditReport,
  PolicyCheckReport,
  ProvenanceVerifyReport,
  PublishResult,
  RecursiveScriptResult,
  RegistryMirrorStatus,
  RemoteCacheEntry,
  ResolveResponse,
  SageLock,
  ScriptStepResult,
  SecurityAuditReport,
  TerminalEntry,
  TestCaseResult,
  TestRunSummary,
  TsExecResult,
  WorkspaceSubPackage,
  WorkspaceYamlState,
} from './types/sage';
import { buildAsciiTree, findWhyPaths, formatBytes } from './lib/format';
import { CliWorkbench } from './components/CliWorkbench';
import { DependencyGraphView } from './components/DependencyGraphView';
import { EnterpriseView } from './components/EnterpriseView';
import { ManifestLockfileView } from './components/ManifestLockfileView';
import { RustSourceView } from './components/RustSourceView';
import { TestRunnerView } from './components/TestRunnerView';
import { DocsView } from './components/DocsView';
import { LegalView, type LegalTab } from './components/LegalView';
import { LandingPage } from './components/LandingPage';
import { ThemeToggleButton } from './components/ThemeToggleButton';
import {
  applyThemeToDocument,
  getInitialTheme,
  toggleThemeWithCircularReveal,
  type ThemeMode,
} from './lib/theme';

type ActiveView = 'cli' | 'tests' | 'graph' | 'manifests' | 'enterprise' | 'rust' | 'docs' | 'legal';

interface WorkspacePreset {
  id: string;
  label: string;
  packageJson: PackageJson;
}

const WORKSPACE_PRESETS: WorkspacePreset[] = [
  {
    id: 'starter',
    label: 'Minimal Starter',
    packageJson: {
      name: 'sage-starter',
      version: '0.1.0',
      license: 'MIT',
      scripts: {
        dev: 'node index.js',
      },
      dependencies: {
        chalk: '^5.3.0',
        zod: '^3.23.8',
      },
      devDependencies: {},
    },
  },
  {
    id: 'express-api',
    label: 'Express API',
    packageJson: {
      name: 'sage-express-api',
      version: '0.1.0',
      license: 'MIT',
      scripts: {
        dev: 'node server.js',
      },
      dependencies: {
        express: '^4.21.2',
        dotenv: '^16.4.5',
      },
      devDependencies: {
        '@types/express': '^5.0.0',
      },
    },
  },
  {
    id: 'ts-cli',
    label: 'TypeScript CLI',
    packageJson: {
      name: 'sage-ts-cli',
      version: '0.1.0',
      license: 'MIT',
      scripts: {
        build: 'tsc',
      },
      dependencies: {
        commander: '^12.1.0',
        semver: '^7.6.3',
      },
      devDependencies: {
        typescript: '^5.6.2',
      },
    },
  },
  {
    id: 'vite-react',
    label: 'Vite + React',
    packageJson: {
      name: 'sage-vite-react',
      version: '0.1.0',
      license: 'MIT',
      scripts: {
        dev: 'vite',
        build: 'vite build',
      },
      dependencies: {
        react: '^19.0.0',
        'react-dom': '^19.0.0',
      },
      devDependencies: {
        vite: '^6.0.0',
      },
    },
  },
  {
    id: 'monorepo',
    label: 'Monorepo Workspace',
    packageJson: {
      name: 'acme-monorepo',
      version: '0.1.0',
      license: 'MIT',
      workspaces: ['packages/*'],
      scripts: {
        prebuild: "node -e \"console.log('Checking workspace targets')\"",
        build: "node -e \"console.log('Monorepo build complete')\"",
      },
      dependencies: {
        '@acme/utils': 'workspace:*',
        zod: '^3.23.8',
      },
      devDependencies: {},
      trustedDependencies: [],
    },
  },
  {
    id: 'empty',
    label: 'Empty Project',
    packageJson: {
      name: 'empty-project',
      version: '0.1.0',
      license: 'MIT',
      scripts: {},
      dependencies: {},
      devDependencies: {},
    },
  },
];

const NAV_ITEMS: Array<{
  id: ActiveView;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'cli', label: 'CLI Workbench', icon: Terminal },
  { id: 'tests', label: 'Test Runner', icon: FlaskConical },
  { id: 'graph', label: 'Dependency Graph', icon: GitBranch },
  { id: 'manifests', label: 'Manifest & Lockfile', icon: FileJson },
  { id: 'enterprise', label: 'Enterprise & Audit', icon: ShieldCheck },
  { id: 'rust', label: 'Rust Crate Source', icon: Code2 },
  { id: 'docs', label: 'Docs & Install', icon: BookOpen },
  { id: 'legal', label: 'Legal & Policies', icon: Scale },
];

export default function App() {
  const [appMode, setAppMode] = useState<'landing' | 'workbench'>('landing');
  const [theme, setTheme] = useState<ThemeMode>(() => getInitialTheme());
  const [activeView, setActiveView] = useState<ActiveView>('cli');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  useEffect(() => {
    applyThemeToDocument(theme);
  }, [theme]);

  const handleToggleTheme = useCallback(
    (event: React.MouseEvent<HTMLButtonElement>) => {
      toggleThemeWithCircularReveal(theme, setTheme, event);
    },
    [theme],
  );
  const [packageJson, setPackageJson] = useState<PackageJson>(
    WORKSPACE_PRESETS[0].packageJson,
  );
  const [resolved, setResolved] = useState<ResolveResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState<InstallProgressState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [testing, setTesting] = useState(false);
  const [testSummary, setTestSummary] = useState<TestRunSummary | null>(null);
  const [liveCases, setLiveCases] = useState<TestCaseResult[]>([]);
  const [testError, setTestError] = useState<string | null>(null);
  const [terminalEntries, setTerminalEntries] = useState<TerminalEntry[]>([
    {
      id: 'welcome',
      command: '',
      status: 'info',
      timestamp: new Date().toLocaleTimeString(),
      output: [
        'sage v0.1.0 — 24x concurrent resolver + pnpm hardlinks & symlinks.',
        'Type "help" for commands, or try "Vite + React" in Workspace Presets.',
      ],
    },
  ]);

  const [functionalStorageEnabled, setFunctionalStorageEnabled] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem('sage.storage.consent') !== 'necessary-only';
    } catch {
      return true;
    }
  });
  const [legalTab, setLegalTab] = useState<LegalTab>('cookies');

  const [commandHistory, setCommandHistory] = useState<string[]>(() => {
    try {
      if (window.localStorage.getItem('sage.storage.consent') === 'necessary-only') {
        return ['sage install'];
      }
      const saved = window.localStorage.getItem('sage.cli.history');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) {
          return parsed.filter((item): item is string => typeof item === 'string').slice(-100);
        }
      }
    } catch {
      // Ignore storage access errors
    }
    return ['sage install'];
  });

  const recordCommandHistory = useCallback(
    (cmd: string) => {
      const clean = cmd.trim();
      if (!clean) return;
      const lower = clean.toLowerCase();
      if (
        lower === 'clear' ||
        lower === 'cls' ||
        lower === 'sage clear' ||
        lower === 'history -c' ||
        lower === 'clear history' ||
        lower === 'sage history --clear' ||
        lower === '!!' ||
        /^!\d+$/.test(lower)
      ) {
        return;
      }
      setCommandHistory((prev) => {
        if (prev[prev.length - 1] === clean) {
          return prev;
        }
        const next = [...prev, clean].slice(-100);
        if (functionalStorageEnabled) {
          try {
            window.localStorage.setItem('sage.cli.history', JSON.stringify(next));
          } catch {
            // Ignore storage write errors
          }
        }
        return next;
      });
    },
    [functionalStorageEnabled],
  );

  const clearCommandHistory = useCallback(() => {
    setCommandHistory([]);
    try {
      window.localStorage.removeItem('sage.cli.history');
    } catch {
      // Ignore storage errors
    }
  }, []);

  const handleToggleFunctionalStorage = useCallback((enabled: boolean) => {
    setFunctionalStorageEnabled(enabled);
    try {
      window.localStorage.setItem(
        'sage.storage.consent',
        enabled ? 'all' : 'necessary-only',
      );
      if (!enabled) {
        window.localStorage.removeItem('sage.cli.history');
      }
    } catch {
      // Ignore storage write errors
    }
    if (!enabled) {
      setCommandHistory([]);
    }
  }, []);

  const appendLog = useCallback(
    (entry: Omit<TerminalEntry, 'id' | 'timestamp'>) => {
      setTerminalEntries((prev) => [
        ...prev,
        {
          ...entry,
          id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          timestamp: new Date().toLocaleTimeString(),
        },
      ]);
    },
    [],
  );

  const formatPnpmSummary = (result: ResolveResponse): string[] => {
    const dotBar = '•'.repeat(Math.min(48, result.stats.totalPackages));
    const modeTags = [
      result.offlineMode ? 'offline' : null,
      result.prodMode ? 'prod-only' : null,
      result.lockfileSource && result.lockfileSource !== 'sage.lock' ? result.lockfileSource : null,
    ]
      .filter(Boolean)
      .join(', ');
    const lines: string[] = [
      `Progress: resolved ${result.stats.totalPackages}, reused ${result.stats.reusedCount}, downloaded ${result.stats.downloadedCount}, added ${result.stats.totalPackages}${modeTags ? ` [${modeTags}]` : ''}`,
      `Packages: +${result.stats.totalPackages} (lockfile v${result.lockfile.lockfileVersion ?? 2} · ${result.stats.exactEdgeCount ?? 0} exact edges · ${result.stats.reusedFromLockfileCount ?? 0} incremental)`,
      dotBar,
    ];

    const prodEntries = Object.entries(result.packageJson.dependencies);
    if (prodEntries.length > 0) {
      lines.push('', 'dependencies:');
      for (const [name] of prodEntries) {
        const exactKey = result.lockfile.resolvedRootDependencies?.[name];
        const locked =
          (exactKey ? result.lockfile.packages[exactKey] : undefined) ??
          Object.values(result.lockfile.packages).find((p) => p.name === name);
        if (locked) {
          lines.push(
            `• ${locked.name} ${locked.version} (${formatBytes(locked.unpackedSize)} unpacked)`,
          );
        }
      }
    }

    const devEntries = Object.entries(result.packageJson.devDependencies);
    if (devEntries.length > 0 && !result.prodMode) {
      lines.push('', 'devDependencies:');
      for (const [name] of devEntries) {
        const exactKey = result.lockfile.resolvedRootDependencies?.[name];
        const locked =
          (exactKey ? result.lockfile.packages[exactKey] : undefined) ??
          Object.values(result.lockfile.packages).find((p) => p.name === name);
        if (locked) {
          lines.push(
            `• ${locked.name} ${locked.version} (${formatBytes(locked.unpackedSize)} unpacked)`,
          );
        }
      }
    }

    const extras: string[] = [];
    if (result.stats.patchedCount && result.stats.patchedCount > 0) {
      extras.push(`${result.stats.patchedCount} patched`);
    }
    if (result.stats.provenanceCount && result.stats.provenanceCount > 0) {
      extras.push(`${result.stats.provenanceCount} provenance`);
    }
    const cowSummary = `${result.stats.cowReflinks ?? 0} CoW / ${result.stats.hardlinks ?? result.stats.totalFilesLinked} hardlinks / ${result.stats.copies ?? 0} copies`;

    lines.push(
      '',
      `Done in ${result.durationMs}ms · ${result.stats.downloadedCount} downloaded (${formatBytes(
        result.stats.downloadedBytes,
      )}) · ${result.stats.reusedCount} reused · ${cowSummary} (${formatBytes(
        result.stats.diskSavedBytes,
      )} saved) · ${result.stats.symlinksCreated} symlinks · ${result.stats.binsLinked} bins${
        extras.length > 0 ? ` · ${extras.join(' · ')}` : ''
      }`,
    );
    if (result.lifecycleLogs && result.lifecycleLogs.length > 0) {
      lines.push(
        ...result.lifecycleLogs.map(
          (l) => `lifecycle ${l.packageKey} (${l.script}): exit ${l.exitCode}`,
        ),
      );
    }
    if (result.stats.skippedOptionalCount > 0) {
      lines.push(
        `Skipped ${result.stats.skippedOptionalCount} platform-incompatible optional dependencies`,
      );
    }
    lines.push(...result.warnings.map((w) => `warning: ${w}`));
    return lines;
  };

  const executeResolve = useCallback(
    async (
      targetPkgJson: PackageJson,
      options?: {
        add?: Array<{ spec: string; dev?: boolean }>;
        remove?: string[];
        filter?: string;
        offline?: boolean;
        prod?: boolean;
        shamefullyHoist?: boolean;
        refresh?: boolean;
        lockfileMode?: LockfileSourceMode;
        externalLockfileRaw?: string;
        lockfile?: SageLock;
        commandLabel?: string;
      },
    ) => {
      setLoading(true);
      setError(null);
      let recentItems: InstallProgressItem[] = [];
      setProgress({
        phase: 'resolving',
        message: options?.offline
          ? 'Resolving strictly from ~/.sage/store/v1 + lockfile (offline)...'
          : 'Resolving SemVer dependency graph (lockfile-first v2 + 24-way concurrent)...',
        resolvedCount: 0,
        totalToFetch: 0,
        completedFetch: 0,
        reusedCount: 0,
        downloadedCount: 0,
        downloadedBytes: 0,
        totalUnpackedBytes: 0,
        filesLinked: 0,
        cowReflinks: 0,
        hardlinks: 0,
        copies: 0,
        symlinksCreated: 0,
        recentItems: [],
      });

      try {
        const res = await fetch('/api/sage/install-stream', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            packageJson: targetPkgJson,
            add: options?.add,
            remove: options?.remove,
            filter: options?.filter,
            offline: options?.offline,
            prod: options?.prod,
            shamefullyHoist: options?.shamefullyHoist,
            refresh: options?.refresh,
            lockfileMode: options?.lockfileMode,
            externalLockfileRaw: options?.externalLockfileRaw,
            lockfile: options?.lockfile,
          }),
        });

        if (!res.ok || !res.body) {
          throw new Error(`Install stream failed (${res.status})`);
        }

        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';
        let finalResult: ResolveResponse | null = null;
        let streamError: string | null = null;

        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          const frames = buffer.split('\n\n');
          buffer = frames.pop() ?? '';

          for (const frame of frames) {
            let eventName = 'message';
            let dataRaw = '';
            for (const line of frame.split('\n')) {
              if (line.startsWith('event:')) {
                eventName = line.slice(6).trim();
              } else if (line.startsWith('data:')) {
                dataRaw += line.slice(5).trim();
              }
            }
            if (!dataRaw) continue;
            const payload = JSON.parse(dataRaw);

            if (eventName === 'progress') {
              if (payload.item) {
                recentItems = [payload.item as InstallProgressItem, ...recentItems].slice(0, 12);
              }
              setProgress({
                phase: payload.phase,
                message: payload.message,
                resolvedCount: payload.resolvedCount ?? 0,
                totalToFetch: payload.totalToFetch ?? 0,
                completedFetch: payload.completedFetch ?? 0,
                reusedCount: payload.reusedCount ?? 0,
                downloadedCount: payload.downloadedCount ?? 0,
                downloadedBytes: payload.downloadedBytes ?? 0,
                totalUnpackedBytes: payload.totalUnpackedBytes ?? 0,
                filesLinked: payload.filesLinked ?? 0,
                cowReflinks: payload.cowReflinks ?? 0,
                hardlinks: payload.hardlinks ?? 0,
                copies: payload.copies ?? 0,
                symlinksCreated: payload.symlinksCreated ?? 0,
                currentPackage: payload.currentPackage,
                recentItems,
              });
            } else if (eventName === 'complete') {
              finalResult = payload as ResolveResponse;
            } else if (eventName === 'error') {
              streamError = payload.error || 'Install stream error';
            }
          }
        }

        if (streamError) {
          throw new Error(streamError);
        }
        if (!finalResult) {
          throw new Error('Install stream ended before completing');
        }

        setPackageJson(finalResult.packageJson);
        setResolved(finalResult);
        setProgress((prev) =>
          prev
            ? {
                ...prev,
                phase: 'done',
                message: `Done in ${finalResult!.durationMs}ms`,
                resolvedCount: finalResult!.stats.totalPackages,
                totalToFetch: finalResult!.stats.totalPackages,
                completedFetch: finalResult!.stats.totalPackages,
                reusedCount: finalResult!.stats.reusedCount,
                downloadedCount: finalResult!.stats.downloadedCount,
                downloadedBytes: finalResult!.stats.downloadedBytes,
                totalUnpackedBytes: finalResult!.stats.totalUnpackedBytes,
                filesLinked: finalResult!.stats.totalFilesLinked,
                cowReflinks: finalResult!.stats.cowReflinks ?? 0,
                hardlinks: finalResult!.stats.hardlinks ?? finalResult!.stats.totalFilesLinked,
                copies: finalResult!.stats.copies ?? 0,
                symlinksCreated: finalResult!.stats.symlinksCreated,
              }
            : null,
        );

        if (options?.commandLabel) {
          appendLog({
            command: options.commandLabel,
            status: 'success',
            durationMs: finalResult.durationMs,
            output: formatPnpmSummary(finalResult),
          });
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Resolution error';
        setError(msg);
        if (options?.commandLabel) {
          appendLog({
            command: options.commandLabel,
            status: 'error',
            output: [`error: ${msg}`],
          });
        }
      } finally {
        setLoading(false);
      }
    },
    [appendLog],
  );

  useEffect(() => {
    executeResolve(WORKSPACE_PRESETS[0].packageJson, {
      commandLabel: 'sage install',
    });
  }, []);

  const handlePruneStore = useCallback(
    async (commandLabel = 'sage store prune') => {
      try {
        const res = await fetch('/api/sage/store-prune', { method: 'POST' });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Store prune failed');
        appendLog({
          command: commandLabel,
          status: 'success',
          output: [
            `Removed ${data.removed} cached packages from ~/.sage/store/v1.`,
            'Run "sage install" to verify cold tarball download & SHA-512 verification.',
          ],
        });
      } catch (err) {
        appendLog({
          command: commandLabel,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Prune failed'}`],
        });
      }
    },
    [appendLog],
  );

  const formatTestSummaryLines = (summary: TestRunSummary): string[] => {
    const lines: string[] = [`sage test v0.1.0 (${summary.projectName})`];
    for (const f of summary.files) {
      lines.push('', `${f.file}:`);
      for (const tc of f.cases) {
        const tag =
          tc.status === 'pass'
            ? '(pass)'
            : tc.status === 'fail'
              ? '(fail)'
              : tc.status === 'todo'
                ? '(todo)'
                : '(skip)';
        lines.push(`${tag} ${tc.fullName} [${tc.durationMs.toFixed(2)}ms]`);
        if (tc.error) {
          lines.push(`  error: ${tc.error.message}`);
          if (tc.error.expected !== undefined) {
            lines.push(`  Expected: ${tc.error.expected}`);
          }
          if (tc.error.received !== undefined) {
            lines.push(`  Received: ${tc.error.received}`);
          }
        }
      }
    }
    lines.push('');
    lines.push(` ${summary.passed} pass`);
    lines.push(` ${summary.failed} fail`);
    if (summary.skipped > 0) lines.push(` ${summary.skipped} skip`);
    if (summary.todo > 0) lines.push(` ${summary.todo} todo`);
    lines.push(` ${summary.expectCalls} expect() calls`);
    lines.push(
      `Ran ${summary.totalTests} tests across ${summary.totalFiles} files. [${summary.durationMs.toFixed(2)}ms]`,
    );
    return lines;
  };

  const executeTests = useCallback(
    async (options?: {
      filter?: string;
      bail?: boolean;
      commandLabel?: string;
      targetPkg?: PackageJson;
    }) => {
      const target = options?.targetPkg ?? packageJson;
      setTesting(true);
      setTestError(null);
      setLiveCases([]);

      try {
        const res = await fetch('/api/sage/test-stream', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            project: target.name,
            filter: options?.filter ?? '',
            bail: Boolean(options?.bail),
            dependencies: target.dependencies,
            devDependencies: target.devDependencies,
          }),
        });

        if (!res.ok || !res.body) {
          throw new Error(`Test stream failed (${res.status})`);
        }

        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';
        let finalSummary: TestRunSummary | null = null;
        let streamError: string | null = null;

        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split('\n\n');
          buffer = frames.pop() ?? '';

          for (const frame of frames) {
            let eventName = 'message';
            let dataRaw = '';
            for (const line of frame.split('\n')) {
              if (line.startsWith('event:')) {
                eventName = line.slice(6).trim();
              } else if (line.startsWith('data:')) {
                dataRaw += line.slice(5).trim();
              }
            }
            if (!dataRaw) continue;
            const payload = JSON.parse(dataRaw);
            if (eventName === 'progress' && payload.type === 'case' && payload.caseResult) {
              setLiveCases((prev) => [...prev, payload.caseResult as TestCaseResult]);
            } else if (eventName === 'complete' || eventName === 'done') {
              finalSummary = payload as TestRunSummary;
            } else if (eventName === 'error') {
              streamError = payload.error || 'Test execution failed';
            }
          }
        }

        if (streamError) throw new Error(streamError);
        if (!finalSummary) throw new Error('Test stream ended before completing');

        setTestSummary(finalSummary);
        if (options?.commandLabel) {
          appendLog({
            command: options.commandLabel,
            status: finalSummary.failed > 0 ? 'error' : 'success',
            durationMs: Math.round(finalSummary.durationMs),
            output: formatTestSummaryLines(finalSummary),
          });
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Test execution error';
        setTestError(msg);
        if (options?.commandLabel) {
          appendLog({
            command: options.commandLabel,
            status: 'error',
            output: [`error: ${msg}`],
          });
        }
      } finally {
        setTesting(false);
      }
    },
    [packageJson, appendLog],
  );

  const handleRunCommand = async (rawCommand: string) => {
    const trimmed = rawCommand.trim();
    if (!trimmed) return;
    const lower = trimmed.toLowerCase();

    if (lower === 'clear' || lower === 'cls' || lower === 'sage clear') {
      setTerminalEntries([]);
      return;
    }

    if (lower === 'clear history' || lower === 'history -c' || lower === 'sage history --clear') {
      clearCommandHistory();
      appendLog({
        command: trimmed,
        status: 'info',
        output: ['Cleared saved CLI command history.'],
      });
      return;
    }

    if (lower === 'history' || lower === 'sage history') {
      recordCommandHistory(trimmed);
      appendLog({
        command: trimmed,
        status: 'info',
        output:
          commandHistory.length === 0
            ? ['Command history is empty.']
            : [
                ...commandHistory.map(
                  (cmd, idx) => `  ${String(idx + 1).padStart(3, ' ')}  ${cmd}`,
                ),
                '',
                'Tip: Press ↑/↓, run "!!" (last command) or "!<n>", or use Prev / History in the terminal header.',
              ],
      });
      return;
    }

    if (trimmed === '!!') {
      const prevCmd = commandHistory[commandHistory.length - 1];
      if (!prevCmd) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: no previous command in history.'],
        });
        return;
      }
      await handleRunCommand(prevCmd);
      return;
    }

    const bangMatch = trimmed.match(/^!(\d+)$/);
    if (bangMatch) {
      const idx = Number(bangMatch[1]) - 1;
      const targetCmd = commandHistory[idx];
      if (!targetCmd) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: history entry !${bangMatch[1]} not found.`],
        });
        return;
      }
      await handleRunCommand(targetCmd);
      return;
    }

    recordCommandHistory(trimmed);

    if (trimmed === 'help' || trimmed === 'sage --help' || trimmed === 'sage -h') {
      appendLog({
        command: trimmed,
        status: 'info',
        output: [
          'Usage: sage <command> [options]',
          '',
          'Commands:',
          '  sage init [--name <name>] [--workspace]',
          '                                Initialize a fresh package.json (and optional sage-workspace.yaml)',
          '  sage create monorepo <name>   Scaffold multi-package monorepo (apps/web, packages/ui, packages/shared)',
          '  sage workspace init | add <path> [--name <pkg>] [--app|--lib] | list | graph',
          '                                Manage monorepo sage-workspace.yaml and workspace packages',
          '  sage login | sage whoami      Authenticate or inspect active registry identity',
          '  sage add [-D|-g] [--filter <ws>] <pkg...>',
          '                                Add packages (npm, github:user/repo, file:, link:)',
          '  sage remove [-g] [--filter <ws>] <pkg...>',
          '                                Remove packages and update sage.lock',
          '  sage install [--offline] [--prod] [--frozen-lockfile] [--shamefully-hoist] [--refresh] [--lockfile <auto|sage|pnpm|npm|yarn>]',
          '                                Fetch/verify tarballs (streaming + CoW) & link workspaces',
          '  sage run <file.ts|tsx> [args] Execute TypeScript/JS files directly without ts-node or tsx',
          '  sage build | bundle [entry] [--outdir dist] [--minify|--no-minify] [--sourcemap] [--format esm|cjs|iife]',
          '                                Bundle JS/TS/CSS production assets with sourcemaps',
          '  sage gate | check [--lockfile <mode>] [--deny <csv>] [--fail-on <sev>] [--require-provenance] [--offline]',
          '                                Run zero-config supply-chain compliance gate + SBOM/SARIF',
          '  sage bench | compat [--compare]',
          '                                Run real E2E compatibility fixtures + CoW/warm benchmarks',
          '  sage update [pkg...] [--latest] [-i]',
          '                                Upgrade packages (SemVer, --latest, or interactive)',
          '  sage ls [-g]                  List installed project or global dependencies',
          '  sage test [filter] [--bail]   Run built-in TypeScript/JS tests (sage:test / bun:test)',
          '  sage lint [paths...] [--fix] [--max-warnings <n>]',
          '                                Run zero-config default linter across JS/TS/JSON files',
          '  sage fmt | prettier [paths...] [--check]',
          '                                Format files using built-in Prettier-compatible formatter',
          '  sage approve-builds [--all] [pkg...]',
          '                                Trust lifecycle build scripts & run post-link hooks',
          '  sage audit [--fix]            Scan dependencies against npm Security Advisory DB',
          '  sage outdated                 Check current vs wanted vs latest versions',
          '  sage run <script>             Run package.json scripts + pre/post hooks',
          '  sage run -r [--parallel] [--cache] [--remote-cache] [--since <ref>] [--filter <pat>] <script>',
          '                                Topological & Git-affected runner with local + remote CI cache',
          '  sage cache status | clean     Inspect or purge CI-shared remote task cache artifacts',
          '  sage ps | sage stop <id|port> List or stop Live Workbench background dev server processes',
          '  sage registry serve | status | stop',
          '                                Serve offline npm registry mirror from ~/.sage/store/v1',
          '  sage dlx <pkg[@ver]> [args]   Execute ephemeral package binary without modifying manifest',
          '  sage exec <cmd> [args]        Run local node_modules/.bin command (CLI)',
          '  sage pack                     Build filtered .tgz (honors files & .npmignore) + SHA-512',
          '  sage publish [-r] [--bump patch|minor|major] [--live] [--tag] [--otp <code>]',
          '                                Dry-run or publish single/monorepo tarballs (2FA OTP)',
          '  sage patch <pkg@ver>          Prepare editable copy (or inline find=/replace=)',
          '  sage patch-commit <path>      Generate unified diff from edits & apply on install',
          '  sage peer-audit               Check peerDependencies SemVer compliance across graph',
          '  sage dedupe                   Consolidate duplicate SemVer versions in sage.lock',
          '  sage verify-provenance        Verify Sigstore SLSA Rekor bundles & ECDSA P-256 keys',
          '  sage licenses [--deny <csv>]  List SPDX licenses & enforce license/provenance gate',
          '  sage sbom | sage sarif        Export CycloneDX 1.5 SBOM or SARIF 2.1.0 security report',
          '  sage ci [--lockfile <mode>]   Verify strict lockfile + workspace importer parity',
          '  sage import                   Open Enterprise -> dlx, Pack & Import to convert lockfiles',
          '  sage tree                     Print the resolved dependency tree',
          '  sage why <pkg>                Explain why a package is installed',
          '  sage store status|gc|prune|path',
          '                                Manage ~/.sage/store/v1 cache & garbage collection',
          '  sage completions <shell>      Generate bash/zsh/fish/powershell completions (CLI)',
          '  clear | cls                   Clear terminal output (keeps command history)',
          '  history | history -c          List or clear saved previous commands',
          '  !! | !<n>                     Re-run last command or command #n (or use ↑/↓, Ctrl+L)',
          '',
          'Popular shortcuts:',
          '  sage i [pkg...]               Install all deps or add packages (alias for install / add)',
          '  sage a <pkg...>               Add package(s) (alias for add)',
          '  sage rm | un <pkg...>         Remove package(s) (alias for remove)',
          '  sage up [pkg...]              Update packages (alias for update)',
          '  sage <file.ts> [args...]      Execute a TypeScript/JavaScript file directly',
          '  sage dev [--port <n>]         Start background dev server in Live Manager (e.g. 5173, 5000)',
          '  sage t [filter]               Run tests (alias for test)',
          '  sage l | sage r <script>      List packages (ls) or run script (run)',
        ],
      });
      return;
    }

    const tokens = trimmed.split(/\s+/);
    const args = tokens[0] === 'sage' ? tokens.slice(1) : tokens;
    const sub = args[0];

    if (!sub) {
      appendLog({
        command: trimmed,
        status: 'info',
        output: ['Run "help" to list available sage commands.'],
      });
      return;
    }

    const parseLockfileModeFlag = (tokensList: string[]): LockfileSourceMode => {
      for (let i = 0; i < tokensList.length; i += 1) {
        const tok = tokensList[i];
        let rawVal = '';
        if (tok === '--lockfile' && tokensList[i + 1]) {
          rawVal = tokensList[i + 1].toLowerCase();
        } else if (tok.startsWith('--lockfile=')) {
          rawVal = tok.slice('--lockfile='.length).toLowerCase();
        }
        if (!rawVal) continue;
        if (rawVal === 'pnpm' || rawVal === 'pnpm-lock' || rawVal === 'pnpm-lock.yaml') {
          return 'pnpm-lock';
        }
        if (rawVal === 'npm' || rawVal === 'package-lock' || rawVal === 'package-lock.json') {
          return 'package-lock';
        }
        if (rawVal === 'yarn' || rawVal === 'yarn-lock' || rawVal === 'yarn.lock') {
          return 'yarn-lock';
        }
        if (rawVal === 'bun' || rawVal === 'bun-lock' || rawVal === 'bun.lock') {
          return 'bun-lock';
        }
        if (rawVal === 'sage' || rawVal === 'sage.lock') {
          return 'sage';
        }
        if (rawVal === 'auto') {
          return 'auto';
        }
      }
      return 'auto';
    };

    if (sub === 'gate' || sub === 'check') {
      const lockfileMode = parseLockfileModeFlag(args);
      const offline = args.includes('--offline');
      const requireProvenance = args.includes('--require-provenance');
      const denyIdx = args.indexOf('--deny');
      const denyEq = args.find((a) => a.startsWith('--deny='));
      const denyRaw =
        denyIdx !== -1 && args[denyIdx + 1]
          ? args[denyIdx + 1]
          : denyEq?.slice('--deny='.length);
      const denyLicenses = denyRaw
        ? denyRaw.split(',').map((s) => s.trim()).filter(Boolean)
        : undefined;
      const failIdx = args.indexOf('--fail-on');
      const failEq = args.find((a) => a.startsWith('--fail-on='));
      const failRaw = (
        failIdx !== -1 && args[failIdx + 1]
          ? args[failIdx + 1]
          : failEq?.slice('--fail-on='.length) ?? 'high'
      ).toLowerCase();
      const failOnSeverity: GateSeverityThreshold =
        failRaw === 'critical' || failRaw === 'moderate' || failRaw === 'low' ? failRaw : 'high';

      try {
        const started = performance.now();
        const res = await fetch('/api/sage/compliance-gate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            packageJson,
            lockfile: lockfileMode === 'auto' || lockfileMode === 'sage' ? resolved?.lockfile : undefined,
            lockfileMode,
            denyLicenses,
            failOnSeverity,
            requireProvenance,
            offline,
          }),
        });
        const report = (await res.json()) as ComplianceGateReport & { error?: string };
        if (!res.ok) throw new Error(report.error || 'Compliance gate failed');
        const durationMs = Math.round(performance.now() - started);
        appendLog({
          command: trimmed,
          status: report.ok ? 'success' : 'error',
          durationMs,
          output: [
            `Compliance Gate: ${report.ok ? 'PASSED' : 'BLOCKED'} · lockfile: ${report.lockfileSource} · ${report.totalPackages} packages · fail-on >= ${report.failOnSeverity}`,
            ...report.gates.map(
              (g) => `  ${g.passed ? '[PASS]' : '[FAIL]'} ${g.label} — ${g.detail}`,
            ),
            'Open "Enterprise & Audit" -> "Security, License & SBOM" to inspect gate findings & export CycloneDX/SARIF.',
          ],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Compliance gate failed'}`],
        });
      }
      return;
    }

    if (sub === 'bench' || sub === 'compat') {
      const compareTools = args.includes('--compare');
      try {
        const started = performance.now();
        const res = await fetch('/api/sage/compat-bench', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ compareTools }),
        });
        const report = (await res.json()) as CompatBenchReport & { error?: string };
        if (!res.ok) throw new Error(report.error || 'Benchmark suite failed');
        const durationMs = Math.round(performance.now() - started);
        const lines = [
          `Sage E2E Compatibility & Benchmarks (${report.platform}, Node ${report.nodeVersion}): ${report.passedCount}/${report.totalScenarios} passed · cold ${report.totalColdMs}ms · warm ${report.totalWarmMs}ms`,
          ...report.scenarios.map(
            (s) =>
              `  ${s.passed ? '[PASS]' : '[FAIL]'} ${s.title} — cold ${s.coldMs}ms / warm ${s.warmMs}ms (${s.speedup}x) · ${s.detail}`,
          ),
        ];
        if (report.externalTools.length > 0) {
          lines.push(
            '',
            'Host package manager comparison (31-file local .tgz offline install):',
            ...report.externalTools.map((t) =>
              t.available && t.coldMs !== undefined && t.warmMs !== undefined
                ? `  • ${t.tool} (v${t.version}): cold ${t.coldMs}ms · warm ${t.warmMs}ms (${t.detail})`
                : `  • ${t.tool}: ${t.available ? `v${t.version}` : 'not installed'} (${t.detail})`,
            ),
          );
        }
        appendLog({
          command: trimmed,
          status: report.allPassed ? 'success' : 'error',
          durationMs,
          output: lines,
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Benchmark suite failed'}`],
        });
      }
      return;
    }

    if (sub === 'test' || sub === 't') {
      const bail = args.includes('--bail');
      const filterParts = args.slice(1).filter((a) => !a.startsWith('-'));
      await executeTests({
        filter: filterParts.join(' '),
        bail,
        commandLabel: trimmed,
      });
      return;
    }

    if (sub === 'lint') {
      const fix = args.includes('--fix');
      let maxWarnings: number | undefined;
      const paths: string[] = [];
      const rest = args.slice(1);
      for (let i = 0; i < rest.length; i += 1) {
        const tok = rest[i];
        if (tok === '--max-warnings' && rest[i + 1]) {
          const parsed = Number(rest[i + 1]);
          if (Number.isFinite(parsed) && parsed >= 0) maxWarnings = parsed;
          i += 1;
        } else if (tok.startsWith('--max-warnings=')) {
          const parsed = Number(tok.slice('--max-warnings='.length));
          if (Number.isFinite(parsed) && parsed >= 0) maxWarnings = parsed;
        } else if (!tok.startsWith('-')) {
          paths.push(tok);
        }
      }

      try {
        const res = await fetch('/api/sage/lint', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            project: packageJson.name,
            packageJson,
            paths: paths.length > 0 ? paths : undefined,
            fix,
            maxWarnings,
          }),
        });
        const report = (await res.json()) as LintReport & { error?: string };
        if (!res.ok) throw new Error(report.error || 'Lint failed');

        const lines: string[] = [
          `sage lint (default linter) — scanned ${report.filesScanned} file(s) in ${report.durationMs.toFixed(1)}ms`,
        ];
        if (report.fixedCount > 0) {
          lines.push(`Auto-fixed ${report.fixedCount} issue(s).`);
        }
        if (report.diagnostics.length === 0) {
          lines.push('✔ 0 errors, 0 warnings.');
        } else {
          for (const d of report.diagnostics) {
            lines.push(
              `  ${d.file}:${d.line}:${d.column} [${d.severity.toUpperCase()}] ${d.message} (${d.rule})`,
            );
          }
          lines.push(
            `Summary: ${report.errors} error(s), ${report.warnings} warning(s) across ${report.filesWithIssues} file(s).`,
          );
          if (report.maxWarningsExceeded && maxWarnings !== undefined) {
            lines.push(
              `error: ${report.warnings} warning(s) exceeded --max-warnings ${maxWarnings}.`,
            );
          }
        }

        const passed = report.ok !== undefined ? report.ok : report.errors === 0;
        appendLog({
          command: trimmed,
          status: passed ? 'success' : 'error',
          durationMs: report.durationMs,
          output: lines,
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Lint run failed'}`],
        });
      }
      return;
    }

    if (sub === 'fmt' || sub === 'format' || sub === 'prettier') {
      const check = args.includes('--check');
      const paths = args.slice(1).filter((a) => !a.startsWith('-'));

      try {
        const res = await fetch('/api/sage/fmt', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            project: packageJson.name,
            packageJson,
            paths: paths.length > 0 ? paths : undefined,
            check,
          }),
        });
        const report = (await res.json()) as FormatReport & { error?: string };
        if (!res.ok) throw new Error(report.error || 'Format failed');

        const changedList = report.files.filter((f) => f.changed);
        const lines: string[] = [
          `sage fmt (Prettier-compatible) — scanned ${report.filesScanned} file(s) in ${report.durationMs.toFixed(1)}ms`,
          ...changedList.map((f) =>
            check ? `  [unformatted] ${f.file}` : `  formatted ${f.file}`,
          ),
          check
            ? report.changedFiles > 0
              ? `${report.changedFiles} file(s) need formatting (run "sage fmt" to fix).`
              : `✔ All ${report.filesScanned} file(s) match Prettier formatting.`
            : `✔ Formatted ${report.changedFiles} file(s) (${report.unchangedFiles} unchanged).`,
        ];

        appendLog({
          command: trimmed,
          status: check && report.changedFiles > 0 ? 'error' : 'success',
          durationMs: report.durationMs,
          output: lines,
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Format run failed'}`],
        });
      }
      return;
    }

    if (sub === 'audit') {
      if (!resolved?.lockfile) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: no sage.lock found. Run "sage install" first.'],
        });
        return;
      }
      const fix = args.includes('--fix');
      try {
        const res = await fetch('/api/sage/audit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ packageJson, lockfile: resolved.lockfile }),
        });
        const report = (await res.json()) as SecurityAuditReport & { error?: string };
        if (!res.ok) throw new Error(report.error || 'Audit failed');
        const lines = [
          `Audited ${report.totalPackages} packages.`,
          `Found ${report.totalVulnerabilities} vulnerabilities (${report.counts.critical} critical, ${report.counts.high} high, ${report.counts.moderate} moderate, ${report.counts.low} low).`,
          ...report.advisories.map(
            (a) =>
              `• [${a.severity.toUpperCase()}] ${a.package}@${a.installedVersion}: ${a.title} (patched: ${a.patchedVersions})`,
          ),
        ];
        appendLog({
          command: trimmed,
          status: report.totalVulnerabilities > 0 ? 'error' : 'success',
          output: lines,
        });
        if (fix && Object.keys(report.suggestedOverrides).length > 0) {
          await executeResolve(
            {
              ...packageJson,
              overrides: { ...(packageJson.overrides ?? {}), ...report.suggestedOverrides },
            },
            { commandLabel: 'sage audit --fix (apply overrides)' },
          );
        }
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Audit failed'}`],
        });
      }
      return;
    }

    if (sub === 'outdated') {
      if (!resolved?.lockfile) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: no sage.lock found. Run "sage install" first.'],
        });
        return;
      }
      try {
        const res = await fetch('/api/sage/outdated', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ packageJson, lockfile: resolved.lockfile }),
        });
        const data = (await res.json()) as { items?: OutdatedPackageItem[]; error?: string };
        if (!res.ok) throw new Error(data.error || 'Outdated check failed');
        const items = data.items ?? [];
        appendLog({
          command: trimmed,
          status: 'info',
          output:
            items.length === 0
              ? ['No direct dependencies found.']
              : items.map(
                  (i) =>
                    `• ${i.name} (${i.section}): current ${i.current} · wanted ${i.wanted} · latest ${i.latest} [${i.updateType}]`,
                ),
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Outdated check failed'}`],
        });
      }
      return;
    }

    if (sub === 'ls' || sub === 'list' || sub === 'l') {
      const deps = Object.entries(packageJson.dependencies ?? {});
      const devDeps = Object.entries(packageJson.devDependencies ?? {});
      const findRootMatch = (name: string) => {
        if (!resolved) return undefined;
        const exactKey = resolved.lockfile.resolvedRootDependencies?.[name];
        return (
          (exactKey ? resolved.lockfile.packages[exactKey] : undefined) ??
          Object.values(resolved.lockfile.packages).find((p) => p.name === name)
        );
      };
      const lines = [
        `${packageJson.name}@${packageJson.version}`,
        ...(deps.length > 0
          ? [
              '  dependencies:',
              ...deps.map(([name, range]) => {
                const match = findRootMatch(name);
                return `    • ${name} ${range} -> ${match?.version ?? 'uninstalled'}`;
              }),
            ]
          : []),
        ...(devDeps.length > 0
          ? [
              '  devDependencies:',
              ...devDeps.map(([name, range]) => {
                const match = findRootMatch(name);
                return `    • ${name} ${range} -> ${match?.version ?? 'uninstalled'}`;
              }),
            ]
          : []),
      ];
      appendLog({
        command: trimmed,
        status: 'info',
        output: lines.length === 1 ? [lines[0], '  (no dependencies)'] : lines,
      });
      return;
    }

    if (sub === 'update' || sub === 'up' || sub === 'upgrade') {
      if (!resolved?.lockfile) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: no sage.lock found. Run "sage install" first.'],
        });
        return;
      }
      const useLatest = args.includes('--latest');
      const interactive = args.includes('-i') || args.includes('--interactive');
      const targetFilter = new Set(args.slice(1).filter((a) => !a.startsWith('-')));
      try {
        const res = await fetch('/api/sage/outdated', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ packageJson, lockfile: resolved.lockfile }),
        });
        const data = (await res.json()) as { items?: OutdatedPackageItem[]; error?: string };
        if (!res.ok) throw new Error(data.error || 'Update check failed');
        if (interactive) {
          const candidates = (data.items ?? []).filter((i) => i.current !== i.latest);
          appendLog({
            command: trimmed,
            status: 'info',
            output:
              candidates.length === 0
                ? ['All packages are already up to date.']
                : [
                    `Interactive upgrade candidates (${candidates.length}):`,
                    ...candidates.map(
                      (c) => `• ${c.name} (${c.section}): ${c.current} -> wanted ${c.wanted} / latest ${c.latest}`,
                    ),
                    '',
                    'Run `sage update <pkg> --latest` or open Enterprise -> Outdated, Overrides & Patches to cherry-pick upgrades (native CLI prompts interactively).',
                  ],
          });
          return;
        }
        const nextPkg: PackageJson = {
          ...packageJson,
          dependencies: { ...packageJson.dependencies },
          devDependencies: { ...packageJson.devDependencies },
        };
        let changed = 0;
        for (const item of data.items ?? []) {
          if (targetFilter.size > 0 && !targetFilter.has(item.name)) continue;
          const targetVer = useLatest ? item.latest : item.wanted;
          if (targetVer && targetVer !== 'missing' && targetVer !== item.current) {
            if (useLatest) {
              const nextRange = `^${targetVer}`;
              if (item.section === 'devDependencies') nextPkg.devDependencies[item.name] = nextRange;
              else nextPkg.dependencies[item.name] = nextRange;
            }
            changed += 1;
          }
        }
        if (changed === 0 && targetFilter.size === 0) {
          appendLog({
            command: trimmed,
            status: 'success',
            output: [
              useLatest
                ? 'All packages are already at their latest versions.'
                : 'All packages are already at their latest SemVer-compatible versions (pass --latest to upgrade across majors).',
            ],
          });
        } else {
          await executeResolve(nextPkg, { commandLabel: trimmed });
        }
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Update failed'}`],
        });
      }
      return;
    }

    const execTypeScriptEntry = async (file: string, scriptArgs: string[]) => {
      try {
        const res = await fetch('/api/sage/exec-ts', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ packageJson, file, args: scriptArgs }),
        });
        const data = (await res.json()) as TsExecResult & { error?: string };
        if (!res.ok) throw new Error(data.error || 'TypeScript execution failed');
        const lines: string[] = [
          `ts-run ${data.file} (transpiled ${data.transpileMs}ms · executed ${data.durationMs}ms · exit ${data.exitCode})`,
          ...(data.stdout ? [data.stdout] : []),
          ...(data.stderr ? [data.stderr] : []),
        ];
        appendLog({
          command: trimmed,
          status: data.exitCode === 0 ? 'success' : 'error',
          durationMs: data.durationMs,
          output: lines,
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'TypeScript execution failed'}`],
        });
      }
    };

    if (/\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i.test(sub)) {
      await execTypeScriptEntry(sub, args.slice(1));
      return;
    }

    if (sub === 'run' || sub === 'r') {
      const rest = args.slice(1);
      const isRecursive = rest.includes('-r') || rest.includes('--recursive');
      const parallel = rest.includes('--parallel');
      const remoteCache = rest.includes('--remote-cache');
      const cache = rest.includes('--cache') || remoteCache;
      let filterPattern = '';
      let sinceRef = '';
      let scriptName = '';
      const extraArgs: string[] = [];
      for (let i = 0; i < rest.length; i += 1) {
        const token = rest[i];
        if (
          !scriptName &&
          (token === '-r' ||
            token === '--recursive' ||
            token === '--parallel' ||
            token === '--cache' ||
            token === '--remote-cache')
        ) {
          continue;
        }
        if (!scriptName && token === '--filter' && rest[i + 1]) {
          filterPattern = rest[i + 1];
          i += 1;
          continue;
        }
        if (!scriptName && token.startsWith('--filter=')) {
          filterPattern = token.slice('--filter='.length);
          continue;
        }
        if (!scriptName && token === '--since' && rest[i + 1]) {
          sinceRef = rest[i + 1];
          i += 1;
          continue;
        }
        if (!scriptName && token.startsWith('--since=')) {
          sinceRef = token.slice('--since='.length);
          continue;
        }
        if (!token.startsWith('-') && !scriptName) {
          scriptName = token;
          continue;
        }
        if (scriptName) {
          extraArgs.push(token);
        }
      }

      if (!scriptName) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [
            'error: usage: sage run <file.ts|script> | sage run -r [--parallel] [--cache] [--remote-cache] [--since <ref>] [--filter <pat>] <script>',
          ],
        });
        return;
      }

      if (
        !isRecursive &&
        !filterPattern &&
        !parallel &&
        !cache &&
        !sinceRef &&
        /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i.test(scriptName)
      ) {
        await execTypeScriptEntry(scriptName, extraArgs);
        return;
      }

      if (isRecursive || filterPattern || parallel || cache || sinceRef) {
        try {
          const res = await fetch('/api/sage/run-recursive', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              packageJson,
              scriptName,
              filter: filterPattern || undefined,
              parallel,
              cache,
              remoteCache,
              since: sinceRef || undefined,
            }),
          });
          const data = (await res.json()) as RecursiveScriptResult & { error?: string };
          if (!res.ok) throw new Error(data.error || 'Recursive script runner failed');
          let failedCount = 0;
          let totalDurationMs = 0;
          const modeTags = [
            data.parallel ? 'parallel' : 'serial',
            data.remoteCache ? 'remote-cache' : data.cache ? 'cached' : 'uncached',
            ...(data.since ? [`since ${data.since}`] : []),
          ].join(', ');
          const lines: string[] = [
            `Topological order (${modeTags}): ${data.executionOrder.join(' -> ') || '(none)'}`,
            ...(data.since
              ? [
                  `Git-affected packages (${data.affectedWorkspaces?.length ?? 0}): ${
                    data.affectedWorkspaces?.join(', ') || '(none)'
                  }`,
                ]
              : []),
          ];
          for (const r of data.results) {
            if (r.skipped) {
              lines.push(
                `> ${r.workspaceName} (${r.relPath}) — skipped (${r.skipReason ?? `no "${scriptName}" script`})`,
              );
              continue;
            }
            for (const step of r.steps) {
              totalDurationMs += step.durationMs;
              if (step.exitCode !== 0) failedCount += 1;
              lines.push(
                `> ${r.workspaceName} (${r.relPath}) · ${step.name}: exit ${step.exitCode} · ${step.durationMs}ms${r.cached ? ` [${r.cacheSource ?? 'local'} cache hit]` : ''}`,
              );
              if (step.stdout) lines.push(step.stdout);
              if (step.stderr) lines.push(step.stderr);
            }
          }
          appendLog({
            command: trimmed,
            status: failedCount > 0 ? 'error' : 'success',
            durationMs: totalDurationMs,
            output: lines,
          });
        } catch (err) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: [`error: ${err instanceof Error ? err.message : 'Recursive script failed'}`],
          });
        }
        return;
      }

      try {
        const res = await fetch('/api/sage/run-script', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ packageJson, scriptName, extraArgs }),
        });
        const data = (await res.json()) as {
          executedSteps?: ScriptStepResult[];
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'Script failed');
        const steps = data.executedSteps ?? [];
        const lines: string[] = [];
        let failed = false;
        for (const step of steps) {
          lines.push(`> ${step.name}: ${step.command} (exit ${step.exitCode}, ${step.durationMs}ms)`);
          if (step.stdout) lines.push(step.stdout);
          if (step.stderr) lines.push(step.stderr);
          if (step.exitCode !== 0) failed = true;
        }
        appendLog({
          command: trimmed,
          status: failed ? 'error' : 'success',
          output: lines,
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Script failed'}`],
        });
      }
      return;
    }

    if (sub === 'dlx' || sub === 'x') {
      const spec = args[1];
      if (!spec) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: usage: sage dlx <pkg[@version]> [args...]'],
        });
        return;
      }
      try {
        const res = await fetch('/api/sage/dlx', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ spec, args: args.slice(2) }),
        });
        const data = (await res.json()) as DlxResult & { error?: string };
        if (!res.ok) throw new Error(data.error || 'dlx execution failed');
        const lines = [
          `dlx ${data.packageName}@${data.version} · bin: ${data.binName} · exit ${data.exitCode} (${data.durationMs}ms)`,
          ...(data.stdout ? [data.stdout] : []),
          ...(data.stderr ? [data.stderr] : []),
        ];
        appendLog({
          command: trimmed,
          status: data.exitCode === 0 ? 'success' : 'error',
          durationMs: data.durationMs,
          output: lines,
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'dlx failed'}`],
        });
      }
      return;
    }

    if (sub === 'pack') {
      try {
        const res = await fetch('/api/sage/pack', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ packageJson }),
        });
        const data = (await res.json()) as PackResult & { error?: string };
        if (!res.ok) throw new Error(data.error || 'Pack failed');
        appendLog({
          command: trimmed,
          status: 'success',
          output: [
            `Packed ${data.filename} (${formatBytes(data.tarballSize)} · ${data.fileCount} files)`,
            `Integrity: ${data.integrity}`,
          ],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Pack failed'}`],
        });
      }
      return;
    }

    if (sub === 'publish') {
      const live = args.includes('--live');
      const recursive = args.includes('-r') || args.includes('--recursive');
      const tagIdx = args.indexOf('--tag');
      const tag = tagIdx !== -1 && args[tagIdx + 1] ? args[tagIdx + 1] : 'latest';
      const bumpIdx = args.indexOf('--bump');
      const bumpRaw = bumpIdx !== -1 && args[bumpIdx + 1] ? args[bumpIdx + 1] : 'patch';
      const bump = bumpRaw === 'minor' || bumpRaw === 'major' ? bumpRaw : 'patch';
      const otpIdx = args.indexOf('--otp');
      const otpEq = args.find((a) => a.startsWith('--otp='));
      const otp = otpIdx !== -1 && args[otpIdx + 1] ? args[otpIdx + 1] : otpEq?.slice('--otp='.length);

      if (recursive) {
        try {
          const res = await fetch('/api/sage/release-monorepo', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ packageJson, bump, tag, dryRun: !live }),
          });
          const data = (await res.json()) as MonorepoReleaseReport & { error?: string };
          if (!res.ok) throw new Error(data.error || 'Monorepo release failed');
          appendLog({
            command: trimmed,
            status: 'success',
            output: [
              `Monorepo release order (${data.bump}): ${data.executionOrder.join(' -> ')}`,
              ...data.steps.map(
                (s) =>
                  `• ${s.name} ${s.previousVersion} -> ${s.nextVersion} (${s.filename}, ${formatBytes(s.tarballSize)}): ${s.message}`,
              ),
            ],
          });
        } catch (err) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: [`error: ${err instanceof Error ? err.message : 'Monorepo release failed'}`],
          });
        }
        return;
      }

      try {
        const res = await fetch('/api/sage/publish', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ packageJson, tag, dryRun: !live, otp }),
        });
        const data = (await res.json()) as PublishResult & { error?: string };
        if (!res.ok) throw new Error(data.error || 'Publish failed');
        appendLog({
          command: trimmed,
          status: data.published || data.dryRun ? 'success' : 'error',
          output: [
            `${data.dryRun ? '[dry-run]' : data.otpRequired ? '[2fa-otp]' : '[live]'} ${data.packageName}@${data.version} -> ${data.registryUrl} (tag: ${data.tag})`,
            data.message,
          ],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Publish failed'}`],
        });
      }
      return;
    }

    if (sub === 'whoami') {
      try {
        const res = await fetch(`/api/sage/whoami?project=${encodeURIComponent(packageJson.name)}`);
        const data = (await res.json()) as {
          registryUrl: string;
          username: string | null;
          authenticated: boolean;
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'Whoami failed');
        appendLog({
          command: trimmed,
          status: data.authenticated ? 'success' : 'info',
          output: data.authenticated
            ? [`Authenticated as "${data.username}" on ${data.registryUrl}`]
            : [
                `Not logged in to ${data.registryUrl}.`,
                'Configure //registry.npmjs.org/:_authToken=${NODE_AUTH_TOKEN} in Enterprise -> .npmrc or run `sage login` in native CLI.',
              ],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Whoami failed'}`],
        });
      }
      return;
    }

    if (sub === 'login') {
      appendLog({
        command: trimmed,
        status: 'info',
        output: [
          'For security, browser sessions never store registry tokens in localStorage.',
          'Configure auth tokens via Enterprise -> .npmrc (e.g. //registry.npmjs.org/:_authToken=${NODE_AUTH_TOKEN}) or run `sage login` in the native Rust CLI (~/.npmrc, chmod 0600).',
        ],
      });
      return;
    }

    if (sub === 'approve-builds') {
      if (!resolved?.lockfile) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: no sage.lock found. Run "sage install" first.'],
        });
        return;
      }
      const approveAll = args.includes('--all');
      const pkgs = args.slice(1).filter((a) => !a.startsWith('-'));
      if (!approveAll && pkgs.length === 0) {
        const untrusted = Array.from(
          new Set(
            Object.values(resolved.lockfile.packages)
              .filter(
                (p) =>
                  p.hasInstallScript && !(packageJson.trustedDependencies ?? []).includes(p.name),
              )
              .map((p) => p.name),
          ),
        );
        appendLog({
          command: trimmed,
          status: 'info',
          output:
            untrusted.length === 0
              ? ['All installed packages with build scripts are already trusted.']
              : [
                  `Untrusted packages declaring install scripts: ${untrusted.join(', ')}`,
                  'Run `sage approve-builds --all` or `sage approve-builds <pkg...>` to trust and execute them.',
                ],
        });
        return;
      }
      try {
        const res = await fetch('/api/sage/approve-builds', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            packageJson,
            lockfile: resolved.lockfile,
            packages: pkgs,
            all: approveAll,
          }),
        });
        const data = (await res.json()) as {
          packageJson: PackageJson;
          newlyTrusted: string[];
          trustedDependencies: string[];
          lifecycleLogs: Array<{ packageKey: string; script: string; exitCode: number; output: string }>;
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'Approve builds failed');
        setPackageJson(data.packageJson);
        appendLog({
          command: trimmed,
          status: 'success',
          output: [
            data.newlyTrusted.length > 0
              ? `Trusted lifecycle scripts for: ${data.newlyTrusted.join(', ')}`
              : 'No new untrusted packages needed approval.',
            ...data.lifecycleLogs.map(
              (l) => `lifecycle ${l.packageKey} (${l.script}): exit ${l.exitCode}${l.output ? ` — ${l.output}` : ''}`,
            ),
          ],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Approve builds failed'}`],
        });
      }
      return;
    }

    if (sub === 'completions') {
      const shell = args[1] || 'zsh';
      appendLog({
        command: trimmed,
        status: 'info',
        output: [
          `Native Rust CLI generates ${shell} completions directly via clap_complete:`,
          `  sage completions ${shell}`,
        ],
      });
      return;
    }

    if (sub === 'verify-provenance' || sub === 'provenance') {
      if (!resolved?.lockfile) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: no sage.lock found. Run "sage install" first.'],
        });
        return;
      }
      try {
        const res = await fetch('/api/sage/verify-provenance', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ packageJson, lockfile: resolved.lockfile, limit: 12 }),
        });
        const report = (await res.json()) as ProvenanceVerifyReport & { error?: string };
        if (!res.ok) throw new Error(report.error || 'Provenance verification failed');
        appendLog({
          command: trimmed,
          status: report.verifiedCount > 0 || report.signatureVerifiedCount > 0 ? 'success' : 'info',
          output: [
            `Verified ${report.totalPackages} packages: ${report.verifiedCount} Sigstore SLSA, ${report.signatureVerifiedCount} ECDSA signatures.`,
            ...report.items.map(
              (i) =>
                `• ${i.packageKey} [${i.status}]${i.rekorLogIndex ? ` Rekor #${i.rekorLogIndex}` : ''}${i.signatureKeyId ? ` key=${i.signatureKeyId}` : ''} — ${i.detail}`,
            ),
          ],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Provenance verification failed'}`],
        });
      }
      return;
    }

    if (sub === 'sarif') {
      if (!resolved?.lockfile) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: no sage.lock found. Run "sage install" first.'],
        });
        return;
      }
      try {
        const res = await fetch('/api/sage/sarif', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ packageJson, lockfile: resolved.lockfile }),
        });
        const data = (await res.json()) as {
          sarif?: { version?: string; runs?: Array<{ results?: unknown[] }> };
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'SARIF generation failed');
        const count = data.sarif?.runs?.[0]?.results?.length ?? 0;
        appendLog({
          command: trimmed,
          status: 'success',
          output: [
            `Generated SARIF v${data.sarif?.version ?? '2.1.0'} report with ${count} findings.`,
            'Open "Enterprise & Audit" -> "Security, License & SBOM" to download .sarif.json.',
          ],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'SARIF generation failed'}`],
        });
      }
      return;
    }

    if (sub === 'peer-audit') {
      if (!resolved?.lockfile) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: no sage.lock found. Run "sage install" first.'],
        });
        return;
      }
      try {
        const res = await fetch('/api/sage/peer-audit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ lockfile: resolved.lockfile }),
        });
        const report = (await res.json()) as PeerAuditReport & { error?: string };
        if (!res.ok) throw new Error(report.error || 'Peer audit failed');
        appendLog({
          command: trimmed,
          status: report.ok ? 'success' : 'error',
          output: report.ok
            ? [`Peer dependency graph clean (${report.totalChecks} constraints checked).`]
            : [
                `${report.conflictCount} peer dependency conflicts detected:`,
                ...report.conflicts.map(
                  (c) =>
                    `• ${c.requester} requires ${c.peerName}@${c.requiredRange} (${c.installedVersion ?? 'missing'})`,
                ),
              ],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Peer audit failed'}`],
        });
      }
      return;
    }

    if (sub === 'dedupe') {
      if (!resolved?.lockfile) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: no sage.lock found. Run "sage install" first.'],
        });
        return;
      }
      try {
        const res = await fetch('/api/sage/dedupe', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ packageJson, lockfile: resolved.lockfile }),
        });
        const report = (await res.json()) as DedupeReport & { error?: string };
        if (!res.ok) throw new Error(report.error || 'Dedupe failed');
        if (report.consolidatedCount > 0 && report.lockfile) {
          setResolved((prev) => (prev ? { ...prev, lockfile: report.lockfile } : prev));
        }
        appendLog({
          command: trimmed,
          status: 'success',
          output:
            report.consolidatedCount === 0
              ? ['sage.lock is already deduplicated (0 duplicate SemVer entries).']
              : [
                  `Consolidated ${report.consolidatedCount} duplicate SemVer entries (saved ${formatBytes(report.savedBytes)}):`,
                  ...report.removedKeys.map((k) => `• Removed duplicate ${k}`),
                ],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Dedupe failed'}`],
        });
      }
      return;
    }

    if (sub === 'patch') {
      const spec = args[1];
      if (!spec) {
        appendLog({
          command: trimmed,
          status: 'info',
          output: [
            'Usage: sage patch <pkg@version> [file=<relpath> find=<text> replace=<text>]',
            '2-step flow: `sage patch <pkg@ver>` then `sage patch-commit node_modules/.sage/patches-work/<pkg@ver>`',
          ],
        });
        return;
      }
      const atIdx = spec.lastIndexOf('@');
      if (atIdx <= 0) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: specify package and exact version, e.g. sage patch chalk@5.6.2'],
        });
        return;
      }
      const kv: Record<string, string> = {};
      for (const token of args.slice(2)) {
        const eq = token.indexOf('=');
        if (eq > 0) kv[token.slice(0, eq)] = token.slice(eq + 1);
      }
      if (!kv.find) {
        try {
          const res = await fetch('/api/sage/patch-prepare', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ packageJson, pkgKey: spec }),
          });
          const data = (await res.json()) as {
            pkgKey: string;
            editRelPath: string;
            error?: string;
          };
          if (!res.ok) throw new Error(data.error || 'Patch prepare failed');
          appendLog({
            command: trimmed,
            status: 'success',
            output: [
              `Prepared editable copy at: ${data.editRelPath}`,
              `Edit files there (or pass inline file=... find=... replace=...), then commit with:`,
              `  sage patch-commit ${data.editRelPath}`,
            ],
          });
        } catch (err) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: [`error: ${err instanceof Error ? err.message : 'Patch prepare failed'}`],
          });
        }
        return;
      }
      try {
        const res = await fetch('/api/sage/patch', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            packageJson,
            pkgKey: spec,
            relFile: kv.file || 'package.json',
            findText: kv.find,
            replaceText: kv.replace ?? '',
          }),
        });
        const data = (await res.json()) as {
          patchRelPath?: string;
          patchContent?: string;
          packageJson?: PackageJson;
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'Patch failed');
        if (data.packageJson) {
          await executeResolve(data.packageJson, { commandLabel: trimmed });
        } else if (data.patchRelPath) {
          await executeResolve(
            {
              ...packageJson,
              patchedDependencies: {
                ...(packageJson.patchedDependencies ?? {}),
                [spec]: data.patchRelPath,
              },
            },
            { commandLabel: trimmed },
          );
        }
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Patch failed'}`],
        });
      }
      return;
    }

    if (sub === 'patch-commit') {
      const editPath = args[1];
      if (!editPath) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: usage: sage patch-commit <edit-dir-or-pkg@ver>'],
        });
        return;
      }
      try {
        const res = await fetch('/api/sage/patch-commit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ packageJson, editPath }),
        });
        const data = (await res.json()) as {
          pkgKey: string;
          patchRelPath: string;
          packageJson: PackageJson;
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'Patch commit failed');
        await executeResolve(data.packageJson, { commandLabel: trimmed });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Patch commit failed'}`],
        });
      }
      return;
    }

    if (sub === 'import') {
      appendLog({
        command: trimmed,
        status: 'info',
        output: [
          'Open "Enterprise & Audit" -> "dlx, Pack & Import" to paste package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lock and convert it into sage.lock.',
        ],
      });
      return;
    }

    if (sub === 'licenses' || sub === 'sbom' || sub === 'policy') {
      if (!resolved?.lockfile) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: no sage.lock found. Run "sage install" first.'],
        });
        return;
      }
      const denyIdx = args.indexOf('--deny');
      const denyRaw = denyIdx !== -1 && args[denyIdx + 1] ? args[denyIdx + 1] : '';
      if (sub === 'policy' || denyRaw) {
        const deny = denyRaw
          ? denyRaw.split(',').map((s) => s.trim()).filter(Boolean)
          : (packageJson.licensePolicy?.deny ?? ['GPL-3.0', 'AGPL-3.0']);
        try {
          const res = await fetch('/api/sage/policy-check', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              packageJson,
              lockfile: resolved.lockfile,
              deny,
            }),
          });
          const report = (await res.json()) as PolicyCheckReport & { error?: string };
          if (!res.ok) throw new Error(report.error || 'Policy check failed');
          appendLog({
            command: trimmed,
            status: report.ok ? 'success' : 'error',
            output: [
              `Policy Gate: ${report.ok ? 'PASSED' : 'BLOCKED'} · ${report.totalPackages} pkgs · ${report.integrityVerifiedCount} SRI ok · ${report.provenanceVerifiedCount} provenance`,
              ...report.violations.map((v) => `• [${v.license}] ${v.packageKey}: ${v.reason}`),
            ],
          });
        } catch (err) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: [`error: ${err instanceof Error ? err.message : 'Policy check failed'}`],
          });
        }
        return;
      }
      try {
        const res = await fetch('/api/sage/sbom', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ packageJson, lockfile: resolved.lockfile }),
        });
        const data = (await res.json()) as {
          licenseCounts: Record<string, number>;
          sbom: { components?: unknown[]; bomFormat?: string; specVersion?: string };
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'SBOM generation failed');
        if (sub === 'licenses') {
          appendLog({
            command: trimmed,
            status: 'success',
            output: Object.entries(data.licenseCounts)
              .sort((a, b) => b[1] - a[1])
              .map(([lic, count]) => `• ${lic}: ${count} packages`),
          });
        } else {
          appendLog({
            command: trimmed,
            status: 'success',
            output: [
              `Generated ${data.sbom.bomFormat} v${data.sbom.specVersion} SBOM with ${data.sbom.components?.length ?? 0} components.`,
              'Open "Enterprise & Audit" -> "Security, License & SBOM" to download full JSON.',
            ],
          });
        }
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Failed'}`],
        });
      }
      return;
    }

    if (sub === 'ci' || ((sub === 'install' || sub === 'i') && args.includes('--frozen-lockfile'))) {
      const lockfileMode = parseLockfileModeFlag(args);
      try {
        const res = await fetch('/api/sage/ci-check', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            packageJson,
            lockfile: lockfileMode === 'auto' || lockfileMode === 'sage' ? resolved?.lockfile : undefined,
            lockfileMode,
          }),
        });
        const data = (await res.json()) as {
          ok: boolean;
          lockfileSource?: string;
          driftReasons: string[];
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'CI check failed');
        if (!data.ok) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: [
              `error: frozen-lockfile verification failed (${data.lockfileSource ?? lockfileMode}):`,
              ...data.driftReasons,
            ],
          });
        } else {
          appendLog({
            command: trimmed,
            status: 'success',
            output: [
              `Frozen lockfile verified (${data.lockfileSource ?? 'sage.lock'}: 0 drift between package.json and exact lockfile edges).`,
            ],
          });
        }
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'CI check failed'}`],
        });
      }
      return;
    }

    if (sub === 'create') {
      const kind = args[1]?.toLowerCase() === 'monorepo' ? 'monorepo' : 'monorepo';
      const targetName =
        args[1]?.toLowerCase() === 'monorepo' ? (args[2] || 'acme-monorepo') : (args[1] || 'acme-monorepo');
      if (kind === 'monorepo') {
        try {
          const started = performance.now();
          const res = await fetch('/api/sage/create-monorepo', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: targetName }),
          });
          const data = (await res.json()) as {
            name: string;
            packageJson: PackageJson;
            createdFiles: string[];
            workspaces: WorkspaceSubPackage[];
            error?: string;
          };
          if (!res.ok) throw new Error(data.error || 'Monorepo scaffold failed');
          const durationMs = Math.round(performance.now() - started);
          await executeResolve(data.packageJson, { commandLabel: trimmed });
          appendLog({
            command: `scaffold ${data.name}`,
            status: 'success',
            durationMs,
            output: [
              `Created full monorepo "${data.name}" (${data.createdFiles.length} files):`,
              ...data.workspaces.map((w) => `  • ${w.name} (${w.relPath})`),
              '',
              'Try: `sage workspace list` or `sage run -r --parallel --remote-cache build`',
            ],
          });
        } catch (err) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: [`error: ${err instanceof Error ? err.message : 'Monorepo scaffold failed'}`],
          });
        }
        return;
      }
    }

    if (sub === 'workspace' || sub === 'ws') {
      const action = args[1] || 'show';
      if (action === 'init') {
        try {
          const res = await fetch('/api/sage/workspace-yaml/init', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ project: packageJson.name, packageJson }),
          });
          const data = (await res.json()) as WorkspaceYamlState & { error?: string };
          if (!res.ok) throw new Error(data.error || 'Failed creating sage-workspace.yaml');
          setResolved((prev) => (prev ? { ...prev, workspaceYaml: data } : prev));
          appendLog({
            command: trimmed,
            status: 'success',
            output: [
              `Created sage-workspace.yaml for "${packageJson.name}"`,
              `  packages: ${data.config.packages.join(', ')}`,
              `  catalog entries: ${Object.keys(data.config.catalog).length}`,
              'Open "Manifest & Lockfile" -> "sage-workspace.yaml" to customize globs, catalogs, and policies.',
            ],
          });
        } catch (err) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: [`error: ${err instanceof Error ? err.message : 'Workspace init failed'}`],
          });
        }
        return;
      }
      if (action === 'add') {
        const rest = args.slice(2);
        const nameIdx = rest.indexOf('--name');
        const customName = nameIdx !== -1 && rest[nameIdx + 1] ? rest[nameIdx + 1] : undefined;
        const kind = rest.includes('--app') ? 'app' : rest.includes('--lib') ? 'lib' : undefined;
        const relPath = rest.find(
          (tok, idx) => !tok.startsWith('-') && !(nameIdx !== -1 && idx === nameIdx + 1),
        );
        if (!relPath) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: ['error: usage: sage workspace add <packages/auth|apps/api> [--name @acme/auth] [--app|--lib]'],
          });
          return;
        }
        try {
          const res = await fetch('/api/sage/workspace/add', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ packageJson, relPath, name: customName, kind }),
          });
          const data = (await res.json()) as {
            createdPackage: WorkspaceSubPackage;
            rootPackageJson: PackageJson;
            createdFiles: string[];
            error?: string;
          };
          if (!res.ok) throw new Error(data.error || 'Failed adding workspace');
          await executeResolve(data.rootPackageJson, { commandLabel: trimmed });
          appendLog({
            command: `workspace add ${data.createdPackage.name}`,
            status: 'success',
            output: [
              `Added workspace ${data.createdPackage.name} at ${data.createdPackage.relPath}`,
              ...data.createdFiles.map((f) => `  + ${f}`),
            ],
          });
        } catch (err) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: [`error: ${err instanceof Error ? err.message : 'Workspace add failed'}`],
          });
        }
        return;
      }
      if (action === 'list' || action === 'ls' || action === 'graph') {
        const subs = resolved?.workspaces ?? [];
        if (subs.length === 0) {
          appendLog({
            command: trimmed,
            status: 'info',
            output: ['No workspace packages found. Run `sage create monorepo acme-repo` or `sage workspace add packages/core`.'],
          });
          return;
        }
        appendLog({
          command: trimmed,
          status: 'success',
          output: subs.map((w) => {
            const deps = Object.entries(w.dependencies ?? {})
              .map(([d, v]) => `${d}@${v}`)
              .join(', ');
            return `• ${w.name}@${w.version} (${w.relPath})${deps ? ` -> [${deps}]` : ''}`;
          }),
        });
        return;
      }
      try {
        const res = await fetch(
          `/api/sage/workspace-yaml?project=${encodeURIComponent(packageJson.name || 'sage-starter')}`,
        );
        const data = (await res.json()) as WorkspaceYamlState & { error?: string };
        if (!res.ok) throw new Error(data.error || 'Failed reading sage-workspace.yaml');
        appendLog({
          command: trimmed,
          status: 'info',
          output: [
            `${data.filename} (${data.exists ? 'active on disk' : 'template — run "sage workspace init" to write'}):`,
            ...data.rawText.trimEnd().split('\n'),
          ],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Failed reading workspace config'}`],
        });
      }
      return;
    }

    if (sub === 'init') {
      const nameIdx = args.indexOf('--name');
      const newName =
        nameIdx !== -1 && args[nameIdx + 1] ? args[nameIdx + 1] : 'my-sage-app';
      const withWorkspace = args.includes('--workspace') || args.includes('-w');
      const fresh: PackageJson = {
        name: newName,
        version: '0.1.0',
        license: 'MIT',
        ...(withWorkspace ? { workspaces: ['packages/*', 'apps/*'] } : {}),
        scripts: {
          test: 'sage test',
          lint: 'sage lint',
          format: 'sage fmt',
        },
        dependencies: {},
        devDependencies: {},
      };
      setPackageJson(fresh);
      setResolved(null);
      setProgress(null);
      setTestSummary(null);
      setLiveCases([]);
      if (withWorkspace) {
        try {
          await fetch('/api/sage/workspace-yaml/init', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ project: fresh.name, packageJson: fresh }),
          });
        } catch {
          // Ignore workspace scaffold error
        }
      }
      appendLog({
        command: trimmed,
        status: 'success',
        output: [
          `Created package.json for "${newName}"`,
          ...(withWorkspace ? ['Created sage-workspace.yaml'] : []),
        ],
      });
      return;
    }

    if (sub === 'add' || sub === 'a' || sub === 'i' || sub === 'install') {
      const offline = args.includes('--offline');
      const prod = args.includes('--prod') || args.includes('--omit=dev');
      const shamefullyHoist = args.includes('--shamefully-hoist');
      const refresh = args.includes('--refresh');
      const lockfileMode = parseLockfileModeFlag(args);
      let isDev = false;
      let filterWs = '';
      const specs: string[] = [];
      const restArgs = args.slice(1);
      for (let i = 0; i < restArgs.length; i += 1) {
        const arg = restArgs[i];
        if (arg === '-D' || arg === '--save-dev') {
          isDev = true;
        } else if (arg === '--filter' && restArgs[i + 1]) {
          filterWs = restArgs[i + 1];
          i += 1;
        } else if (arg.startsWith('--filter=')) {
          filterWs = arg.slice('--filter='.length);
        } else if (arg === '--lockfile' && restArgs[i + 1]) {
          i += 1;
        } else if (!arg.startsWith('-')) {
          specs.push(arg);
        }
      }

      if (specs.length === 0) {
        await executeResolve(packageJson, {
          offline,
          prod,
          shamefullyHoist,
          refresh,
          lockfileMode,
          lockfile: resolved?.lockfile,
          commandLabel: trimmed,
        });
        return;
      }

      await executeResolve(packageJson, {
        add: specs.map((spec) => ({ spec, dev: isDev })),
        filter: filterWs || undefined,
        offline,
        prod,
        shamefullyHoist,
        refresh,
        lockfileMode,
        lockfile: resolved?.lockfile,
        commandLabel: trimmed,
      });
      return;
    }

    if (sub === 'remove' || sub === 'rm' || sub === 'uninstall' || sub === 'un') {
      let filterWs = '';
      const names: string[] = [];
      const restArgs = args.slice(1);
      for (let i = 0; i < restArgs.length; i += 1) {
        const arg = restArgs[i];
        if (arg === '--filter' && restArgs[i + 1]) {
          filterWs = restArgs[i + 1];
          i += 1;
        } else if (arg.startsWith('--filter=')) {
          filterWs = arg.slice('--filter='.length);
        } else if (!arg.startsWith('-')) {
          names.push(arg);
        }
      }
      if (names.length === 0) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: specify at least one package name to remove'],
        });
        return;
      }
      await executeResolve(packageJson, {
        remove: names,
        filter: filterWs || undefined,
        commandLabel: trimmed,
      });
      return;
    }

    if (sub === 'tree') {
      if (!resolved) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: no sage.lock found. Run "sage install" first.'],
        });
        return;
      }
      appendLog({
        command: trimmed,
        status: 'success',
        output: buildAsciiTree(packageJson, resolved.lockfile),
      });
      return;
    }

    if (sub === 'why') {
      const target = args[1];
      if (!target) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: usage: sage why <package>'],
        });
        return;
      }
      if (!resolved) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: no sage.lock found. Run "sage install" first.'],
        });
        return;
      }
      const paths = findWhyPaths(packageJson, resolved.lockfile, target);
      appendLog({
        command: trimmed,
        status: paths.length > 0 ? 'success' : 'info',
        output:
          paths.length > 0
            ? paths.map((p) => p.join(' -> '))
            : [`Package "${target}" is not in the dependency graph.`],
      });
      return;
    }

    if (sub === 'store') {
      const action = args[1] || 'status';
      if (action === 'path') {
        appendLog({
          command: trimmed,
          status: 'success',
          output: ['~/.sage/store/v1'],
        });
      } else if (action === 'prune') {
        await handlePruneStore(trimmed);
      } else if (action === 'gc') {
        try {
          const res = await fetch('/api/sage/store-gc', { method: 'POST' });
          const data = (await res.json()) as {
            removed: number;
            freedBytes: number;
            kept: number;
            error?: string;
          };
          if (!res.ok) throw new Error(data.error || 'Store GC failed');
          appendLog({
            command: trimmed,
            status: 'success',
            output: [
              `Garbage-collected ${data.removed} unreferenced store package(s) (${formatBytes(data.freedBytes)} freed, ${data.kept} referenced kept).`,
            ],
          });
        } catch (err) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: [`error: ${err instanceof Error ? err.message : 'GC failed'}`],
          });
        }
      } else if (action === 'status') {
        try {
          const res = await fetch('/api/sage/store-status');
          const data = await res.json();
          appendLog({
            command: trimmed,
            status: 'success',
            output: [
              `Store path: ${data.storePath}`,
              `Cached packages on disk: ${data.packageCount}`,
              `Global store disk usage: ${formatBytes(data.totalBytes)}`,
            ],
          });
        } catch (err) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: [`error: ${err instanceof Error ? err.message : 'Status check failed'}`],
          });
        }
      } else {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: unknown store subcommand "${action}"`],
        });
      }
      return;
    }

    if (sub === 'cache') {
      const action = (args[1] || 'status').toLowerCase();
      if (action === 'clean' || action === 'clear' || action === 'purge') {
        try {
          const res = await fetch('/api/sage/remote-cache', { method: 'DELETE' });
          const data = (await res.json()) as { removed?: number; error?: string };
          if (!res.ok) throw new Error(data.error || 'Failed purging remote cache');
          appendLog({
            command: trimmed,
            status: 'success',
            output: [`Purged ${data.removed ?? 0} remote CI task cache artifact(s).`],
          });
        } catch (err) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: [`error: ${err instanceof Error ? err.message : 'Remote cache purge failed'}`],
          });
        }
        return;
      }
      try {
        const res = await fetch('/api/sage/remote-cache');
        const data = (await res.json()) as {
          entries: RemoteCacheEntry[];
          totalBytes: number;
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'Failed reading remote cache');
        appendLog({
          command: trimmed,
          status: 'info',
          output:
            data.entries.length === 0
              ? ['Remote CI task cache is empty. Run `sage run -r --remote-cache build` to populate.']
              : [
                  `Remote CI task cache: ${data.entries.length} entry/entries · ${formatBytes(data.totalBytes)}`,
                  ...data.entries.map(
                    (e) =>
                      `  • ${e.workspaceName} (${e.scriptName}) · ${e.hash.slice(-14)} · ${formatBytes(e.sizeBytes)} · ${e.hits} hit(s)`,
                  ),
                ],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Cache status failed'}`],
        });
      }
      return;
    }

    if (sub === 'ps') {
      try {
        const res = await fetch('/api/sage/dev-servers');
        const data = (await res.json()) as { servers?: ManagedDevServerSnapshot[] };
        const servers = data.servers ?? [];
        appendLog({
          command: trimmed,
          status: 'info',
          output:
            servers.length === 0
              ? ['No managed dev servers running. Start one with `sage dev --port 5173`.']
              : servers.map(
                  (s) =>
                    `• ${s.id} · ${s.projectName} (${s.scriptName}) · ${s.status.toUpperCase()} · ${s.url} · pid ${s.pid ?? '—'}`,
                ),
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Failed listing dev servers'}`],
        });
      }
      return;
    }

    if (sub === 'stop') {
      const target = args[1];
      if (!target) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: ['error: usage: sage stop <server-id|port|all>'],
        });
        return;
      }
      try {
        const listRes = await fetch('/api/sage/dev-servers');
        const listData = (await listRes.json()) as { servers?: ManagedDevServerSnapshot[] };
        const servers = listData.servers ?? [];
        const matches =
          target === 'all'
            ? servers.filter((s) => s.status === 'running')
            : servers.filter(
                (s) =>
                  s.id === target ||
                  String(s.port) === target.replace(/^:/, ''),
              );
        if (matches.length === 0) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: [`error: no matching dev server found for "${target}".`],
          });
          return;
        }
        const stoppedIds: string[] = [];
        for (const m of matches) {
          const stopRes = await fetch(`/api/sage/dev-servers/${encodeURIComponent(m.id)}/stop`, {
            method: 'POST',
          });
          if (stopRes.ok) stoppedIds.push(`${m.id} (:${m.port})`);
        }
        appendLog({
          command: trimmed,
          status: 'success',
          output: [`Stopped dev server(s): ${stoppedIds.join(', ')}`],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Stop failed'}`],
        });
      }
      return;
    }

    if (sub === 'registry') {
      const action = (args[1] || 'status').toLowerCase();
      try {
        if (action === 'serve' || action === 'start' || action === 'stop') {
          const enabled = action !== 'stop';
          const res = await fetch('/api/sage/registry-mirror/toggle', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled }),
          });
          const status = (await res.json()) as RegistryMirrorStatus;
          const mirrorUrl = `${window.location.origin}${status.mountPath}`;
          appendLog({
            command: trimmed,
            status: 'success',
            output: status.enabled
              ? [
                  `Offline Registry Mirror ACTIVE at ${mirrorUrl}`,
                  `Serving ${status.packageCount} package(s) / ${status.versionCount} version(s) (${formatBytes(status.totalBytes)}) from ~/.sage/store/v1`,
                  `Air-gapped install snippet: npm_config_registry=${mirrorUrl} sage install`,
                ]
              : ['Offline Registry Mirror stopped.'],
          });
          return;
        }
        const res = await fetch('/api/sage/registry-mirror/status');
        const status = (await res.json()) as RegistryMirrorStatus;
        const mirrorUrl = `${window.location.origin}${status.mountPath}`;
        appendLog({
          command: trimmed,
          status: 'info',
          output: [
            `Offline Registry Mirror: ${status.enabled ? 'ACTIVE' : 'STOPPED'} at ${mirrorUrl}`,
            `Cached packages: ${status.packageCount} (${status.versionCount} versions · ${formatBytes(status.totalBytes)})`,
            ...status.packages.slice(0, 12).map((p) => `  • ${p.name}: ${p.versions.join(', ')}`),
          ],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Registry mirror check failed'}`],
        });
      }
      return;
    }

    const hasBundlerFlag = args.some(
      (a) =>
        a === '--minify' ||
        a === '--no-minify' ||
        a === '--sourcemap' ||
        a === '--no-sourcemap' ||
        a === '--outdir' ||
        a.startsWith('--outdir=') ||
        a === '--format' ||
        a.startsWith('--format='),
    );
    const buildEntryArg = args.slice(1).find((a, idx) => {
      if (a.startsWith('-')) return false;
      const prev = args[idx];
      if (prev === '--outdir' || prev === '--format') return false;
      return true;
    });
    if (
      sub === 'bundle' ||
      (sub === 'build' &&
        (hasBundlerFlag || Boolean(buildEntryArg) || !packageJson.scripts?.build))
    ) {
      let outdir = 'dist';
      let format: 'esm' | 'cjs' | 'iife' = 'esm';
      const rest = args.slice(1);
      for (let i = 0; i < rest.length; i += 1) {
        const tok = rest[i];
        if (tok === '--outdir' && rest[i + 1]) {
          outdir = rest[i + 1];
          i += 1;
        } else if (tok.startsWith('--outdir=')) {
          outdir = tok.slice('--outdir='.length);
        } else if (tok === '--format' && rest[i + 1]) {
          const val = rest[i + 1].toLowerCase();
          if (val === 'cjs' || val === 'iife') format = val;
          i += 1;
        } else if (tok.startsWith('--format=')) {
          const val = tok.slice('--format='.length).toLowerCase();
          if (val === 'cjs' || val === 'iife') format = val;
        }
      }
      const minify = !args.includes('--no-minify');
      const sourcemap = !args.includes('--no-sourcemap');
      try {
        const res = await fetch('/api/sage/bundle', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            packageJson,
            entry: buildEntryArg,
            outdir,
            minify,
            sourcemap,
            format,
          }),
        });
        const data = (await res.json()) as BundleResult & { error?: string };
        if (!res.ok) throw new Error(data.error || 'Build failed');
        appendLog({
          command: trimmed,
          status: 'success',
          durationMs: data.durationMs,
          output: [
            `Bundled ${data.entry} -> ${data.outdir}/ (${data.format}${data.minify ? ', minified' : ''}${data.sourcemap ? ', sourcemap' : ''}) in ${data.durationMs}ms · total ${formatBytes(data.totalBytes)}`,
            ...data.outputs.map(
              (o) => `  • ${o.file} [${o.kind}] — ${formatBytes(o.bytes)}`,
            ),
          ],
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Build failed'}`],
        });
      }
      return;
    }

    const isCommonScriptShortcut =
      sub === 'dev' || sub === 'start' || sub === 'build' || sub === 'preview';
    const hasDefinedScript = Boolean(
      packageJson.scripts && Object.prototype.hasOwnProperty.call(packageJson.scripts, sub),
    );
    if (isCommonScriptShortcut || hasDefinedScript) {
      const portIdx = args.findIndex((a) => a === '--port' || a === '-p');
      const portEq = args.find((a) => a.startsWith('--port='));
      const requestedPort =
        portIdx !== -1 && args[portIdx + 1]
          ? Number(args[portIdx + 1])
          : portEq
            ? Number(portEq.slice('--port='.length))
            : sub === 'dev'
              ? 5173
              : undefined;

      if ((sub === 'dev' || sub === 'start' || sub === 'preview') && requestedPort !== undefined && !args.includes('--probe')) {
        try {
          const manifestWithDev: PackageJson = hasDefinedScript
            ? packageJson
            : {
                ...packageJson,
                scripts: { ...(packageJson.scripts ?? {}), [sub]: 'node index.js' },
              };
          const res = await fetch('/api/sage/dev-servers/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              packageJson: manifestWithDev,
              scriptName: sub,
              port: Number.isFinite(requestedPort) ? requestedPort : 5173,
              extraArgs: args.slice(1),
            }),
          });
          const data = (await res.json()) as {
            server?: ManagedDevServerSnapshot;
            error?: string;
          };
          if (!res.ok) throw new Error(data.error || `Failed starting ${sub}`);
          const srv = data.server!;
          appendLog({
            command: trimmed,
            status: 'success',
            output: [
              `Started Live Dev Server [${srv.id}] -> ${srv.url} (pid ${srv.pid ?? '—'})`,
              ...srv.logs.map((l) => `  ${l.text}`),
              `Manage or inspect real-time logs below in Live Dev Server Manager, or stop with \`sage stop ${srv.port}\`.`,
            ],
          });
        } catch (err) {
          appendLog({
            command: trimmed,
            status: 'error',
            output: [`error: ${err instanceof Error ? err.message : 'Dev server failed'}`],
          });
        }
        return;
      }

      if (!hasDefinedScript) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [
            `error: script "${sub}" is not defined in package.json for "${packageJson.name}".`,
          ],
        });
        return;
      }
      try {
        const res = await fetch('/api/sage/run-script', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            packageJson,
            scriptName: sub,
            extraArgs: args.slice(1),
          }),
        });
        const data = (await res.json()) as {
          executedSteps?: ScriptStepResult[];
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'Script failed');
        const steps = data.executedSteps ?? [];
        const lines: string[] = [];
        let failed = false;
        for (const step of steps) {
          lines.push(`> ${step.name}: ${step.command} (exit ${step.exitCode}, ${step.durationMs}ms)`);
          if (step.stdout) lines.push(step.stdout);
          if (step.stderr) lines.push(step.stderr);
          if (step.exitCode !== 0) failed = true;
        }
        appendLog({
          command: trimmed,
          status: failed ? 'error' : 'success',
          output: lines,
        });
      } catch (err) {
        appendLog({
          command: trimmed,
          status: 'error',
          output: [`error: ${err instanceof Error ? err.message : 'Script failed'}`],
        });
      }
      return;
    }

    appendLog({
      command: trimmed,
      status: 'error',
      output: [`error: unknown command "${sub}". Type "help" for available commands.`],
    });
  };

  const handlePresetChange = async (preset: WorkspacePreset) => {
    setMobileNavOpen(false);
    setTestSummary(null);
    setLiveCases([]);
    await executeResolve(preset.packageJson, {
      commandLabel: `sage install (${preset.label})`,
    });
  };

  const activeNavLabel =
    NAV_ITEMS.find((n) => n.id === activeView)?.label ?? 'CLI Workbench';

  if (appMode === 'landing') {
    return (
      <LandingPage
        theme={theme}
        onToggleTheme={handleToggleTheme}
        onOpenWorkbench={(view = 'cli', nextLegalTab) => {
          if (nextLegalTab) setLegalTab(nextLegalTab);
          setActiveView(view);
          setAppMode('workbench');
        }}
        onRunCommandInWorkbench={(command) => {
          setActiveView('cli');
          setAppMode('workbench');
          void handleRunCommand(command);
        }}
      />
    );
  }

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#070B16] text-slate-900 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden md:flex md:w-60 md:flex-col border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1020] shrink-0">
        <div className="h-14 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 px-5">
          <button
            type="button"
            onClick={() => setAppMode('landing')}
            className="flex items-center gap-2.5 cursor-pointer"
            title="Back to Landing Page"
          >
            <svg
              viewBox="0 0 24 24"
              className="h-5 w-5 text-emerald-700 dark:text-emerald-400 shrink-0"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M12 2L4 6.5v11L12 22l8-4.5v-11L12 2z" />
              <path d="M12 22V12" />
              <path d="M20 6.5L12 12 4 6.5" />
            </svg>
            <span className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-white whitespace-nowrap">
              sage
            </span>
          </button>
          <button
            type="button"
            onClick={() => setAppMode('landing')}
            className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white transition-colors cursor-pointer"
          >
            <Home className="h-3.5 w-3.5" />
            <span>Home</span>
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveView(item.id)}
                className={`w-full flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-800 dark:text-emerald-300'
                    : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    active ? 'text-emerald-700 dark:text-emerald-400' : 'text-slate-400 dark:text-slate-500'
                  }`}
                />
                <span>{item.label}</span>
              </button>
            );
          })}

          <div className="pt-6 px-3">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
              Workspace Presets
            </div>
            <div className="space-y-1">
              {WORKSPACE_PRESETS.map((preset) => {
                const active = packageJson.name === preset.packageJson.name;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    disabled={loading}
                    onClick={() => handlePresetChange(preset)}
                    className={`w-full text-left rounded-md px-2.5 py-1.5 text-xs transition-colors truncate ${
                      active
                        ? 'bg-slate-100 dark:bg-slate-800 font-medium text-slate-900 dark:text-white'
                        : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-white'
                    }`}
                  >
                    {preset.label}
                  </button>
                );
              })}
            </div>
          </div>
        </nav>

        <div className="border-t border-slate-200 dark:border-slate-800 p-4 text-xs text-slate-500 dark:text-slate-400 space-y-1">
          <div className="font-medium text-slate-800 dark:text-slate-200 truncate">{packageJson.name}</div>
          <div className="tabular-nums">
            {resolved
              ? `${resolved.stats.totalPackages} packages · ${formatBytes(resolved.stats.totalUnpackedBytes)}`
              : 'Ready'}
          </div>
        </div>
      </aside>

      {/* Mobile Nav Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 flex md:hidden">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={() => setMobileNavOpen(false)}
          />
          <div className="relative z-50 w-64 bg-white dark:bg-[#0B1020] h-full border-r border-slate-200 dark:border-slate-800 flex flex-col">
            <div className="h-14 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 px-4">
              <button
                type="button"
                onClick={() => {
                  setMobileNavOpen(false);
                  setAppMode('landing');
                }}
                className="font-display text-lg font-bold text-slate-900 dark:text-white"
              >
                sage
              </button>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close navigation"
                className="p-1 text-slate-500 dark:text-slate-400"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="p-3 space-y-1">
              <button
                type="button"
                onClick={() => {
                  setMobileNavOpen(false);
                  setAppMode('landing');
                }}
                className="w-full flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <Home className="h-4 w-4 shrink-0" />
                <span>Home Landing</span>
              </button>
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeView === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveView(item.id);
                      setMobileNavOpen(false);
                    }}
                    className={`w-full flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
                      active
                        ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-800 dark:text-emerald-300'
                        : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </div>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1020] px-4 sm:px-6 flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="md:hidden p-1.5 rounded-md text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0 whitespace-nowrap">
              <button
                type="button"
                onClick={() => setAppMode('landing')}
                className="font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white cursor-pointer"
              >
                sage
              </button>
              <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">/</span>
              <span className="font-mono text-xs text-slate-600 dark:text-slate-300 truncate max-w-[140px] sm:max-w-none">
                {packageJson.name}
              </span>
              <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">/</span>
              <span className="font-semibold text-slate-900 dark:text-white">{activeNavLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <ThemeToggleButton theme={theme} onToggle={handleToggleTheme} />
            <a
              href="/api/sage/download-bundle"
              download="sage-rust-0.1.0.tar.gz"
              className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-800 transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Download Rust Crate</span>
              <span className="sm:hidden">Crate</span>
            </a>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1400px] w-full mx-auto">
          {activeView !== 'docs' && activeView !== 'legal' && (
            <div className="dark:rounded-xl dark:bg-slate-100 dark:p-4 sm:dark:p-5 text-slate-900">
              {activeView === 'cli' && (
                <CliWorkbench
                  packageJson={packageJson}
                  resolved={resolved}
                  loading={loading}
                  progress={progress}
                  error={error}
                  terminalEntries={terminalEntries}
                  commandHistory={commandHistory}
                  onClearHistory={clearCommandHistory}
                  onRunCommand={handleRunCommand}
                  onAddPackage={(spec, isDev) => {
                    const cmd = `sage add ${isDev ? '-D ' : ''}${spec}`;
                    recordCommandHistory(cmd);
                    return executeResolve(packageJson, {
                      add: [{ spec, dev: isDev }],
                      commandLabel: cmd,
                    });
                  }}
                  onRemovePackage={(name) => {
                    const cmd = `sage remove ${name}`;
                    recordCommandHistory(cmd);
                    return executeResolve(packageJson, {
                      remove: [name],
                      commandLabel: cmd,
                    });
                  }}
                  onRetry={() => {
                    recordCommandHistory('sage install');
                    return executeResolve(packageJson, { commandLabel: 'sage install' });
                  }}
                />
              )}

              {activeView === 'tests' && (
                <TestRunnerView
                  packageJson={packageJson}
                  running={testing}
                  summary={testSummary}
                  liveCases={liveCases}
                  testError={testError}
                  onRunTests={(opts) => executeTests(opts)}
                />
              )}

              {activeView === 'graph' && (
                <DependencyGraphView
                  packageJson={packageJson}
                  resolved={resolved}
                  loading={loading}
                />
              )}

              {activeView === 'manifests' && (
                <ManifestLockfileView
                  packageJson={packageJson}
                  resolved={resolved}
                  loading={loading}
                  onApplyManifest={(updated) =>
                    executeResolve(updated, { commandLabel: 'sage install' })
                  }
                  onPruneStore={() => handlePruneStore('sage store prune')}
                  onWorkspaceYamlSaved={(wsState) =>
                    setResolved((prev) => (prev ? { ...prev, workspaceYaml: wsState } : prev))
                  }
                />
              )}

              {activeView === 'enterprise' && (
                <EnterpriseView
                  packageJson={packageJson}
                  resolved={resolved}
                  loading={loading}
                  onApplyManifest={(updated, commandLabel = 'sage install', opts) =>
                    executeResolve(updated, {
                      commandLabel,
                      offline: opts?.offline,
                      prod: opts?.prod,
                      refresh: opts?.refresh,
                      lockfileMode: opts?.lockfileMode,
                      lockfile: opts?.lockfile ?? resolved?.lockfile,
                    })
                  }
                  onUpdateLockfile={(nextLock) =>
                    setResolved((prev) => (prev ? { ...prev, lockfile: nextLock } : prev))
                  }
                  onImportComplete={(imported) => {
                    setPackageJson(imported.packageJson);
                    void executeResolve(imported.packageJson, {
                      commandLabel: `sage install (imported ${imported.detectedFormat})`,
                      lockfile: imported.lockfile,
                    });
                  }}
                  onLogCommand={(command, status, output, durationMs) =>
                    appendLog({ command, status, output, durationMs })
                  }
                />
              )}

              {activeView === 'rust' && <RustSourceView />}
            </div>
          )}

          {activeView === 'docs' && (
            <DocsView
              onTryCommand={(command) => {
                setActiveView('cli');
                void handleRunCommand(command);
              }}
            />
          )}

          {activeView === 'legal' && (
            <LegalView
              activeTab={legalTab}
              onTabChange={setLegalTab}
              functionalStorageEnabled={functionalStorageEnabled}
              onToggleFunctionalStorage={handleToggleFunctionalStorage}
              historyCount={commandHistory.length}
              onClearStoredData={clearCommandHistory}
            />
          )}
        </main>

        <footer className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1020] px-4 sm:px-6 py-3.5 text-xs text-slate-500 dark:text-slate-400 shrink-0">
          <div className="max-w-[1400px] mx-auto flex flex-wrap items-center justify-between gap-4">
            <span>Property of Witness Musonza (Creative Sage)</span>
            <nav aria-label="Footer navigation" className="flex flex-wrap items-center gap-4">
              <button
                type="button"
                onClick={() => setAppMode('landing')}
                className="text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:underline underline-offset-2 transition-colors whitespace-nowrap"
              >
                Landing Page
              </button>
              <button
                type="button"
                onClick={() => setActiveView('docs')}
                className="text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:underline underline-offset-2 transition-colors whitespace-nowrap"
              >
                Docs & Install
              </button>
              <button
                type="button"
                onClick={() => {
                  setLegalTab('cookies');
                  setActiveView('legal');
                }}
                className="text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:underline underline-offset-2 transition-colors whitespace-nowrap"
              >
                Cookie Policy
              </button>
              <button
                type="button"
                onClick={() => {
                  setLegalTab('terms');
                  setActiveView('legal');
                }}
                className="text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:underline underline-offset-2 transition-colors whitespace-nowrap"
              >
                Terms & Conditions
              </button>
            </nav>
          </div>
        </footer>
      </div>
    </div>
  );
}
