import React, { useState, useRef, useEffect } from 'react';
import {
  Search,
  Plus,
  Trash2,
  Terminal as TerminalIcon,
  ArrowRight,
  RotateCcw,
  Maximize2,
  Minimize2,
  History,
  ChevronUp,
  Eraser,
  Play,
  Square,
  Server,
} from 'lucide-react';
import type {
  InstallProgressState,
  ManagedDevServerSnapshot,
  NpmSearchResult,
  PackageJson,
  ResolveResponse,
  TerminalEntry,
} from '../types/sage';
import { formatBytes } from '../lib/format';

interface CliWorkbenchProps {
  packageJson: PackageJson;
  resolved: ResolveResponse | null;
  loading: boolean;
  progress: InstallProgressState | null;
  error: string | null;
  terminalEntries: TerminalEntry[];
  commandHistory: string[];
  onClearHistory: () => void;
  onRunCommand: (command: string) => Promise<void>;
  onAddPackage: (spec: string, isDev: boolean) => Promise<void>;
  onRemovePackage: (name: string) => Promise<void>;
  onRetry: () => Promise<void>;
}

const QUICK_COMMANDS = [
  'sage add express',
  'sage add -D typescript',
  'sage install',
  'sage run src/math.ts',
  'sage build --minify',
  'sage create monorepo acme-repo',
  'sage run -r --since main --remote-cache build',
  'sage registry status',
  'sage lint',
  'sage fmt',
  'sage gate',
  'sage bench --compare',
  'sage test',
  'sage audit',
  'sage store status',
  'clear',
];

export function CliWorkbench({
  packageJson,
  resolved,
  loading,
  progress,
  error,
  terminalEntries,
  commandHistory,
  onClearHistory,
  onRunCommand,
  onAddPackage,
  onRemovePackage,
  onRetry,
}: CliWorkbenchProps) {
  const [commandInput, setCommandInput] = useState('');
  const [historyIndex, setHistoryIndex] = useState(-1);
  const [historyMenuOpen, setHistoryMenuOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState<NpmSearchResult[]>([]);
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [saveAsDev, setSaveAsDev] = useState(false);
  const [terminalFullView, setTerminalFullView] = useState(false);
  const [devServers, setDevServers] = useState<ManagedDevServerSnapshot[]>([]);
  const [selectedDevId, setSelectedDevId] = useState<string | null>(null);
  const [devPortInput, setDevPortInput] = useState('5173');
  const [devScriptInput, setDevScriptInput] = useState('dev');
  const [devBusy, setDevBusy] = useState(false);
  const [devError, setDevError] = useState<string | null>(null);

  const terminalEndRef = useRef<HTMLDivElement>(null);
  const commandInputRef = useRef<HTMLInputElement>(null);
  const historyMenuRef = useRef<HTMLDivElement>(null);

  const fetchDevServers = async () => {
    try {
      const res = await fetch('/api/sage/dev-servers');
      if (!res.ok) return;
      const data = (await res.json()) as { servers?: ManagedDevServerSnapshot[] };
      const list = data.servers ?? [];
      setDevServers(list);
      setSelectedDevId((prev) => (prev && list.some((s) => s.id === prev) ? prev : list[0]?.id ?? null));
    } catch {
      // Ignore background poll error
    }
  };

  useEffect(() => {
    void fetchDevServers();
  }, []);

  const hasRunningDevServer = devServers.some((s) => s.status === 'running');
  useEffect(() => {
    if (!hasRunningDevServer) return;
    const timer = window.setInterval(() => {
      void fetchDevServers();
    }, 1000);
    return () => window.clearInterval(timer);
  }, [hasRunningDevServer]);

  const handleStartDevServer = async (e: React.FormEvent) => {
    e.preventDefault();
    setDevBusy(true);
    setDevError(null);
    const parsedPort = Number(devPortInput);
    try {
      const manifestWithScript: PackageJson = packageJson.scripts?.[devScriptInput]
        ? packageJson
        : {
            ...packageJson,
            scripts: {
              ...(packageJson.scripts ?? {}),
              [devScriptInput]: 'node index.js',
            },
          };
      const res = await fetch('/api/sage/dev-servers/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          packageJson: manifestWithScript,
          scriptName: devScriptInput,
          port: Number.isFinite(parsedPort) ? parsedPort : 5173,
        }),
      });
      const data = (await res.json()) as {
        server?: ManagedDevServerSnapshot;
        servers?: ManagedDevServerSnapshot[];
        error?: string;
      };
      if (!res.ok) throw new Error(data.error || 'Failed to start dev server');
      const list = data.servers ?? [];
      setDevServers(list);
      if (data.server?.id) setSelectedDevId(data.server.id);
    } catch (err) {
      setDevError(err instanceof Error ? err.message : 'Failed to start dev server');
    } finally {
      setDevBusy(false);
    }
  };

  const handleStopDevServer = async (id: string) => {
    setDevBusy(true);
    setDevError(null);
    try {
      const res = await fetch(`/api/sage/dev-servers/${encodeURIComponent(id)}/stop`, {
        method: 'POST',
      });
      const data = (await res.json()) as {
        servers?: ManagedDevServerSnapshot[];
        error?: string;
      };
      if (!res.ok) throw new Error(data.error || 'Failed stopping server');
      setDevServers(data.servers ?? []);
    } catch (err) {
      setDevError(err instanceof Error ? err.message : 'Failed stopping server');
    } finally {
      setDevBusy(false);
    }
  };

  const handleRemoveDevServer = async (id: string) => {
    try {
      const res = await fetch(`/api/sage/dev-servers/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      const data = (await res.json()) as { servers?: ManagedDevServerSnapshot[] };
      const list = data.servers ?? [];
      setDevServers(list);
      if (selectedDevId === id) setSelectedDevId(list[0]?.id ?? null);
    } catch {
      // Ignore cleanup errors
    }
  };

  useEffect(() => {
    terminalEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [terminalEntries, progress?.completedFetch]);

  useEffect(() => {
    if (!terminalFullView) return;
    commandInputRef.current?.focus();
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setTerminalFullView(false);
      }
    };
    window.addEventListener('keydown', handleEsc);
    return () => window.removeEventListener('keydown', handleEsc);
  }, [terminalFullView]);

  useEffect(() => {
    if (!historyMenuOpen) return;
    const handleClickOutside = (e: MouseEvent) => {
      if (historyMenuRef.current && !historyMenuRef.current.contains(e.target as Node)) {
        setHistoryMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, [historyMenuOpen]);

  useEffect(() => {
    const q = searchQuery.trim();
    if (!q) {
      setSearchResults([]);
      setSearchError(null);
      return;
    }

    const timer = setTimeout(async () => {
      setSearching(true);
      setSearchError(null);
      try {
        const res = await fetch(`/api/sage/search?q=${encodeURIComponent(q)}`);
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.error || 'Search failed');
        }
        setSearchResults(data.results || []);
      } catch (err) {
        setSearchError(err instanceof Error ? err.message : 'Registry search error');
      } finally {
        setSearching(false);
      }
    }, 280);

    return () => clearTimeout(timer);
  }, [searchQuery]);

  const handleCommandSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = commandInput.trim();
    if (!trimmed || loading) return;
    setCommandInput('');
    setHistoryIndex(-1);
    await onRunCommand(trimmed);
  };

  const recentHistoryNewestFirst = [...commandHistory].reverse();

  const handleLoadPreviousCommand = () => {
    if (recentHistoryNewestFirst.length === 0) return;
    const next = Math.min(historyIndex + 1, recentHistoryNewestFirst.length - 1);
    setHistoryIndex(next);
    setCommandInput(recentHistoryNewestFirst[next]);
    commandInputRef.current?.focus();
  };

  const handleSelectHistoryCommand = (cmd: string) => {
    setCommandInput(cmd);
    setHistoryIndex(-1);
    setHistoryMenuOpen(false);
    commandInputRef.current?.focus();
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.ctrlKey && e.key.toLowerCase() === 'l') {
      e.preventDefault();
      void onRunCommand('clear');
      return;
    }

    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (recentHistoryNewestFirst.length === 0) return;
      const next = Math.min(historyIndex + 1, recentHistoryNewestFirst.length - 1);
      setHistoryIndex(next);
      setCommandInput(recentHistoryNewestFirst[next]);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (historyIndex <= 0) {
        setHistoryIndex(-1);
        setCommandInput('');
      } else {
        const next = historyIndex - 1;
        setHistoryIndex(next);
        setCommandInput(recentHistoryNewestFirst[next]);
      }
    }
  };

  const directEntries = [
    ...Object.entries(packageJson.dependencies).map(([name, range]) => ({
      name,
      range,
      isDev: false,
    })),
    ...Object.entries(packageJson.devDependencies).map(([name, range]) => ({
      name,
      range,
      isDev: true,
    })),
  ];

  const stats = resolved?.stats;
  const rawFetchRatio =
    progress && progress.totalToFetch > 0
      ? Math.min(1, progress.completedFetch / progress.totalToFetch)
      : progress?.phase === 'done'
        ? 1
        : 0;
  const effectivePercent = !loading
    ? 100
    : progress?.phase === 'done'
      ? 100
      : progress?.phase === 'linking'
        ? Math.max(90, Math.round(rawFetchRatio * 100))
        : progress?.phase === 'fetching'
          ? Math.round(rawFetchRatio * 100)
          : progress && progress.resolvedCount > 0
            ? Math.min(30, Math.max(10, progress.resolvedCount * 2))
            : 10;
  const fetchRatio = loading ? effectivePercent / 100 : 1;
  const fetchPercent = effectivePercent;

  const progressTone =
    fetchPercent >= 85 || !loading || progress?.phase === 'done'
      ? {
          bar: 'bg-emerald-600',
          percentText: 'text-emerald-700',
          dotLight: 'text-emerald-600',
          dotTerminal: 'text-emerald-400',
        }
      : fetchPercent >= 45
        ? {
            bar: 'bg-amber-500',
            percentText: 'text-amber-600',
            dotLight: 'text-amber-500',
            dotTerminal: 'text-yellow-400',
          }
        : {
            bar: 'bg-blue-600',
            percentText: 'text-blue-600',
            dotLight: 'text-blue-600',
            dotTerminal: 'text-blue-400',
          };

  const totalDotsSlot = Math.min(
    48,
    Math.max(12, progress?.totalToFetch || progress?.resolvedCount || 24),
  );
  const activeDotCount = Math.min(
    totalDotsSlot,
    Math.max(1, Math.round((fetchPercent / 100) * totalDotsSlot)),
  );

  return (
    <div className="space-y-6">
      {error && (
        <div className="flex items-center justify-between gap-4 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          <span>Registry error: {error}</span>
          <button
            type="button"
            onClick={onRetry}
            className="inline-flex items-center gap-1.5 rounded-md border border-red-300 bg-white px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 transition-colors whitespace-nowrap shrink-0"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Retry
          </button>
        </div>
      )}

      {/* Summary Metrics Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 bg-white rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">Resolved Packages</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 tabular-nums">
              {loading && progress ? progress.resolvedCount : stats ? stats.totalPackages : 0}
            </span>
            <span className="text-xs text-slate-500 tabular-nums">
              {stats
                ? `${stats.directCount} direct · ${stats.transitiveCount} transitive`
                : '24x concurrent'}
            </span>
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">Store &amp; Lockfile v2 Reuse</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 tabular-nums">
              {loading && progress
                ? progress.reusedCount
                : stats
                  ? stats.reusedCount
                  : 0}
            </span>
            <span className="text-xs text-slate-500 tabular-nums">
              {loading && progress
                ? `reused · ${progress.downloadedCount} fetched`
                : stats
                  ? `${stats.reusedFromLockfileCount ?? 0} lock-reused · ${formatBytes(stats.downloadedBytes)}`
                  : 'waiting'}
            </span>
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">CoW Reflinks &amp; Hardlinks</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 tabular-nums">
              {loading && progress
                ? formatBytes(progress.totalUnpackedBytes)
                : stats
                  ? formatBytes(stats.diskSavedBytes)
                  : '0 B'}
            </span>
            <span className="text-xs text-slate-500 tabular-nums">
              {loading && progress
                ? `${progress.cowReflinks ?? 0} CoW · ${progress.hardlinks ?? progress.filesLinked} hl`
                : stats
                  ? `${stats.cowReflinks ?? 0} CoW · ${stats.hardlinks ?? stats.totalFilesLinked} hl`
                  : '—'}
            </span>
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">Symlinks &amp; Exact Edges</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 tabular-nums">
              {loading && progress
                ? progress.symlinksCreated
                : stats
                  ? stats.symlinksCreated
                  : 0}
            </span>
            <span className="text-xs text-slate-500 tabular-nums">
              {resolved && !loading
                ? `${stats?.exactEdgeCount ?? 0} edges · ${stats?.binsLinked ?? 0} bins · ${resolved.durationMs}ms`
                : 'linking'}
            </span>
          </div>
        </div>
      </div>

      {/* Live pnpm-style Install Progress Strip */}
      {progress && (loading || progress.recentItems.length > 0) && (
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3 min-w-0">
              <span className="text-xs font-semibold text-slate-900 whitespace-nowrap">
                {loading
                  ? progress.phase === 'resolving'
                    ? 'Resolving Dependencies'
                    : progress.phase === 'fetching'
                      ? 'Fetching & Verifying Tarballs'
                      : 'Linking node_modules/.sage'
                  : 'Last Install Summary'}
              </span>
              <span className="text-slate-300" aria-hidden="true">·</span>
              <span className="font-mono text-xs text-slate-600 truncate tabular-nums">
                Progress: resolved {progress.resolvedCount}, reused {progress.reusedCount}, downloaded{' '}
                {progress.downloadedCount}, added {progress.completedFetch}
              </span>
            </div>

            <div className="flex items-center gap-3 text-xs font-mono text-slate-600 tabular-nums shrink-0">
              <span>
                {progress.completedFetch}/{progress.totalToFetch || progress.resolvedCount} pkgs
              </span>
              <span className="text-slate-300" aria-hidden="true">·</span>
              <span>{formatBytes(progress.downloadedBytes)} fetched</span>
              <span className="text-slate-300" aria-hidden="true">·</span>
              <span className={`font-semibold transition-colors duration-200 ${progressTone.percentText}`}>
                {fetchPercent}%
              </span>
            </div>
          </div>

          {/* Compositor-only transform progress bar */}
          <div className="h-1.5 w-full bg-slate-100 overflow-hidden">
            <div
              className={`h-full w-full origin-left transition-all duration-150 ease-out ${progressTone.bar}`}
              style={{ transform: `scaleX(${loading ? fetchRatio : 1})` }}
            />
          </div>

          {/* pnpm-style Dot Progress Stream (Blue ~30% -> Yellow ~50-65% -> Green ~100%) */}
          <div className="px-4 py-2 border-b border-slate-100 bg-slate-50/70 flex items-center justify-between gap-3 font-mono text-xs">
            <div className="flex items-center gap-2 min-w-0 overflow-hidden">
              <span className="text-slate-500 shrink-0">Packages:</span>
              <span className={`tracking-widest transition-colors duration-200 ${progressTone.dotLight}`}>
                {'•'.repeat(activeDotCount)}
              </span>
              {activeDotCount < totalDotsSlot && (
                <span className="tracking-widest text-slate-300">
                  {'•'.repeat(totalDotsSlot - activeDotCount)}
                </span>
              )}
            </div>
            <span className="text-[11px] text-slate-500 tabular-nums shrink-0">
              {progress.completedFetch}/{progress.totalToFetch || progress.resolvedCount || 0}
            </span>
          </div>

          {progress.recentItems.length > 0 && (
            <div className="divide-y divide-slate-100 max-h-44 overflow-y-auto">
              {progress.recentItems.map((item) => (
                <div
                  key={item.key}
                  className="flex items-center justify-between gap-4 px-4 py-2 text-xs font-mono"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className={
                        item.source === 'downloaded'
                          ? `${progressTone.dotLight} font-semibold transition-colors duration-200`
                          : 'text-slate-500 font-semibold'
                      }
                    >
                      {item.source === 'downloaded' ? '•' : '='}
                    </span>
                    <span className="text-slate-900 font-medium truncate">{item.key}</span>
                    <span className="text-slate-400" aria-hidden="true">·</span>
                    <span className="text-slate-500 shrink-0">
                      {item.source === 'reused'
                        ? 'reused from store'
                        : item.resumedFromBytes && item.resumedFromBytes > 0
                          ? `resumed (${formatBytes(item.resumedFromBytes)} saved)`
                          : 'downloaded'}
                    </span>
                    {item.verified && (
                      <>
                        <span className="text-slate-400" aria-hidden="true">·</span>
                        <span className="text-emerald-700 shrink-0">sha512 ok</span>
                      </>
                    )}
                  </div>
                  <div className="flex items-center gap-3 text-slate-600 tabular-nums shrink-0">
                    <span>{formatBytes(item.tarballSize)} tgz</span>
                    <span className="text-slate-300" aria-hidden="true">/</span>
                    <span>{formatBytes(item.unpackedSize)} unpacked</span>
                    <span className="text-slate-300" aria-hidden="true">·</span>
                    <span>{item.fileCount} files</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Main Split: Terminal & Registry Search */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        {/* Left: Interactive CLI Terminal */}
        <div
          className={
            terminalFullView
              ? 'fixed inset-0 z-50 flex flex-col bg-slate-950 text-slate-100 overflow-hidden'
              : 'xl:col-span-7 flex flex-col rounded-lg border border-slate-200 bg-slate-950 text-slate-100 overflow-hidden'
          }
        >
          <div className="flex items-center justify-between gap-4 border-b border-slate-800 px-4 py-2.5 bg-slate-900 shrink-0">
            <div className="flex items-center gap-2 text-xs font-medium text-slate-300 min-w-0">
              <TerminalIcon className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
              <span className="whitespace-nowrap">sage CLI</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span className="font-mono text-slate-400 truncate">~/{packageJson.name}</span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={recentHistoryNewestFirst.length === 0}
                onClick={handleLoadPreviousCommand}
                title="Load previous command (↑)"
                className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800/80 px-2 py-1 text-xs text-slate-300 hover:border-slate-500 hover:text-white disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
              >
                <ChevronUp className="h-3.5 w-3.5" />
                Prev
              </button>

              <div className="relative" ref={historyMenuRef}>
                <button
                  type="button"
                  onClick={() => setHistoryMenuOpen((prev) => !prev)}
                  title="Browse & load previous commands"
                  className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800/80 px-2 py-1 text-xs text-slate-300 hover:border-slate-500 hover:text-white transition-colors whitespace-nowrap shrink-0"
                >
                  <History className="h-3.5 w-3.5" />
                  History ({commandHistory.length})
                </button>
                {historyMenuOpen && (
                  <div className="absolute right-0 mt-1.5 w-72 rounded-md border border-slate-700 bg-slate-900 shadow-lg z-30 overflow-hidden">
                    <div className="flex items-center justify-between border-b border-slate-800 px-3 py-2 text-[11px] text-slate-400">
                      <span>Previous Commands</span>
                      {commandHistory.length > 0 && (
                        <button
                          type="button"
                          onClick={() => {
                            onClearHistory();
                            setHistoryMenuOpen(false);
                          }}
                          className="text-red-400 hover:text-red-300 transition-colors"
                        >
                          Clear History
                        </button>
                      )}
                    </div>
                    {recentHistoryNewestFirst.length === 0 ? (
                      <div className="px-3 py-4 text-center text-xs text-slate-500">
                        No saved commands yet.
                      </div>
                    ) : (
                      <div className="max-h-56 overflow-y-auto divide-y divide-slate-800/70">
                        {recentHistoryNewestFirst.slice(0, 20).map((cmd, idx) => (
                          <button
                            key={`${cmd}-${idx}`}
                            type="button"
                            onClick={() => handleSelectHistoryCommand(cmd)}
                            className="w-full text-left px-3 py-2 font-mono text-xs text-slate-200 hover:bg-slate-800 truncate transition-colors"
                            title={`Load "${cmd}"`}
                          >
                            {cmd}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>

              <button
                type="button"
                onClick={() => onRunCommand('clear')}
                title="Clear terminal output (clear / cls / Ctrl+L)"
                className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800/80 px-2 py-1 text-xs text-slate-300 hover:border-slate-500 hover:text-white transition-colors whitespace-nowrap shrink-0"
              >
                <Eraser className="h-3.5 w-3.5" />
                Clear
              </button>

              <button
                type="button"
                onClick={() => setTerminalFullView((prev) => !prev)}
                aria-label={terminalFullView ? 'Exit full view terminal' : 'Enlarge terminal to full view'}
                className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-slate-500 hover:bg-slate-700 transition-colors whitespace-nowrap shrink-0"
              >
                {terminalFullView ? (
                  <>
                    <Minimize2 className="h-3.5 w-3.5" />
                    Exit Full View
                  </>
                ) : (
                  <>
                    <Maximize2 className="h-3.5 w-3.5" />
                    Full View
                  </>
                )}
              </button>
            </div>
          </div>

          <div
            className={
              terminalFullView
                ? 'flex-1 overflow-y-auto p-5 font-mono text-xs leading-relaxed space-y-3'
                : 'flex-1 min-h-[340px] max-h-[420px] overflow-y-auto p-4 font-mono text-xs leading-relaxed space-y-3'
            }
          >
            {terminalEntries.map((entry) => (
              <div key={entry.id} className="space-y-1">
                {entry.command && (
                  <div className="flex items-center gap-2 text-slate-200">
                    <span className="text-emerald-400 select-none">$</span>
                    <span>{entry.command}</span>
                    {entry.durationMs !== undefined && (
                      <span className="ml-auto text-[11px] text-slate-500 tabular-nums">
                        {entry.durationMs}ms
                      </span>
                    )}
                  </div>
                )}
                <div
                  className={
                    entry.status === 'error'
                      ? 'text-red-400 whitespace-pre-wrap pl-4'
                      : entry.status === 'success'
                        ? 'text-slate-300 whitespace-pre-wrap pl-4'
                        : 'text-slate-400 whitespace-pre-wrap pl-4'
                  }
                >
                  {entry.output.map((line, lineIdx) =>
                    /^[•]+$/.test(line) ? (
                      <div key={lineIdx} className="text-emerald-400 tracking-wider">
                        {line}
                      </div>
                    ) : (
                      <React.Fragment key={lineIdx}>
                        {line}
                        {lineIdx < entry.output.length - 1 ? '\n' : ''}
                      </React.Fragment>
                    ),
                  )}
                </div>
              </div>
            ))}
            {loading && progress && (
              <div className="pl-4 space-y-1 tabular-nums">
                <div className={`transition-colors duration-200 ${progressTone.dotTerminal}`}>
                  {progress.message}
                </div>
                <div className="flex items-center gap-2 tracking-wider">
                  <span className={`transition-colors duration-200 ${progressTone.dotTerminal}`}>
                    {'•'.repeat(activeDotCount)}
                  </span>
                  {activeDotCount < totalDotsSlot && (
                    <span className="text-slate-700">
                      {'•'.repeat(totalDotsSlot - activeDotCount)}
                    </span>
                  )}
                  <span className={`text-[11px] font-semibold ${progressTone.dotTerminal}`}>
                    {fetchPercent}%
                  </span>
                </div>
                {progress.totalToFetch > 0 && (
                  <div className="text-slate-400">
                    Progress: resolved {progress.resolvedCount}, reused {progress.reusedCount}, downloaded{' '}
                    {progress.downloadedCount} ({formatBytes(progress.downloadedBytes)}), added{' '}
                    {progress.completedFetch}/{progress.totalToFetch}
                  </div>
                )}
              </div>
            )}
            <div ref={terminalEndRef} />
          </div>

          <div className="border-t border-slate-800 bg-slate-900/70 px-4 py-2.5 space-y-2.5 shrink-0">
            <form onSubmit={handleCommandSubmit} className="flex items-center gap-2">
              <span className="font-mono text-xs text-emerald-400 select-none">$</span>
              <input
                ref={commandInputRef}
                type="text"
                value={commandInput}
                onChange={(e) => setCommandInput(e.target.value)}
                onKeyDown={handleKeyDown}
                placeholder="Type a command, e.g. sage add express or sage test"
                aria-label="Sage CLI command input"
                className="flex-1 bg-transparent font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={loading || !commandInput.trim()}
                className="inline-flex items-center gap-1 rounded bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-600 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
              >
                Run
                <ArrowRight className="h-3 w-3" />
              </button>
            </form>

            <div className="flex flex-wrap items-center gap-1.5">
              {QUICK_COMMANDS.map((cmd) => (
                <button
                  key={cmd}
                  type="button"
                  disabled={loading}
                  onClick={() => onRunCommand(cmd)}
                  className="rounded border border-slate-700 bg-slate-800/80 px-2 py-1 font-mono text-[11px] text-slate-300 hover:border-slate-500 hover:text-white disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
                >
                  {cmd}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Right: Live npm Registry Search */}
        <div className="xl:col-span-5 flex flex-col rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="flex items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Add npm Package</h2>
              <p className="text-xs text-slate-500">Live search from registry.npmjs.org</p>
            </div>
            <div className="flex items-center gap-1 p-0.5 bg-slate-100 rounded-md">
              <button
                type="button"
                onClick={() => setSaveAsDev(false)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  !saveAsDev
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                dependencies
              </button>
              <button
                type="button"
                onClick={() => setSaveAsDev(true)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  saveAsDev
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                devDependencies
              </button>
            </div>
          </div>

          <div className="p-4 border-b border-slate-200">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search npm packages (e.g. zod, fastify, date-fns)"
                aria-label="Search npm packages"
                className="w-full rounded-md border border-slate-200 bg-slate-50 py-2 pl-9 pr-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-emerald-600 focus:bg-white focus:outline-none"
              />
            </div>
          </div>

          <div className="flex-1 min-h-[260px] max-h-[340px] overflow-y-auto divide-y divide-slate-100">
            {searching && (
              <div className="p-4 space-y-3">
                {[1, 2, 3].map((i) => (
                  <div key={i} className="h-12 rounded bg-slate-100 animate-pulse" />
                ))}
              </div>
            )}

            {!searching && searchError && (
              <div className="p-4 text-xs text-red-600">{searchError}</div>
            )}

            {!searching && !searchError && searchQuery.trim() && searchResults.length === 0 && (
              <div className="p-6 text-center text-sm text-slate-500">
                No packages matched "{searchQuery}".
              </div>
            )}

            {!searching && !searchQuery.trim() && (
              <div className="p-5 space-y-3">
                <p className="text-xs font-medium text-slate-500">Popular packages to test</p>
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-md">
                  {[
                    { name: 'express', desc: 'Fast, unopinionated, minimalist web framework' },
                    { name: 'zod', desc: 'TypeScript-first schema validation with static type inference' },
                    { name: 'lucide-react', desc: 'Clean, consistent open-source icon toolkit' },
                    { name: 'chalk', desc: 'Terminal string styling done right' },
                  ].map((item) => {
                    const installed =
                      Boolean(packageJson.dependencies[item.name]) ||
                      Boolean(packageJson.devDependencies[item.name]);
                    return (
                      <div
                        key={item.name}
                        className="flex items-center justify-between gap-3 px-3 py-2.5"
                      >
                        <div className="min-w-0">
                          <div className="text-sm font-medium text-slate-900 truncate">
                            {item.name}
                          </div>
                          <div className="text-xs text-slate-500 truncate">{item.desc}</div>
                        </div>
                        <button
                          type="button"
                          disabled={loading || installed}
                          onClick={() => onAddPackage(item.name, saveAsDev)}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:border-emerald-600 hover:text-emerald-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
                        >
                          <Plus className="h-3.5 w-3.5" />
                          {installed ? 'Added' : 'Add'}
                        </button>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {!searching &&
              searchResults.map((pkg) => {
                const installed =
                  Boolean(packageJson.dependencies[pkg.name]) ||
                  Boolean(packageJson.devDependencies[pkg.name]);
                return (
                  <div
                    key={pkg.name}
                    className="flex items-center justify-between gap-3 px-4 py-3 hover:bg-slate-50 transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-sm">
                        <span className="font-medium text-slate-900 truncate">{pkg.name}</span>
                        <span className="text-slate-400" aria-hidden="true">·</span>
                        <span className="font-mono text-xs text-slate-500 tabular-nums">
                          v{pkg.version}
                        </span>
                      </div>
                      {pkg.description && (
                        <p className="mt-0.5 text-xs text-slate-500 truncate">{pkg.description}</p>
                      )}
                    </div>
                    <button
                      type="button"
                      disabled={loading || installed}
                      onClick={() => onAddPackage(pkg.name, saveAsDev)}
                      className="inline-flex items-center gap-1 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:bg-slate-200 disabled:text-slate-500 transition-colors whitespace-nowrap shrink-0"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      {installed ? 'Installed' : 'Install'}
                    </button>
                  </div>
                );
              })}
          </div>
        </div>
      </div>

      {/* Direct Dependencies Table */}
      <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="flex items-center justify-between gap-4 border-b border-slate-200 px-4 py-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Direct Dependencies</h2>
            <p className="text-xs text-slate-500">
              Declared in package.json and linked into node_modules/.sage
            </p>
          </div>
          <span className="text-xs text-slate-500 tabular-nums">
            {directEntries.length} packages
          </span>
        </div>

        {directEntries.length === 0 ? (
          <div className="p-8 text-center">
            <p className="text-sm text-slate-600">No dependencies declared in package.json yet.</p>
            <button
              type="button"
              disabled={loading}
              onClick={() => onAddPackage('zod', false)}
              className="mt-3 inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-800 transition-colors"
            >
              <Plus className="h-3.5 w-3.5" />
              Add zod
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                <tr>
                  <th className="px-4 py-2.5">Package</th>
                  <th className="px-4 py-2.5">Section</th>
                  <th className="px-4 py-2.5">Requested Range</th>
                  <th className="px-4 py-2.5">Locked Version</th>
                  <th className="px-4 py-2.5 text-right">Tarball</th>
                  <th className="px-4 py-2.5 text-right">Unpacked</th>
                  <th className="px-4 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {directEntries.map((item) => {
                  const exactKey = resolved?.lockfile.resolvedRootDependencies?.[item.name];
                  const locked = resolved
                    ? (exactKey ? resolved.lockfile.packages[exactKey] : undefined) ??
                      Object.values(resolved.lockfile.packages).find((p) => p.name === item.name)
                    : undefined;
                  return (
                    <tr key={`${item.name}-${item.isDev ? 'dev' : 'prod'}`} className="hover:bg-slate-50">
                      <td className="px-4 py-2.5 font-medium text-slate-900">{item.name}</td>
                      <td className="px-4 py-2.5 text-xs text-slate-600">
                        {item.isDev ? 'devDependencies' : 'dependencies'}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-slate-600 tabular-nums">
                        {item.range}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-emerald-700 tabular-nums">
                        {locked ? locked.version : '—'}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono text-xs text-slate-600 tabular-nums">
                        {locked?.tarballSize ? formatBytes(locked.tarballSize) : '—'}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono text-xs text-slate-600 tabular-nums">
                        {locked ? formatBytes(locked.unpackedSize) : '—'}
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <button
                          type="button"
                          disabled={loading}
                          onClick={() => onRemovePackage(item.name)}
                          className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs text-slate-500 hover:bg-red-50 hover:text-red-700 disabled:opacity-40 transition-colors"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Remove
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Live Workbench Dev Server Manager */}
      <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 px-4 py-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              Live Dev Server Manager
            </h2>
            <p className="text-xs text-slate-500">
              Start, stop, and stream real-time logs for background project servers (ports 5173, 5000, 4173 — port 3000 is reserved by the Workbench host)
            </p>
          </div>
          <form onSubmit={handleStartDevServer} className="flex flex-wrap items-center gap-2">
            <select
              value={devScriptInput}
              onChange={(e) => setDevScriptInput(e.target.value)}
              aria-label="Dev server script name"
              className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900"
            >
              {Array.from(
                new Set([
                  'dev',
                  'start',
                  'preview',
                  ...Object.keys(packageJson.scripts ?? {}),
                ]),
              ).map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </select>
            <div className="flex items-center gap-1 p-0.5 bg-slate-100 rounded-md">
              {['5173', '5000', '4173'].map((presetPort) => (
                <button
                  key={presetPort}
                  type="button"
                  onClick={() => setDevPortInput(presetPort)}
                  className={`px-2 py-1 font-mono text-xs rounded transition-colors whitespace-nowrap shrink-0 tabular-nums ${
                    devPortInput === presetPort
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  :{presetPort}
                </button>
              ))}
            </div>
            <input
              type="number"
              min={1024}
              max={65535}
              value={devPortInput}
              onChange={(e) => setDevPortInput(e.target.value)}
              aria-label="Dev server port"
              className="w-24 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900 tabular-nums focus:border-emerald-600 focus:bg-white focus:outline-none"
            />
            <button
              type="submit"
              disabled={devBusy}
              className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap shrink-0"
            >
              <Play className="h-3.5 w-3.5" />
              {devBusy ? 'Starting...' : 'Start Server'}
            </button>
          </form>
        </div>

        {devError && (
          <div className="border-b border-red-200 bg-red-50 px-4 py-2 text-xs text-red-700">
            {devError}
          </div>
        )}

        {devServers.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500">
            <Server className="mx-auto h-5 w-5 text-slate-400 mb-1.5" />
            No active dev processes. Choose a port above or run <span className="font-mono text-slate-700">sage dev --port 5173</span> to stream server output.
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
            <div className="lg:col-span-5 divide-y divide-slate-100">
              {devServers.map((srv) => {
                const isSelected = (selectedDevId ?? devServers[0]?.id) === srv.id;
                const isRunning = srv.status === 'running';
                return (
                  <div
                    key={srv.id}
                    onClick={() => setSelectedDevId(srv.id)}
                    className={`cursor-pointer px-4 py-3 flex items-center justify-between gap-3 transition-colors ${
                      isSelected ? 'bg-emerald-50/70' : 'hover:bg-slate-50'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-xs">
                        <span className="font-mono font-semibold text-slate-900 truncate">
                          {srv.projectName} · {srv.scriptName}
                        </span>
                        <span className="text-slate-400" aria-hidden="true">·</span>
                        <span
                          className={`font-mono font-semibold ${
                            isRunning
                              ? 'text-emerald-700'
                              : srv.status === 'error'
                                ? 'text-red-700'
                                : 'text-slate-500'
                          }`}
                        >
                          {srv.status.toUpperCase()}
                        </span>
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-slate-500 tabular-nums truncate">
                        {srv.url} · pid {srv.pid ?? '—'} · {(srv.uptimeMs / 1000).toFixed(1)}s
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      {isRunning ? (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleStopDevServer(srv.id);
                          }}
                          className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-red-700 hover:border-red-300 hover:bg-red-50 whitespace-nowrap"
                        >
                          <Square className="h-3 w-3" />
                          Stop
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleRemoveDevServer(srv.id);
                          }}
                          className="rounded p-1 text-slate-400 hover:text-red-700"
                          aria-label={`Remove ${srv.projectName} process entry`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="lg:col-span-7 bg-slate-950 text-slate-200 p-4 font-mono text-xs max-h-56 overflow-y-auto space-y-1">
              {(() => {
                const activeSrv =
                  devServers.find((s) => s.id === selectedDevId) ?? devServers[0];
                if (!activeSrv || activeSrv.logs.length === 0) {
                  return <div className="text-slate-500">Waiting for stdout/stderr output...</div>;
                }
                return activeSrv.logs.map((line, idx) => (
                  <div
                    key={`${idx}-${line.timestamp}`}
                    className={
                      line.stream === 'stderr'
                        ? 'text-red-400'
                        : line.stream === 'system'
                          ? 'text-emerald-400'
                          : 'text-slate-200'
                    }
                  >
                    <span className="text-slate-500 mr-2 tabular-nums">
                      [{line.timestamp.slice(11, 19)}]
                    </span>
                    {line.text}
                  </div>
                ));
              })()}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
