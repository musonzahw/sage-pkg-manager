import React, { useEffect, useState } from 'react';
import { Check, Copy, Download, FileCode2, Play, RotateCcw, Save, Trash2 } from 'lucide-react';
import type { PackageJson, ResolveResponse, WorkspaceYamlState } from '../types/sage';
import { formatBytes } from '../lib/format';
import { SageLockIcon } from './SageLockIcon';

interface ManifestLockfileViewProps {
  packageJson: PackageJson;
  resolved: ResolveResponse | null;
  loading: boolean;
  onApplyManifest: (updated: PackageJson) => Promise<void>;
  onPruneStore: () => Promise<void>;
  onWorkspaceYamlSaved?: (state: WorkspaceYamlState) => void;
}

type SubTab = 'manifests' | 'workspace' | 'store' | 'symlinks';

export function ManifestLockfileView({
  packageJson,
  resolved,
  loading,
  onApplyManifest,
  onPruneStore,
  onWorkspaceYamlSaved,
}: ManifestLockfileViewProps) {
  const [subTab, setSubTab] = useState<SubTab>('manifests');
  const [manifestText, setManifestText] = useState(() =>
    JSON.stringify(packageJson, null, 2),
  );
  const [parseError, setParseError] = useState<string | null>(null);
  const [copiedTarget, setCopiedTarget] = useState<'pkg' | 'lock' | 'ws' | null>(null);

  const [wsYamlState, setWsYamlState] = useState<WorkspaceYamlState | null>(
    () => resolved?.workspaceYaml ?? null,
  );
  const [wsYamlText, setWsYamlText] = useState(
    () => resolved?.workspaceYaml?.rawText ?? '',
  );
  const [wsSaving, setWsSaving] = useState(false);
  const [wsMessage, setWsMessage] = useState<string | null>(null);
  const [wsError, setWsError] = useState<string | null>(null);

  useEffect(() => {
    setManifestText(JSON.stringify(packageJson, null, 2));
    setParseError(null);
  }, [packageJson]);

  useEffect(() => {
    if (resolved?.workspaceYaml) {
      setWsYamlState(resolved.workspaceYaml);
      setWsYamlText(resolved.workspaceYaml.rawText);
    }
  }, [resolved?.workspaceYaml]);

  useEffect(() => {
    let active = true;
    async function loadWorkspaceYaml() {
      try {
        const res = await fetch(
          `/api/sage/workspace-yaml?project=${encodeURIComponent(packageJson.name || 'sage-starter')}`,
        );
        if (!res.ok) return;
        const data = (await res.json()) as WorkspaceYamlState;
        if (active) {
          setWsYamlState(data);
          setWsYamlText(data.rawText);
        }
      } catch {
        // Ignore transient read error
      }
    }
    if (!resolved?.workspaceYaml) {
      loadWorkspaceYaml();
    }
    return () => {
      active = false;
    };
  }, [packageJson.name, resolved?.workspaceYaml]);

  const lockText = resolved
    ? JSON.stringify(resolved.lockfile, null, 2)
    : '{\n  "lockfileVersion": 2,\n  "resolvedRootDependencies": {},\n  "packages": {}\n}';

  const handleApply = async () => {
    try {
      const parsed = JSON.parse(manifestText) as PackageJson;
      if (!parsed.name || typeof parsed.dependencies !== 'object') {
        throw new Error('package.json requires "name" and "dependencies" object');
      }
      setParseError(null);
      await onApplyManifest({
        ...parsed,
        version: parsed.version || '0.1.0',
        dependencies: parsed.dependencies || {},
        devDependencies: parsed.devDependencies || {},
      });
    } catch (err) {
      setParseError(err instanceof Error ? err.message : 'Invalid JSON');
    }
  };

  const handleSaveWorkspaceYaml = async (runInstall: boolean) => {
    setWsSaving(true);
    setWsError(null);
    setWsMessage(null);
    try {
      const res = await fetch('/api/sage/workspace-yaml', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          project: packageJson.name || 'sage-starter',
          rawText: wsYamlText,
        }),
      });
      const data = (await res.json()) as WorkspaceYamlState & { error?: string };
      if (!res.ok) {
        throw new Error(data.error || 'Failed saving sage-workspace.yaml');
      }
      setWsYamlState(data);
      setWsYamlText(data.rawText);
      onWorkspaceYamlSaved?.(data);
      setWsMessage('Saved sage-workspace.yaml to workspace.');
      if (runInstall) {
        await onApplyManifest(packageJson);
      }
    } catch (err) {
      setWsError(err instanceof Error ? err.message : 'Failed saving sage-workspace.yaml');
    } finally {
      setWsSaving(false);
    }
  };

  const handleResetWorkspaceTemplate = async () => {
    setWsSaving(true);
    setWsError(null);
    setWsMessage(null);
    try {
      const res = await fetch('/api/sage/workspace-yaml/init', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          project: packageJson.name || 'sage-starter',
          packageJson,
        }),
      });
      const data = (await res.json()) as WorkspaceYamlState & { error?: string };
      if (!res.ok) {
        throw new Error(data.error || 'Failed initializing sage-workspace.yaml');
      }
      setWsYamlState(data);
      setWsYamlText(data.rawText);
      onWorkspaceYamlSaved?.(data);
      setWsMessage('Initialized default sage-workspace.yaml.');
    } catch (err) {
      setWsError(err instanceof Error ? err.message : 'Failed initializing sage-workspace.yaml');
    } finally {
      setWsSaving(false);
    }
  };

  const handleCopy = async (target: 'pkg' | 'lock' | 'ws', text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedTarget(target);
      setTimeout(() => setCopiedTarget(null), 1600);
    } catch {
      // Clipboard API unavailable in restricted contexts
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-slate-200 bg-white px-4 py-3">
        <div className="flex flex-wrap items-center gap-1 p-0.5 bg-slate-100 rounded-md">
          <button
            type="button"
            onClick={() => setSubTab('manifests')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
              subTab === 'manifests'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <SageLockIcon className="h-3.5 w-3.5 shrink-0" />
            package.json & sage.lock
          </button>
          <button
            type="button"
            onClick={() => setSubTab('workspace')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
              subTab === 'workspace'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <FileCode2 className="h-3.5 w-3.5 shrink-0" />
            sage-workspace.yaml
          </button>
          <button
            type="button"
            onClick={() => setSubTab('store')}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
              subTab === 'store'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Global Store & Inodes
          </button>
          <button
            type="button"
            onClick={() => setSubTab('symlinks')}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
              subTab === 'symlinks'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Symlink Tree & .bin
          </button>
        </div>

        <div className="flex items-center gap-3">
          <span className="text-xs text-slate-500 tabular-nums">
            {resolved
              ? `${resolved.lockfileSource ?? 'sage.lock'} (v${resolved.lockfile.lockfileVersion ?? 2}) · ${resolved.stats.exactEdgeCount ?? 0} edges · ${resolved.storeEntries.length} store · ${resolved.stats.symlinksCreated} symlinks`
              : 'No lockfile generated'}
          </span>
          {subTab === 'store' && (
            <button
              type="button"
              disabled={loading}
              onClick={onPruneStore}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:border-red-300 hover:text-red-700 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Prune Store Cache
            </button>
          )}
        </div>
      </div>

      {subTab === 'manifests' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="flex flex-col rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 font-mono">package.json</h3>
                <p className="text-xs text-slate-500">Edit dependencies and run sage install</p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleCopy('pkg', manifestText)}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
                >
                  {copiedTarget === 'pkg' ? (
                    <Check className="h-3.5 w-3.5 text-emerald-600" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  Copy
                </button>
                <button
                  type="button"
                  disabled={loading}
                  onClick={handleApply}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
                >
                  <Play className="h-3 w-3" />
                  Run sage install
                </button>
              </div>
            </div>

            {parseError && (
              <div className="border-b border-red-200 bg-red-50 px-4 py-2 text-xs text-red-700">
                {parseError}
              </div>
            )}

            <textarea
              value={manifestText}
              onChange={(e) => setManifestText(e.target.value)}
              spellCheck={false}
              aria-label="package.json editor"
              className="w-full h-[500px] p-4 font-mono text-xs leading-relaxed text-slate-800 bg-slate-50 focus:bg-white focus:outline-none resize-none"
            />
          </div>

          <div className="flex flex-col rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <SageLockIcon className="h-7 w-7 text-slate-900 shrink-0" />
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold text-slate-900 font-mono">sage.lock</h3>
                  <p className="text-xs text-slate-500">
                    Deterministic lockfile generated by the SemVer resolver
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <a
                  href="/sage-lock-icon.svg"
                  download="sage-lock-icon.svg"
                  title="Download transparent vector icon for sage.lock"
                  className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
                >
                  <Download className="h-3.5 w-3.5" />
                  SVG Icon
                </a>
                <button
                  type="button"
                  onClick={() => handleCopy('lock', lockText)}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
                >
                  {copiedTarget === 'lock' ? (
                    <Check className="h-3.5 w-3.5 text-emerald-600" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  Copy
                </button>
              </div>
            </div>
            <pre className="w-full h-[500px] overflow-auto p-4 font-mono text-xs leading-relaxed text-slate-700 bg-slate-50">
              {lockText}
            </pre>
          </div>
        </div>
      )}

      {subTab === 'workspace' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 flex flex-col rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-semibold text-slate-900 font-mono">
                    {wsYamlState?.filename ?? 'sage-workspace.yaml'}
                  </h3>
                  <span
                    className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${
                      wsYamlState?.exists
                        ? 'bg-emerald-50 text-emerald-700'
                        : 'bg-amber-50 text-amber-700'
                    }`}
                  >
                    {wsYamlState?.exists ? 'active on disk' : 'template (unsaved)'}
                  </span>
                </div>
                <p className="text-xs text-slate-500">
                  Monorepo globs, dependency catalogs, build script policy, overrides &amp; hoisting
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={wsSaving}
                  onClick={handleResetWorkspaceTemplate}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  Init / Reset
                </button>
                <button
                  type="button"
                  onClick={() => handleCopy('ws', wsYamlText)}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
                >
                  {copiedTarget === 'ws' ? (
                    <Check className="h-3.5 w-3.5 text-emerald-600" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  Copy
                </button>
                <button
                  type="button"
                  disabled={wsSaving}
                  onClick={() => handleSaveWorkspaceYaml(false)}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
                >
                  <Save className="h-3.5 w-3.5" />
                  Save
                </button>
                <button
                  type="button"
                  disabled={wsSaving || loading}
                  onClick={() => handleSaveWorkspaceYaml(true)}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
                >
                  <Play className="h-3 w-3" />
                  Save &amp; Install
                </button>
              </div>
            </div>

            {wsError && (
              <div className="border-b border-red-200 bg-red-50 px-4 py-2 text-xs text-red-700">
                {wsError}
              </div>
            )}
            {wsMessage && (
              <div className="border-b border-emerald-200 bg-emerald-50 px-4 py-2 text-xs text-emerald-800">
                {wsMessage}
              </div>
            )}

            <textarea
              value={wsYamlText}
              onChange={(e) => setWsYamlText(e.target.value)}
              spellCheck={false}
              aria-label="sage-workspace.yaml editor"
              className="w-full h-[500px] p-4 font-mono text-xs leading-relaxed text-slate-100 bg-slate-950 focus:outline-none resize-none"
            />
          </div>

          <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white overflow-hidden flex flex-col">
            <div className="border-b border-slate-200 px-4 py-3">
              <h3 className="text-sm font-semibold text-slate-900">
                Parsed Workspace Configuration
              </h3>
              <p className="text-xs text-slate-500">
                Active policy resolved from sage-workspace.yaml
              </p>
            </div>

            <div className="p-4 space-y-4 overflow-y-auto max-h-[500px] text-xs">
              <div>
                <div className="font-medium text-slate-700 mb-1.5">
                  packages ({wsYamlState?.config.packages.length ?? 0})
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(wsYamlState?.config.packages ?? []).length === 0 ? (
                    <span className="text-slate-400">No workspace globs defined</span>
                  ) : (
                    wsYamlState?.config.packages.map((pat) => (
                      <span
                        key={pat}
                        className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] text-slate-800"
                      >
                        {pat}
                      </span>
                    ))
                  )}
                </div>
              </div>

              <div>
                <div className="font-medium text-slate-700 mb-1.5">
                  catalog ({Object.keys(wsYamlState?.config.catalog ?? {}).length}) &amp; catalogs ({Object.keys(wsYamlState?.config.catalogs ?? {}).length})
                </div>
                <div className="rounded border border-slate-200 bg-slate-50 divide-y divide-slate-200/70">
                  {Object.keys(wsYamlState?.config.catalog ?? {}).length === 0 &&
                  Object.keys(wsYamlState?.config.catalogs ?? {}).length === 0 ? (
                    <div className="px-3 py-2 text-slate-400">No catalog entries configured</div>
                  ) : (
                    <>
                      {Object.entries(wsYamlState?.config.catalog ?? {}).map(([pkg, ver]) => (
                        <div key={`def-${pkg}`} className="flex items-center justify-between px-3 py-1.5 font-mono">
                          <span className="text-slate-800">{pkg}</span>
                          <span className="text-emerald-700">{ver}</span>
                        </div>
                      ))}
                      {Object.entries(wsYamlState?.config.catalogs ?? {}).map(([group, map]) =>
                        Object.entries(map).map(([pkg, ver]) => (
                          <div key={`${group}-${pkg}`} className="flex items-center justify-between px-3 py-1.5 font-mono">
                            <span className="text-slate-800">
                              <span className="text-slate-400">{group}/</span>
                              {pkg}
                            </span>
                            <span className="text-emerald-700">{ver}</span>
                          </div>
                        )),
                      )}
                    </>
                  )}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <div className="font-medium text-slate-700 mb-1.5">
                    onlyBuiltDependencies
                  </div>
                  <div className="rounded border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-700">
                    {(wsYamlState?.config.onlyBuiltDependencies ?? []).length > 0
                      ? wsYamlState?.config.onlyBuiltDependencies.join(', ')
                      : 'none'}
                  </div>
                </div>
                <div>
                  <div className="font-medium text-slate-700 mb-1.5">
                    neverBuiltDependencies
                  </div>
                  <div className="rounded border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-700">
                    {(wsYamlState?.config.neverBuiltDependencies ?? []).length > 0
                      ? wsYamlState?.config.neverBuiltDependencies.join(', ')
                      : 'none'}
                  </div>
                </div>
              </div>

              <div>
                <div className="font-medium text-slate-700 mb-1.5">
                  overrides ({Object.keys(wsYamlState?.config.overrides ?? {}).length}) &amp; patchedDependencies ({Object.keys(wsYamlState?.config.patchedDependencies ?? {}).length})
                </div>
                <div className="rounded border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-700 space-y-1">
                  {Object.keys(wsYamlState?.config.overrides ?? {}).length === 0 &&
                  Object.keys(wsYamlState?.config.patchedDependencies ?? {}).length === 0 ? (
                    <span className="text-slate-400">None configured</span>
                  ) : (
                    <>
                      {Object.entries(wsYamlState?.config.overrides ?? {}).map(([k, v]) => (
                        <div key={`ov-${k}`}>
                          override {k} → <span className="text-emerald-700">{v}</span>
                        </div>
                      ))}
                      {Object.entries(wsYamlState?.config.patchedDependencies ?? {}).map(([k, v]) => (
                        <div key={`pa-${k}`}>
                          patch {k} → <span className="text-emerald-700">{v}</span>
                        </div>
                      ))}
                    </>
                  )}
                </div>
              </div>

              <div>
                <div className="font-medium text-slate-700 mb-1.5">
                  Hoisting &amp; Linking Rules
                </div>
                <div className="rounded border border-slate-200 bg-slate-50 divide-y divide-slate-200/70 font-mono text-[11px]">
                  <div className="flex justify-between px-3 py-1.5">
                    <span className="text-slate-600">shamefullyHoist</span>
                    <span className="text-slate-900">{String(wsYamlState?.config.shamefullyHoist ?? false)}</span>
                  </div>
                  <div className="flex justify-between px-3 py-1.5">
                    <span className="text-slate-600">publicHoistPattern</span>
                    <span className="text-slate-900 truncate max-w-[180px]">
                      {(wsYamlState?.config.publicHoistPattern ?? []).join(', ') || 'none'}
                    </span>
                  </div>
                  <div className="flex justify-between px-3 py-1.5">
                    <span className="text-slate-600">linkWorkspacePackages</span>
                    <span className="text-slate-900">{String(wsYamlState?.config.linkWorkspacePackages ?? true)}</span>
                  </div>
                  <div className="flex justify-between px-3 py-1.5">
                    <span className="text-slate-600">saveWorkspaceProtocol</span>
                    <span className="text-slate-900">{String(wsYamlState?.config.saveWorkspaceProtocol ?? 'rolling')}</span>
                  </div>
                  <div className="flex justify-between px-3 py-1.5">
                    <span className="text-slate-600">autoInstallPeers</span>
                    <span className="text-slate-900">{String(wsYamlState?.config.autoInstallPeers ?? true)}</span>
                  </div>
                  <div className="flex justify-between px-3 py-1.5">
                    <span className="text-slate-600">strictPeerDependencies</span>
                    <span className="text-slate-900">{String(wsYamlState?.config.strictPeerDependencies ?? false)}</span>
                  </div>
                  <div className="flex justify-between px-3 py-1.5">
                    <span className="text-slate-600">minimumReleaseAge</span>
                    <span className="text-slate-900">{wsYamlState?.config.minimumReleaseAge ?? 0}m</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {subTab === 'store' && (
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="border-b border-slate-200 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                Content-Addressable Store, CoW Reflinks &amp; Hardlink Inodes
              </h3>
              <p className="text-xs text-slate-500">
                Streamed into ~/.sage/store/v1 and linked via CoW reflink (clonefile / FICLONE) with hardlink and copy fallback
              </p>
            </div>
            {resolved && (
              <span className="font-mono text-xs text-slate-600 tabular-nums">
                {resolved.stats.cowReflinks ?? 0} CoW · {resolved.stats.hardlinks ?? resolved.stats.totalFilesLinked} hardlinks · {resolved.stats.copies ?? 0} copies
              </span>
            )}
          </div>

          {!resolved || resolved.storeEntries.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">
              Store layout is empty. Install packages to inspect hardlink paths.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <tr>
                    <th className="px-4 py-2.5">Package</th>
                    <th className="px-4 py-2.5">Source</th>
                    <th className="px-4 py-2.5">Global Store Path</th>
                    <th className="px-4 py-2.5">Hardlink Target</th>
                    <th className="px-4 py-2.5 text-right">Inode</th>
                    <th className="px-4 py-2.5 text-right">Files</th>
                    <th className="px-4 py-2.5 text-right">Tarball</th>
                    <th className="px-4 py-2.5 text-right">Saved</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {resolved.storeEntries.map((entry) => (
                    <tr key={entry.key} className="hover:bg-slate-50">
                      <td className="px-4 py-2.5 font-mono text-xs font-medium text-slate-900">
                        {entry.key}
                      </td>
                      <td className="px-4 py-2.5 text-xs text-slate-600">
                        {entry.cached ? 'Reused' : 'Downloaded'}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-slate-600">
                        {entry.storePath}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-emerald-700">
                        {entry.linkPath}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono text-xs text-slate-500 tabular-nums">
                        {entry.inode ?? '—'}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono text-xs text-slate-600 tabular-nums">
                        {entry.fileCount}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono text-xs text-slate-600 tabular-nums">
                        {formatBytes(entry.tarballSize)}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono text-xs text-emerald-700 tabular-nums">
                        {formatBytes(entry.unpackedSize)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {subTab === 'symlinks' && (
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="border-b border-slate-200 px-4 py-3">
            <h3 className="text-sm font-semibold text-slate-900">
              pnpm-Strict Symlink Graph & .bin Executables
            </h3>
            <p className="text-xs text-slate-500">
              Direct dependencies are symlinked at node_modules/&lt;pkg&gt;, executables into node_modules/.bin/, and transitive/peer dependencies inside isolated .sage/ containers
            </p>
          </div>

          {!resolved || resolved.symlinkEntries.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">
              No symlinks created yet. Install packages to inspect the node_modules symlink tree.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <tr>
                    <th className="px-4 py-2.5">Type</th>
                    <th className="px-4 py-2.5">Package</th>
                    <th className="px-4 py-2.5">Symlink Path</th>
                    <th className="px-4 py-2.5">Target</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {resolved.symlinkEntries.map((item, idx) => (
                    <tr key={`${item.linkPath}-${idx}`} className="hover:bg-slate-50">
                      <td className="px-4 py-2.5 text-xs font-medium text-slate-700">
                        {item.kind === 'bin'
                          ? '.bin'
                          : item.kind === 'direct'
                            ? 'Direct'
                            : 'Isolated'}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-slate-900">
                        {item.packageKey}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-emerald-700">
                        {item.linkPath}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-slate-500">
                        {item.targetPath}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
