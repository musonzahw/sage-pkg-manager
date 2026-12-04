import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  CircleSlash,
  FileCode2,
  Play,
  Plus,
  Save,
  Search,
  Trash2,
  XCircle,
} from 'lucide-react';
import type {
  PackageJson,
  TestCaseResult,
  TestRunSummary,
  WorkspaceFileEntry,
} from '../types/sage';

interface TestRunnerViewProps {
  packageJson: PackageJson;
  running: boolean;
  summary: TestRunSummary | null;
  liveCases: TestCaseResult[];
  testError: string | null;
  onRunTests: (options?: { filter?: string; bail?: boolean }) => Promise<void>;
}

const DEFAULT_NEW_TEST_TEMPLATE = `import { describe, it, expect } from 'sage:test';

describe('custom suite', () => {
  it('verifies deterministic output', () => {
    const items = ['sage', 'hardlinks', 'symlinks'];
    expect(items).toHaveLength(3);
    expect(items).toContain('sage');
  });
});
`;

export function TestRunnerView({
  packageJson,
  running,
  summary,
  liveCases,
  testError,
  onRunTests,
}: TestRunnerViewProps) {
  const [files, setFiles] = useState<WorkspaceFileEntry[]>([]);
  const [filesLoading, setFilesLoading] = useState(false);
  const [selectedPath, setSelectedPath] = useState<string>('');
  const [editorText, setEditorText] = useState<string>('');
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);

  const [filterInput, setFilterInput] = useState('');
  const [bail, setBail] = useState(false);
  const [creatingFile, setCreatingFile] = useState(false);
  const [newFileName, setNewFileName] = useState('src/app.test.ts');

  const loadFiles = useCallback(async () => {
    setFilesLoading(true);
    setFileError(null);
    try {
      const res = await fetch(
        `/api/sage/test-files?project=${encodeURIComponent(packageJson.name)}`,
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load workspace tests');
      const loaded = (data.files ?? []) as WorkspaceFileEntry[];
      setFiles(loaded);
      if (loaded.length > 0) {
        const preferred =
          loaded.find((f) => f.path === selectedPath) ??
          loaded.find((f) => f.isTest) ??
          loaded[0];
        setSelectedPath(preferred.path);
        setEditorText(preferred.content);
        setDirty(false);
      } else {
        setSelectedPath('');
        setEditorText('');
        setDirty(false);
      }
    } catch (err) {
      setFileError(err instanceof Error ? err.message : 'Unable to load workspace test files');
    } finally {
      setFilesLoading(false);
    }
  }, [packageJson.name, selectedPath]);

  useEffect(() => {
    loadFiles();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [packageJson.name]);

  const handleSelectFile = (entry: WorkspaceFileEntry) => {
    setSelectedPath(entry.path);
    setEditorText(entry.content);
    setDirty(false);
    setFileError(null);
  };

  const handleSaveFile = async (runAfter = false) => {
    if (!selectedPath) return;
    setSaving(true);
    setFileError(null);
    try {
      const res = await fetch('/api/sage/test-files', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          project: packageJson.name,
          path: selectedPath,
          content: editorText,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Save failed');
      setFiles(data.files ?? []);
      setDirty(false);
      if (runAfter) {
        await onRunTests({ filter: filterInput, bail });
      }
    } catch (err) {
      setFileError(err instanceof Error ? err.message : 'Save failed');
    } finally {
      setSaving(false);
    }
  };

  const handleCreateFile = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newFileName.trim();
    if (!trimmed) return;
    const finalPath = trimmed.includes('.') ? trimmed : `${trimmed}.test.ts`;
    setSaving(true);
    setFileError(null);
    try {
      const res = await fetch('/api/sage/test-files', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          project: packageJson.name,
          path: finalPath,
          content: DEFAULT_NEW_TEST_TEMPLATE,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Create failed');
      const nextFiles = (data.files ?? []) as WorkspaceFileEntry[];
      setFiles(nextFiles);
      const created = nextFiles.find((f) => f.path === finalPath);
      if (created) {
        setSelectedPath(created.path);
        setEditorText(created.content);
        setDirty(false);
      }
      setCreatingFile(false);
      setNewFileName('src/feature.test.ts');
    } catch (err) {
      setFileError(err instanceof Error ? err.message : 'Failed to create file');
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteFile = async (relPath: string) => {
    setFileError(null);
    try {
      const res = await fetch('/api/sage/test-files', {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          project: packageJson.name,
          path: relPath,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Delete failed');
      const nextFiles = (data.files ?? []) as WorkspaceFileEntry[];
      setFiles(nextFiles);
      if (selectedPath === relPath) {
        const next = nextFiles[0];
        setSelectedPath(next?.path ?? '');
        setEditorText(next?.content ?? '');
        setDirty(false);
      }
    } catch (err) {
      setFileError(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  const testFilesCount = files.filter((f) => f.isTest).length;
  const activeCases = running ? liveCases : summary?.files.flatMap((f) => f.cases) ?? [];
  const passedCount = running
    ? liveCases.filter((c) => c.status === 'pass').length
    : summary?.passed ?? 0;
  const failedCount = running
    ? liveCases.filter((c) => c.status === 'fail').length
    : summary?.failed ?? 0;
  const totalCount = running ? liveCases.length : summary?.totalTests ?? 0;

  return (
    <div className="space-y-6">
      {(testError || fileError) && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800">
          {testError || fileError}
        </div>
      )}

      {/* 4-Column Summary Metrics Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 bg-white rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">Tests Passed</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span
              className={`text-2xl font-semibold tabular-nums ${
                failedCount > 0 ? 'text-red-700' : 'text-slate-900'
              }`}
            >
              {passedCount}/{totalCount}
            </span>
            <span className="text-xs text-slate-500 tabular-nums">
              {failedCount > 0
                ? `${failedCount} failed`
                : summary
                  ? `${summary.skipped} skipped`
                  : 'ready'}
            </span>
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">Assertions</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 tabular-nums">
              {running
                ? liveCases.reduce((acc, c) => acc + c.expectCount, 0)
                : summary?.expectCalls ?? 0}
            </span>
            <span className="text-xs text-slate-500">expect() calls</span>
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">Test Files</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 tabular-nums">
              {testFilesCount}
            </span>
            <span className="text-xs text-slate-500 tabular-nums">
              {files.length} workspace files
            </span>
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">Execution Time</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 tabular-nums">
              {summary ? `${summary.durationMs.toFixed(1)} ms` : '—'}
            </span>
            <span className="text-xs text-slate-500 tabular-nums">
              {summary ? `${summary.transpileMs.toFixed(1)} ms transpile` : 'esbuild TS'}
            </span>
          </div>
        </div>
      </div>

      {/* Controls Toolbar */}
      <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-[240px]">
          <div className="relative flex-1 max-w-sm min-w-[200px]">
            <Search className="h-3.5 w-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={filterInput}
              onChange={(e) => setFilterInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !running) {
                  handleSaveFile(true);
                }
              }}
              placeholder="Filter tests by file or title..."
              className="w-full rounded-md border border-slate-200 bg-slate-50 pl-8 pr-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-emerald-600 focus:bg-white focus:outline-none"
            />
          </div>

          <button
            type="button"
            onClick={() => setBail((prev) => !prev)}
            className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              bail
                ? 'border-amber-300 bg-amber-50 text-amber-800'
                : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
            }`}
          >
            --bail {bail ? 'on' : 'off'}
          </button>

          <button
            type="button"
            onClick={() => setCreatingFile((prev) => !prev)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="h-3.5 w-3.5" />
            New Test File
          </button>
        </div>

        <button
          type="button"
          disabled={running || saving}
          onClick={() => (dirty ? handleSaveFile(true) : onRunTests({ filter: filterInput, bail }))}
          className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
        >
          <Play className="h-3.5 w-3.5" />
          {running ? 'Running Tests...' : dirty ? 'Save & Run Tests' : 'Run Tests'}
        </button>
      </div>

      {creatingFile && (
        <form
          onSubmit={handleCreateFile}
          className="rounded-lg border border-slate-200 bg-white px-4 py-3 flex flex-wrap items-center gap-3"
        >
          <label className="text-xs font-medium text-slate-700 whitespace-nowrap">
            File Path:
          </label>
          <input
            type="text"
            value={newFileName}
            onChange={(e) => setNewFileName(e.target.value)}
            placeholder="src/feature.test.ts"
            className="flex-1 min-w-[200px] max-w-xs rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
          />
          <button
            type="submit"
            disabled={saving}
            className="rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 whitespace-nowrap shrink-0"
          >
            Create File
          </button>
          <button
            type="button"
            onClick={() => setCreatingFile(false)}
            className="rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            Cancel
          </button>
        </form>
      )}

      {/* Main Split Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Workspace Test Editor */}
        <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="border-b border-slate-200 px-4 py-2.5 flex items-center justify-between gap-3">
            <div className="flex items-center gap-1.5 overflow-x-auto min-w-0">
              {filesLoading ? (
                <span className="text-xs text-slate-400">Loading workspace files...</span>
              ) : files.length === 0 ? (
                <span className="text-xs text-slate-400">No workspace files yet</span>
              ) : (
                files.map((file) => {
                  const active = file.path === selectedPath;
                  const fileReport = summary?.files.find((r) => r.file === file.path);
                  return (
                    <div
                      key={file.path}
                      className={`inline-flex items-center rounded-md border transition-colors shrink-0 ${
                        active
                          ? 'border-emerald-600 bg-emerald-50 text-emerald-900'
                          : 'border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => handleSelectFile(file)}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 font-mono text-xs whitespace-nowrap"
                      >
                        <FileCode2 className="h-3.5 w-3.5 shrink-0" />
                        <span>{file.path}</span>
                        {fileReport && fileReport.failed > 0 && (
                          <span className="text-red-600 font-semibold tabular-nums">
                            ({fileReport.failed} fail)
                          </span>
                        )}
                      </button>
                      {files.length > 1 && (
                        <button
                          type="button"
                          onClick={() => handleDeleteFile(file.path)}
                          title={`Delete ${file.path}`}
                          className="pr-2 pl-0.5 py-1.5 text-slate-400 hover:text-red-600 transition-colors"
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      )}
                    </div>
                  );
                })
              )}
            </div>

            <button
              type="button"
              disabled={!dirty || saving || !selectedPath}
              onClick={() => handleSaveFile(false)}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
            >
              <Save className="h-3.5 w-3.5" />
              {saving ? 'Saving...' : dirty ? 'Save' : 'Saved'}
            </button>
          </div>

          <textarea
            value={editorText}
            onChange={(e) => {
              setEditorText(e.target.value);
              setDirty(true);
            }}
            spellCheck={false}
            aria-label="Test file source editor"
            className="w-full h-[460px] p-4 font-mono text-xs leading-relaxed text-slate-800 bg-slate-50/40 focus:bg-white focus:outline-none resize-none"
          />

          <div className="border-t border-slate-200 px-4 py-2.5 text-xs text-slate-500 flex flex-wrap items-center justify-between gap-2">
            <span>
              Inbuilt runtime: sage:test / bun:test · esbuild TS/JSX transpiler · resolves node_modules
            </span>
            <span className="font-mono tabular-nums">
              {selectedPath || '—'} · {editorText.split('\n').length} lines
            </span>
          </div>
        </div>

        {/* Right: Test Run Results */}
        <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="border-b border-slate-200 px-4 py-3 flex items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">Test Results</h3>
              <p className="text-xs text-slate-500">
                {running
                  ? 'Executing workspace test suites...'
                  : summary
                    ? `Ran ${summary.totalTests} tests across ${summary.totalFiles} files in ${summary.durationMs.toFixed(1)} ms`
                    : 'Run tests to inspect assertions and timings'}
              </p>
            </div>
          </div>

          <div className="max-h-[505px] overflow-y-auto divide-y divide-slate-100">
            {activeCases.length === 0 && !running && !summary && (
              <div className="p-8 text-center space-y-3">
                <p className="text-xs text-slate-500">
                  No test run recorded for <span className="font-mono">{packageJson.name}</span> yet.
                </p>
                <button
                  type="button"
                  onClick={() => onRunTests({ filter: filterInput, bail })}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-800 transition-colors"
                >
                  <Play className="h-3.5 w-3.5" />
                  Run sage test
                </button>
              </div>
            )}

            {summary && !running && summary.files.length === 0 && (
              <div className="p-8 text-center text-xs text-slate-500">
                No test files matched (*.test.ts, *.spec.ts, *.test.js).
              </div>
            )}

            {(running ? [{ file: 'Live Stream', cases: liveCases, durationMs: 0, passed: passedCount, failed: failedCount }] : summary?.files ?? []).map(
              (fileReport) => (
                <div key={fileReport.file} className="p-4 space-y-2.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-mono font-semibold text-slate-900 truncate">
                      {fileReport.file}
                    </span>
                    <span className="text-slate-500 tabular-nums whitespace-nowrap shrink-0">
                      {fileReport.passed} pass · {fileReport.failed} fail
                      {!running && ` · ${fileReport.durationMs.toFixed(2)} ms`}
                    </span>
                  </div>

                  <div className="space-y-1.5">
                    {fileReport.cases.map((tc) => (
                      <div key={tc.id} className="space-y-1.5">
                        <div className="flex items-start justify-between gap-3 py-1 text-xs">
                          <div className="flex items-start gap-2 min-w-0">
                            {tc.status === 'pass' ? (
                              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 shrink-0 mt-0.5" />
                            ) : tc.status === 'fail' ? (
                              <XCircle className="h-3.5 w-3.5 text-red-600 shrink-0 mt-0.5" />
                            ) : (
                              <CircleSlash className="h-3.5 w-3.5 text-amber-600 shrink-0 mt-0.5" />
                            )}
                            <div className="min-w-0">
                              <div
                                className={`font-medium ${
                                  tc.status === 'fail' ? 'text-red-800' : 'text-slate-800'
                                }`}
                              >
                                {tc.fullName}
                              </div>
                              <div className="text-[11px] text-slate-500 tabular-nums">
                                {tc.status.toUpperCase()} · {tc.expectCount} expect
                              </div>
                            </div>
                          </div>
                          <span className="font-mono text-[11px] text-slate-500 tabular-nums whitespace-nowrap shrink-0">
                            {tc.durationMs.toFixed(2)} ms
                          </span>
                        </div>

                        {tc.error && (
                          <div className="rounded-md border border-red-200 bg-red-50/70 p-2.5 font-mono text-[11px] text-red-900 space-y-1">
                            <div className="font-semibold">{tc.error.message}</div>
                            {tc.error.expected !== undefined && (
                              <div className="text-emerald-800">
                                Expected: {tc.error.expected}
                              </div>
                            )}
                            {tc.error.received !== undefined && (
                              <div className="text-red-800">
                                Received: {tc.error.received}
                              </div>
                            )}
                          </div>
                        )}

                        {tc.logs.length > 0 && (
                          <div className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] text-slate-600 space-y-0.5">
                            {tc.logs.map((line, i) => (
                              <div key={i}>{line}</div>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              ),
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
