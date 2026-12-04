import React, { useEffect, useState } from 'react';
import { Check, Copy, Download, FileCode2 } from 'lucide-react';
import type { RustSourceFile } from '../types/sage';

export function RustSourceView() {
  const [files, setFiles] = useState<RustSourceFile[]>([]);
  const [selectedPath, setSelectedPath] = useState<string>('Cargo.toml');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    async function loadFiles() {
      try {
        setLoading(true);
        const res = await fetch('/api/sage/rust-files');
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.error || 'Failed to load Rust source files');
        }
        if (active) {
          const loaded = (data.files ?? []) as RustSourceFile[];
          setFiles(loaded);
          if (loaded.length > 0 && !loaded.some((f) => f.path === selectedPath)) {
            setSelectedPath(loaded[0].path);
          }
        }
      } catch (err) {
        if (active) {
          setError(err instanceof Error ? err.message : 'Unable to load Rust source');
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }
    loadFiles();
    return () => {
      active = false;
    };
  }, []);

  const currentFile = files.find((f) => f.path === selectedPath) ?? null;

  const handleCopy = async () => {
    if (!currentFile) return;
    try {
      await navigator.clipboard.writeText(currentFile.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // Ignore clipboard failure
    }
  };

  if (loading) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-3">
        <div className="h-8 w-64 rounded bg-slate-100 animate-pulse" />
        <div className="h-96 rounded bg-slate-100 animate-pulse" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">
        {error}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Build instructions banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-slate-200 bg-white px-4 py-3">
        <div className="space-y-0.5">
          <h2 className="text-sm font-semibold text-slate-900">
            sage-pm Rust Crate (v0.1.0)
          </h2>
          <p className="text-xs text-slate-500">
            Download the crate archive and compile natively with{' '}
            <code className="rounded bg-slate-100 px-1.5 py-0.5 text-slate-800">
              cargo build --release
            </code>{' '}
            or install with{' '}
            <code className="rounded bg-slate-100 px-1.5 py-0.5 text-slate-800">
              cargo install --path .
            </code>
          </p>
        </div>

        <a
          href="/api/sage/download-bundle"
          download="sage-rust-0.1.0.tar.gz"
          className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-800 transition-colors whitespace-nowrap shrink-0"
        >
          <Download className="h-3.5 w-3.5" />
          Download sage-rust.tar.gz
        </a>
      </div>

      {/* File Tree + Code Viewer */}
      <div className="grid grid-cols-1 lg:grid-cols-12 rounded-lg border border-slate-200 bg-white overflow-hidden">
        <aside className="lg:col-span-3 border-b lg:border-b-0 lg:border-r border-slate-200 bg-slate-50/70">
          <div className="border-b border-slate-200 px-4 py-2.5 text-xs font-medium text-slate-500">
            Crate Files ({files.length})
          </div>
          <nav className="p-2 space-y-0.5">
            {files.map((file) => {
              const active = file.path === selectedPath;
              return (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => setSelectedPath(file.path)}
                  className={`w-full flex items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left text-xs transition-colors ${
                    active
                      ? 'bg-white font-medium text-emerald-800 shadow-xs border border-slate-200'
                      : 'text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  <span className="flex items-center gap-2 font-mono truncate">
                    <FileCode2 className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                    <span className="truncate">{file.path}</span>
                  </span>
                  <span className="font-mono text-[11px] text-slate-400 tabular-nums shrink-0">
                    {file.lines}L
                  </span>
                </button>
              );
            })}
          </nav>
        </aside>

        <div className="lg:col-span-9 flex flex-col min-w-0">
          {currentFile && (
            <>
              <div className="flex items-center justify-between gap-4 border-b border-slate-200 px-4 py-2.5 bg-white">
                <div className="flex items-center gap-2 text-xs">
                  <span className="font-mono font-semibold text-slate-900">
                    {currentFile.path}
                  </span>
                  <span className="text-slate-400" aria-hidden="true">·</span>
                  <span className="text-slate-500 tabular-nums">
                    {currentFile.lines} lines
                  </span>
                </div>
                <button
                  type="button"
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
                >
                  {copied ? (
                    <Check className="h-3.5 w-3.5 text-emerald-600" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copied ? 'Copied' : 'Copy'}
                </button>
              </div>
              <div className="overflow-auto max-h-[600px] bg-slate-950 p-4 text-slate-200 font-mono text-xs leading-relaxed">
                <pre>{currentFile.content}</pre>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
