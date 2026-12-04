import { spawn } from 'child_process';
import * as esbuild from 'esbuild';
import fs from 'fs';
import path from 'path';
import type { EnterprisePackageJson } from './enterprise.ts';
import { ensureWorkspaceTests, resolveSafeWorkspacePath } from './testRunner.ts';

export interface TsExecResult {
  file: string;
  transpileMs: number;
  durationMs: number;
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface BundleOutputArtifact {
  file: string;
  bytes: number;
  kind: 'js' | 'css' | 'sourcemap' | 'asset';
}

export interface BundleResult {
  entry: string;
  outdir: string;
  minify: boolean;
  sourcemap: boolean;
  format: 'esm' | 'cjs' | 'iife';
  outputs: BundleOutputArtifact[];
  totalBytes: number;
  durationMs: number;
}

export async function runTypeScriptFile(
  workspaceDir: string,
  pkgJson: EnterprisePackageJson,
  relFile: string,
  extraArgs: string[] = [],
): Promise<TsExecResult> {
  fs.mkdirSync(workspaceDir, { recursive: true });
  ensureWorkspaceTests(
    workspaceDir,
    pkgJson.dependencies ?? {},
    pkgJson.devDependencies ?? {},
  );

  const absEntry = resolveSafeWorkspacePath(workspaceDir, relFile);
  if (!fs.existsSync(absEntry)) {
    throw new Error(`TypeScript/JS entry file "${relFile}" not found in workspace.`);
  }

  const transpileStart = performance.now();
  const compiled = await esbuild.build({
    entryPoints: [absEntry],
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node20',
    packages: 'external',
    sourcemap: 'inline',
    write: false,
    logLevel: 'silent',
  });
  const transpileMs = Math.round((performance.now() - transpileStart) * 10) / 10;

  const outBytes = compiled.outputFiles?.[0]?.contents;
  if (!outBytes) {
    throw new Error(`Failed compiling "${relFile}"`);
  }

  const runtimeDir = path.join(workspaceDir, '.sage', 'runtime');
  fs.mkdirSync(runtimeDir, { recursive: true });
  const safeBase = path.basename(relFile).replace(/[^a-zA-Z0-9._-]/g, '_');
  const outFile = path.join(runtimeDir, `${safeBase}.${Date.now()}.mjs`);
  fs.writeFileSync(outFile, Buffer.from(outBytes));

  const binDir = path.join(workspaceDir, 'node_modules', '.bin');
  const started = performance.now();

  try {
    const res = await new Promise<{ exitCode: number; stdout: string; stderr: string }>(
      (resolve, reject) => {
        const child = spawn(process.execPath, [outFile, ...extraArgs], {
          cwd: workspaceDir,
          shell: false,
          env: {
            ...process.env,
            PATH: `${binDir}:${process.env.PATH ?? ''}`,
            NODE_ENV: process.env.NODE_ENV ?? 'development',
          },
          timeout: 15000,
        });

        let stdout = '';
        let stderr = '';
        child.stdout?.on('data', (c: Buffer) => {
          if (stdout.length < 32768) stdout += c.toString('utf-8');
        });
        child.stderr?.on('data', (c: Buffer) => {
          if (stderr.length < 32768) stderr += c.toString('utf-8');
        });
        child.on('error', reject);
        child.on('close', (code) => {
          resolve({ exitCode: code ?? 1, stdout: stdout.trim(), stderr: stderr.trim() });
        });
      },
    );

    const durationMs = Math.round(performance.now() - started);
    return {
      file: relFile,
      transpileMs,
      durationMs,
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
    };
  } finally {
    try {
      fs.unlinkSync(outFile);
    } catch {
      // Ignore temp cleanup failures
    }
  }
}

export async function bundleProject(
  workspaceDir: string,
  pkgJson: EnterprisePackageJson,
  options?: {
    entry?: string;
    outdir?: string;
    minify?: boolean;
    sourcemap?: boolean;
    format?: 'esm' | 'cjs' | 'iife';
  },
): Promise<BundleResult> {
  const started = performance.now();
  fs.mkdirSync(workspaceDir, { recursive: true });
  ensureWorkspaceTests(
    workspaceDir,
    pkgJson.dependencies ?? {},
    pkgJson.devDependencies ?? {},
  );

  const candidates = options?.entry
    ? [options.entry]
    : ['src/index.tsx', 'src/index.ts', 'src/main.tsx', 'src/main.ts', 'src/math.ts', 'index.ts', 'index.js'];

  let chosenRel = '';
  for (const cand of candidates) {
    const abs = resolveSafeWorkspacePath(workspaceDir, cand);
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      chosenRel = cand;
      break;
    }
  }
  if (!chosenRel) {
    throw new Error(
      `No bundle entry file found (checked: ${candidates.join(', ')}). Pass an explicit path like \`sage build src/math.ts\`.`,
    );
  }

  const outdirRel = options?.outdir?.trim() || 'dist';
  const absEntry = resolveSafeWorkspacePath(workspaceDir, chosenRel);
  const absOutdir = resolveSafeWorkspacePath(workspaceDir, outdirRel);
  const minify = options?.minify ?? true;
  const sourcemap = options?.sourcemap ?? true;
  const format = options?.format ?? 'esm';

  fs.mkdirSync(absOutdir, { recursive: true });

  const result = await esbuild.build({
    entryPoints: [absEntry],
    outdir: absOutdir,
    bundle: true,
    minify,
    sourcemap,
    format,
    platform: format === 'cjs' ? 'node' : 'browser',
    target: ['es2022'],
    packages: 'external',
    metafile: true,
    logLevel: 'silent',
  });

  const outputs: BundleOutputArtifact[] = [];
  let totalBytes = 0;

  for (const [outPath, meta] of Object.entries(result.metafile?.outputs ?? {})) {
    const relOut = path.relative(workspaceDir, outPath).replace(/\\/g, '/');
    const bytes = meta.bytes;
    totalBytes += bytes;
    const kind: BundleOutputArtifact['kind'] = relOut.endsWith('.map')
      ? 'sourcemap'
      : relOut.endsWith('.css')
        ? 'css'
        : relOut.endsWith('.js') || relOut.endsWith('.mjs') || relOut.endsWith('.cjs')
          ? 'js'
          : 'asset';
    outputs.push({ file: relOut, bytes, kind });
  }

  return {
    entry: chosenRel,
    outdir: outdirRel,
    minify,
    sourcemap,
    format,
    outputs,
    totalBytes,
    durationMs: Math.round((performance.now() - started) * 10) / 10,
  };
}
