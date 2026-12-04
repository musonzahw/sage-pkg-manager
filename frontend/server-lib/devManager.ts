import { spawn, type ChildProcess } from 'child_process';
import fs from 'fs';
import path from 'path';
import type { EnterprisePackageJson } from './enterprise.ts';

export interface DevServerLogLine {
  timestamp: string;
  stream: 'stdout' | 'stderr' | 'system';
  text: string;
}

export interface ManagedDevServerSnapshot {
  id: string;
  projectName: string;
  scriptName: string;
  command: string;
  port: number;
  url: string;
  pid?: number;
  status: 'running' | 'stopped' | 'error';
  startedAt: string;
  uptimeMs: number;
  logs: DevServerLogLine[];
}

interface InternalDevProcess {
  id: string;
  projectName: string;
  scriptName: string;
  command: string;
  port: number;
  url: string;
  pid?: number;
  status: 'running' | 'stopped' | 'error';
  startedAtMs: number;
  startedAt: string;
  stoppedAtMs?: number;
  logs: DevServerLogLine[];
  child?: ChildProcess;
}

const MAX_LOG_LINES = 150;
const processes = new Map<string, InternalDevProcess>();

function appendLog(proc: InternalDevProcess, stream: DevServerLogLine['stream'], raw: string) {
  const lines = raw.split(/\r?\n/).filter((l) => l.length > 0);
  const now = new Date().toISOString();
  for (const text of lines) {
    proc.logs.push({ timestamp: now, stream, text });
  }
  if (proc.logs.length > MAX_LOG_LINES) {
    proc.logs.splice(0, proc.logs.length - MAX_LOG_LINES);
  }
}

function toSnapshot(proc: InternalDevProcess): ManagedDevServerSnapshot {
  const endMs = proc.status === 'running' ? Date.now() : (proc.stoppedAtMs ?? Date.now());
  return {
    id: proc.id,
    projectName: proc.projectName,
    scriptName: proc.scriptName,
    command: proc.command,
    port: proc.port,
    url: proc.url,
    pid: proc.pid,
    status: proc.status,
    startedAt: proc.startedAt,
    uptimeMs: Math.max(0, endMs - proc.startedAtMs),
    logs: [...proc.logs],
  };
}

function ensureStarterServerEntry(workspaceDir: string, cmdTokens: string[], pkgName: string) {
  if (cmdTokens[0] !== 'node' || !cmdTokens[1]) return;
  const entry = cmdTokens[1];
  if (entry !== 'index.js' && entry !== 'server.js') return;
  const entryPath = path.join(workspaceDir, entry);
  if (fs.existsSync(entryPath)) return;

  const sampleServer = `const http = require('http');
const portArgIdx = process.argv.findIndex((a) => a === '--port' || a === '-p');
const eqArg = process.argv.find((a) => a.startsWith('--port='));
const cliPort =
  portArgIdx !== -1 && process.argv[portArgIdx + 1]
    ? process.argv[portArgIdx + 1]
    : eqArg
      ? eqArg.slice('--port='.length)
      : '';
const port = Number(cliPort || process.env.PORT || 5173);

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ ok: true, project: ${JSON.stringify(pkgName || 'sage-app')}, port, path: req.url }));
});

server.listen(port, '127.0.0.1', () => {
  console.log(\`[sage dev] ${pkgName || 'sage-app'} ready at http://localhost:\${port}\`);
});

process.on('SIGTERM', () => {
  server.close(() => process.exit(0));
});
`;
  fs.mkdirSync(workspaceDir, { recursive: true });
  fs.writeFileSync(entryPath, sampleServer, 'utf-8');
}

export function listDevServers(): ManagedDevServerSnapshot[] {
  return Array.from(processes.values())
    .sort((a, b) => b.startedAtMs - a.startedAtMs)
    .map(toSnapshot);
}

function tokenizeScriptArgs(cmd: string): string[] {
  const tokens: string[] = [];
  let cur = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < cmd.length; i += 1) {
    const ch = cmd[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < cmd.length) {
        cur += cmd[i + 1];
        i += 1;
      } else if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur.length > 0) {
        tokens.push(cur);
        cur = '';
      }
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) tokens.push(cur);
  return tokens;
}

export async function startDevServer(
  workspaceDir: string,
  pkgJson: EnterprisePackageJson,
  options?: { scriptName?: string; port?: number; extraArgs?: string[] },
): Promise<ManagedDevServerSnapshot> {
  const scriptName = (options?.scriptName || 'dev').trim();
  const port = options?.port && Number.isFinite(options.port) ? Math.floor(options.port) : 5173;

  if (port === 3000) {
    throw new Error(
      'Port 3000 is reserved by the hosted Workbench server. Choose another port such as 5173, 5000, or 4173 (locally on the Sage CLI, port 3000 works directly).',
    );
  }
  if (port < 1024 || port > 65535) {
    throw new Error(`Invalid port ${port}. Choose a port between 1024 and 65535.`);
  }

  for (const existing of processes.values()) {
    if (existing.status === 'running' && existing.port === port) {
      throw new Error(`Port ${port} is already in use by "${existing.projectName}" (${existing.scriptName}). Stop it first or choose another port.`);
    }
  }

  const scripts = pkgJson.scripts ?? {};
  const rawScript = scripts[scriptName];
  if (!rawScript) {
    throw new Error(`Script "${scriptName}" is not defined in package.json for "${pkgJson.name}".`);
  }

  const baseTokens = tokenizeScriptArgs(rawScript.trim());
  if (baseTokens.length === 0) {
    throw new Error(`Script "${scriptName}" is empty.`);
  }

  fs.mkdirSync(workspaceDir, { recursive: true });

  const extraArgs = (options?.extraArgs ?? []).filter(Boolean);
  const isInlineEval = baseTokens[0] === 'node' && (baseTokens[1] === '-e' || baseTokens[1] === '-p' || baseTokens[1] === '--eval');
  const hasPortArg = extraArgs.some((a) => a === '--port' || a === '-p' || a.startsWith('--port='));
  const finalArgs = [
    ...baseTokens.slice(1),
    ...extraArgs,
    ...(hasPortArg || isInlineEval ? [] : ['--port', String(port)]),
  ];
  const binName = baseTokens[0];
  const binDir = path.join(workspaceDir, 'node_modules', '.bin');

  ensureStarterServerEntry(workspaceDir, baseTokens, pkgJson.name || 'sage-app');

  const localBin = path.join(binDir, path.basename(binName));
  let executable = '';
  if (fs.existsSync(localBin)) {
    executable = localBin;
  } else if (binName === 'node') {
    executable = process.execPath;
  } else {
    throw new Error(
      `Executable "${binName}" is not in node_modules/.bin. Run \`sage install\` first or switch to a Node script.`,
    );
  }

  const id = `dev-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
  const entry: InternalDevProcess = {
    id,
    projectName: pkgJson.name || 'sage-app',
    scriptName,
    command: `${binName} ${finalArgs.join(' ')}`.trim(),
    port,
    url: `http://localhost:${port}`,
    status: 'running',
    startedAtMs: Date.now(),
    startedAt: new Date().toISOString(),
    logs: [],
  };

  appendLog(entry, 'system', `Starting "${scriptName}" (${entry.command}) on port ${port}...`);

  const child = spawn(executable, finalArgs, {
    cwd: workspaceDir,
    shell: false,
    env: {
      ...process.env,
      PATH: `${binDir}:${process.env.PATH ?? ''}`,
      NODE_ENV: 'development',
      PORT: String(port),
      npm_lifecycle_event: scriptName,
    },
  });

  entry.child = child;
  entry.pid = child.pid;
  processes.set(id, entry);

  child.stdout?.on('data', (chunk: Buffer) => {
    appendLog(entry, 'stdout', chunk.toString('utf-8'));
  });
  child.stderr?.on('data', (chunk: Buffer) => {
    appendLog(entry, 'stderr', chunk.toString('utf-8'));
  });
  child.on('error', (err) => {
    entry.status = 'error';
    entry.stoppedAtMs = Date.now();
    appendLog(entry, 'stderr', `Process error: ${err.message}`);
  });
  child.on('close', (code) => {
    if (entry.status === 'running') {
      entry.status = code === 0 || code === null ? 'stopped' : 'error';
      entry.stoppedAtMs = Date.now();
      appendLog(entry, 'system', `Process exited (code ${code ?? 0}).`);
    }
  });

  await new Promise((r) => setTimeout(r, 250));
  return toSnapshot(entry);
}

export function stopDevServer(id: string): ManagedDevServerSnapshot {
  const proc = processes.get(id);
  if (!proc) {
    throw new Error(`Dev server "${id}" not found.`);
  }
  if (proc.status === 'running' && proc.child) {
    proc.status = 'stopped';
    proc.stoppedAtMs = Date.now();
    appendLog(proc, 'system', `Stopping server on port ${proc.port}...`);
    try {
      proc.child.kill('SIGTERM');
    } catch {
      // Ignore kill errors
    }
  }
  return toSnapshot(proc);
}

export function removeDevServer(id: string): void {
  const proc = processes.get(id);
  if (!proc) return;
  if (proc.status === 'running' && proc.child) {
    try {
      proc.child.kill('SIGTERM');
    } catch {
      // Ignore
    }
  }
  processes.delete(id);
}
