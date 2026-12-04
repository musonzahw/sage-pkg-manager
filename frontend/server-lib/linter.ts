import * as esbuild from 'esbuild';
import fs from 'fs';
import path from 'path';
import { isTestFileName, resolveSafeWorkspacePath } from './testRunner.ts';

export interface LintDiagnostic {
  file: string;
  line: number;
  column: number;
  severity: 'error' | 'warning';
  rule: string;
  message: string;
  fixable: boolean;
}

export interface LintReport {
  filesScanned: number;
  filesWithIssues: number;
  errors: number;
  warnings: number;
  fixedCount: number;
  diagnostics: LintDiagnostic[];
  durationMs: number;
}

export interface FormatConfig {
  tabWidth: number;
  useTabs: boolean;
  semi: boolean;
  singleQuote: boolean;
  endOfLine: 'lf' | 'crlf';
}

export interface FormatFileResult {
  file: string;
  changed: boolean;
}

export interface FormatReport {
  filesScanned: number;
  changedFiles: number;
  unchangedFiles: number;
  checkOnly: boolean;
  files: FormatFileResult[];
  durationMs: number;
}

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.sage',
  'dist',
  'build',
  'target',
  '.next',
  'coverage',
]);

const LINT_EXTS = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts', '.json']);
const FORMAT_EXTS = new Set([
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.json',
  '.css',
  '.md',
  '.yaml',
  '.yml',
]);

function isLintableFile(filePath: string): boolean {
  return LINT_EXTS.has(path.extname(filePath).toLowerCase());
}

function isFormattableFile(filePath: string): boolean {
  return FORMAT_EXTS.has(path.extname(filePath).toLowerCase());
}

function collectTargetFiles(
  workspaceDir: string,
  targets: string[] | undefined,
  predicate: (p: string) => boolean,
): string[] {
  const roots =
    targets && targets.length > 0
      ? targets.map((t) => resolveSafeWorkspacePath(workspaceDir, t))
      : [workspaceDir];

  const found = new Set<string>();

  for (const root of roots) {
    if (!fs.existsSync(root)) {
      throw new Error(`Target path does not exist: ${path.relative(workspaceDir, root) || '.'}`);
    }
    const stat = fs.statSync(root);
    if (stat.isFile()) {
      if (predicate(root)) {
        found.add(root);
      }
      continue;
    }
    const stack = [root];
    while (stack.length > 0) {
      const dir = stack.pop()!;
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.isDirectory()) {
          if (!SKIP_DIRS.has(entry.name)) {
            stack.push(path.join(dir, entry.name));
          }
        } else if (entry.isFile()) {
          const full = path.join(dir, entry.name);
          if (predicate(full)) {
            found.add(full);
          }
        }
      }
    }
  }

  return Array.from(found).sort();
}

function maskNonCode(src: string): string {
  type State = 'code' | 'single' | 'double' | 'template' | 'lineComment' | 'blockComment';
  let state: State = 'code';
  let out = '';

  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    const next = src[i + 1];

    if (state === 'code') {
      if (ch === '/' && next === '/') {
        out += '  ';
        state = 'lineComment';
        i += 1;
        continue;
      }
      if (ch === '/' && next === '*') {
        out += '  ';
        state = 'blockComment';
        i += 1;
        continue;
      }
      if (ch === "'") {
        out += "'";
        state = 'single';
        continue;
      }
      if (ch === '"') {
        out += '"';
        state = 'double';
        continue;
      }
      if (ch === '`') {
        out += '`';
        state = 'template';
        continue;
      }
      out += ch;
    } else if (state === 'single') {
      if (ch === '\\' && next !== undefined) {
        out += next === '\n' ? ' \n' : '  ';
        i += 1;
        continue;
      }
      if (ch === "'" || ch === '\n') {
        out += ch;
        state = 'code';
      } else {
        out += ' ';
      }
    } else if (state === 'double') {
      if (ch === '\\' && next !== undefined) {
        out += next === '\n' ? ' \n' : '  ';
        i += 1;
        continue;
      }
      if (ch === '"' || ch === '\n') {
        out += ch;
        state = 'code';
      } else {
        out += ' ';
      }
    } else if (state === 'template') {
      if (ch === '\\' && next !== undefined) {
        out += next === '\n' ? ' \n' : '  ';
        i += 1;
        continue;
      }
      if (ch === '`') {
        out += '`';
        state = 'code';
      } else if (ch === '\n') {
        out += '\n';
      } else {
        out += ' ';
      }
    } else if (state === 'lineComment') {
      if (ch === '\n') {
        out += '\n';
        state = 'code';
      } else {
        out += ' ';
      }
    } else if (state === 'blockComment') {
      if (ch === '*' && next === '/') {
        out += '  ';
        state = 'code';
        i += 1;
        continue;
      }
      out += ch === '\n' ? '\n' : ' ';
    }
  }

  return out;
}

function isIdentChar(ch: string): boolean {
  return /[a-zA-Z0-9_$]/.test(ch);
}

function findWordColumn(line: string, word: string): number | null {
  let start = 0;
  while (start <= line.length) {
    const idx = line.indexOf(word, start);
    if (idx === -1) return null;
    const beforeOk = idx === 0 || !isIdentChar(line[idx - 1]);
    const afterIdx = idx + word.length;
    const afterOk = afterIdx >= line.length || !isIdentChar(line[afterIdx]);
    if (beforeOk && afterOk) {
      return idx + 1;
    }
    start = afterIdx;
  }
  return null;
}

function findLooseEqualityColumn(line: string): number | null {
  for (let i = 0; i + 1 < line.length; i += 1) {
    const two = line.slice(i, i + 2);
    if (two === '==' || two === '!=') {
      const prev = i > 0 ? line[i - 1] : '';
      const next = line[i + 2] ?? '';
      const prevSpecial = prev === '=' || prev === '!' || prev === '<' || prev === '>';
      const nextSpecial = next === '=' || next === '>';
      if (!prevSpecial && !nextSpecial) {
        const after = line.slice(i + 2).trimStart();
        if (!after.startsWith('null') && !after.startsWith('undefined')) {
          return i + 1;
        }
      }
    }
  }
  return null;
}

function getEsbuildLoader(filePath: string): esbuild.Loader {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.tsx') return 'tsx';
  if (ext === '.ts' || ext === '.mts' || ext === '.cts') return 'ts';
  if (ext === '.jsx') return 'jsx';
  return 'js';
}

export function lintSource(relPath: string, raw: string, isTest: boolean): LintDiagnostic[] {
  const diags: LintDiagnostic[] = [];
  const lower = relPath.toLowerCase();

  if (lower.endsWith('.json')) {
    try {
      JSON.parse(raw);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid JSON';
      let line = 1;
      let column = 1;
      const posMatch = /position\s+(\d+)/i.exec(msg);
      if (posMatch) {
        const offset = Math.min(raw.length, Number(posMatch[1]) || 0);
        const prefix = raw.slice(0, offset);
        const lines = prefix.split('\n');
        line = lines.length;
        column = (lines[lines.length - 1]?.length ?? 0) + 1;
      }
      diags.push({
        file: relPath,
        line,
        column,
        severity: 'error',
        rule: 'valid-json',
        message: `Invalid JSON: ${msg}`,
        fixable: false,
      });
    }
    return diags;
  }

  try {
    esbuild.transformSync(raw, {
      loader: getEsbuildLoader(relPath),
      format: 'esm',
      sourcefile: relPath,
    });
  } catch (err) {
    const failure = err as {
      errors?: Array<{ text: string; location?: { line: number; column: number } | null }>;
      message?: string;
    };
    if (failure.errors && failure.errors.length > 0) {
      for (const e of failure.errors) {
        diags.push({
          file: relPath,
          line: e.location?.line ?? 1,
          column: (e.location?.column ?? 0) + 1,
          severity: 'error',
          rule: 'syntax-error',
          message: e.text,
          fixable: false,
        });
      }
    } else {
      diags.push({
        file: relPath,
        line: 1,
        column: 1,
        severity: 'error',
        rule: 'syntax-error',
        message: failure.message ?? 'Syntax error',
        fixable: false,
      });
    }
  }

  const masked = maskNonCode(raw);
  const rawLines = raw.split(/\r?\n/);
  const maskedLines = masked.split(/\r?\n/);

  for (let idx = 0; idx < maskedLines.length; idx += 1) {
    const lineNo = idx + 1;
    const rawLine = rawLines[idx] ?? '';
    const mline = maskedLines[idx] ?? '';

    if (rawLine.endsWith(' ') || rawLine.endsWith('\t')) {
      diags.push({
        file: relPath,
        line: lineNo,
        column: rawLine.trimEnd().length + 1,
        severity: 'warning',
        rule: 'no-trailing-spaces',
        message: 'Trailing whitespace',
        fixable: true,
      });
    }

    const debuggerCol = findWordColumn(mline, 'debugger');
    if (debuggerCol !== null) {
      diags.push({
        file: relPath,
        line: lineNo,
        column: debuggerCol,
        severity: 'error',
        rule: 'no-debugger',
        message: "Unexpected 'debugger' statement",
        fixable: true,
      });
    }

    const varCol = findWordColumn(mline, 'var');
    if (varCol !== null) {
      const trimmed = mline.trimStart();
      if (trimmed.startsWith('var ') || trimmed.startsWith('export var ')) {
        diags.push({
          file: relPath,
          line: lineNo,
          column: varCol,
          severity: 'error',
          rule: 'no-var',
          message: "Unexpected 'var', use 'let' or 'const' instead",
          fixable: true,
        });
      }
    }

    const evalCol = findWordColumn(mline, 'eval');
    if (evalCol !== null) {
      const after = mline.slice(evalCol - 1);
      if (after.startsWith('eval(') || after.startsWith('eval (')) {
        diags.push({
          file: relPath,
          line: lineNo,
          column: evalCol,
          severity: 'error',
          rule: 'no-eval',
          message: 'eval can be harmful and opens code-injection risks',
          fixable: false,
        });
      }
    }

    const eqCol = findLooseEqualityColumn(mline);
    if (eqCol !== null) {
      diags.push({
        file: relPath,
        line: lineNo,
        column: eqCol,
        severity: 'warning',
        rule: 'eqeqeq',
        message: "Expected '===' or '!==' instead of loose equality",
        fixable: false,
      });
    }

    if (!isTest) {
      const consoleCol = findWordColumn(mline, 'console');
      if (consoleCol !== null) {
        const after = mline.slice(consoleCol - 1);
        if (after.startsWith('console.log(') || after.startsWith('console.debug(')) {
          diags.push({
            file: relPath,
            line: lineNo,
            column: consoleCol,
            severity: 'warning',
            rule: 'no-console',
            message: 'Unexpected console statement',
            fixable: false,
          });
        }
      }
    }

    for (const fnName of ['alert', 'confirm', 'prompt']) {
      const col = findWordColumn(mline, fnName);
      if (col !== null && mline.slice(col - 1).startsWith(`${fnName}(`)) {
        diags.push({
          file: relPath,
          line: lineNo,
          column: col,
          severity: 'warning',
          rule: 'no-alert',
          message: `Unexpected ${fnName}() call`,
          fixable: false,
        });
      }
    }

    if (mline.includes('catch') && mline.includes('{}')) {
      const catchCol = findWordColumn(mline, 'catch');
      if (catchCol !== null) {
        diags.push({
          file: relPath,
          line: lineNo,
          column: catchCol,
          severity: 'warning',
          rule: 'no-empty-catch',
          message: 'Empty catch block; handle or rethrow the error',
          fixable: false,
        });
      }
    }
  }

  return diags;
}

export function applyLintFixes(raw: string): { updated: string; fixed: number } {
  const hadTrailingNl = raw.endsWith('\n');
  const masked = maskNonCode(raw);
  const rawLines = raw.split(/\r?\n/);
  if (hadTrailingNl && rawLines[rawLines.length - 1] === '') {
    rawLines.pop();
  }
  const maskedLines = masked.split(/\r?\n/);
  const outLines: string[] = [];
  let fixed = 0;

  for (let idx = 0; idx < rawLines.length; idx += 1) {
    let cur = rawLines[idx] ?? '';
    const mline = maskedLines[idx] ?? '';

    const trimmedEnd = cur.replace(/[ \t]+$/, '');
    if (trimmedEnd.length !== cur.length) {
      cur = trimmedEnd;
      fixed += 1;
    }

    const mTrim = mline.trim();
    if (mTrim === 'debugger;' || mTrim === 'debugger') {
      fixed += 1;
      continue;
    }

    const mStart = mline.trimStart();
    if (mStart.startsWith('var ') || mStart.startsWith('export var ')) {
      const col = findWordColumn(mline, 'var');
      if (col !== null) {
        const pos = col - 1;
        if (cur.slice(pos, pos + 3) === 'var') {
          cur = `${cur.slice(0, pos)}let${cur.slice(pos + 3)}`;
          fixed += 1;
        }
      }
    }

    outLines.push(cur);
  }

  let updated = outLines.join('\n');
  if (hadTrailingNl && updated.length > 0) {
    updated += '\n';
  }
  return { updated, fixed };
}

export function loadFormatConfig(workspaceDir: string): FormatConfig {
  const cfg: FormatConfig = {
    tabWidth: 2,
    useTabs: false,
    semi: true,
    singleQuote: true,
    endOfLine: 'lf',
  };

  const applyPartial = (parsed: Partial<FormatConfig>) => {
    if (typeof parsed.tabWidth === 'number' && parsed.tabWidth >= 1 && parsed.tabWidth <= 8) {
      cfg.tabWidth = parsed.tabWidth;
    }
    if (typeof parsed.useTabs === 'boolean') {
      cfg.useTabs = parsed.useTabs;
    }
    if (typeof parsed.semi === 'boolean') {
      cfg.semi = parsed.semi;
    }
    if (typeof parsed.singleQuote === 'boolean') {
      cfg.singleQuote = parsed.singleQuote;
    }
    if (parsed.endOfLine === 'lf' || parsed.endOfLine === 'crlf') {
      cfg.endOfLine = parsed.endOfLine;
    }
  };

  for (const candidate of ['.prettierrc', '.prettierrc.json']) {
    const abs = path.join(workspaceDir, candidate);
    if (fs.existsSync(abs)) {
      try {
        applyPartial(JSON.parse(fs.readFileSync(abs, 'utf-8')) as Partial<FormatConfig>);
        return cfg;
      } catch {
        // Ignore malformed .prettierrc
      }
    }
  }

  const pkgPath = path.join(workspaceDir, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const parsedPkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as {
        prettier?: Partial<FormatConfig>;
      };
      if (parsedPkg.prettier && typeof parsedPkg.prettier === 'object') {
        applyPartial(parsedPkg.prettier);
      }
    } catch {
      // Ignore malformed package.json
    }
  }

  return cfg;
}

export function formatSource(relPath: string, raw: string, cfg: FormatConfig): string {
  const lower = relPath.toLowerCase();
  const newline = cfg.endOfLine === 'crlf' ? '\r\n' : '\n';
  const indentUnit = cfg.useTabs ? '\t' : ' '.repeat(cfg.tabWidth);

  if (lower.endsWith('.json')) {
    try {
      const parsed = JSON.parse(raw);
      const formatted = `${JSON.stringify(parsed, null, indentUnit)}\n`;
      return newline === '\r\n' ? formatted.replace(/\n/g, '\r\n') : formatted;
    } catch {
      return raw;
    }
  }

  const normalized = raw.replace(/\r\n/g, '\n');
  const ext = path.extname(lower);
  const isCode = ['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts', '.css'].includes(
    ext,
  );

  if (!isCode) {
    const lines: string[] = [];
    let blankRun = 0;
    for (const line of normalized.split('\n')) {
      const trimmed = line.replace(/[ \t]+$/, '');
      if (trimmed.length === 0) {
        blankRun += 1;
        if (blankRun <= 1 && lines.length > 0) {
          lines.push('');
        }
      } else {
        blankRun = 0;
        lines.push(trimmed);
      }
    }
    while (lines.length > 0 && lines[lines.length - 1] === '') {
      lines.pop();
    }
    if (lines.length === 0) return '';
    return `${lines.join(newline)}${newline}`;
  }

  const masked = maskNonCode(normalized);
  const maskedLines = masked.split('\n');
  const rawLines = normalized.split('\n');

  let depth = 0;
  const outLines: string[] = [];
  let blankRun = 0;

  for (let idx = 0; idx < rawLines.length; idx += 1) {
    const trimmed = (rawLines[idx] ?? '').replace(/[ \t]+$/, '').replace(/^[ \t]+/, '');
    const mline = (maskedLines[idx] ?? '').trim();

    if (trimmed.length === 0) {
      blankRun += 1;
      if (blankRun <= 1 && outLines.length > 0) {
        outLines.push('');
      }
      continue;
    }
    blankRun = 0;

    if (trimmed.startsWith('*') && !trimmed.startsWith('*/') && mline.length === 0) {
      outLines.push(`${indentUnit.repeat(depth)} ${trimmed}`);
      continue;
    }

    let leadingClosers = 0;
    for (const ch of mline) {
      if (ch === '}' || ch === ']' || ch === ')') {
        leadingClosers += 1;
      } else {
        break;
      }
    }
    const lineDepth = Math.max(0, depth - leadingClosers);
    outLines.push(`${indentUnit.repeat(lineDepth)}${trimmed}`);

    let opens = 0;
    let closes = 0;
    for (const ch of mline) {
      if (ch === '{' || ch === '[' || ch === '(') opens += 1;
      else if (ch === '}' || ch === ']' || ch === ')') closes += 1;
    }
    depth = Math.max(0, depth + opens - closes);
  }

  while (outLines.length > 0 && outLines[outLines.length - 1] === '') {
    outLines.pop();
  }
  if (outLines.length === 0) return '';
  return `${outLines.join(newline)}${newline}`;
}

export function runWorkspaceLint(
  workspaceDir: string,
  options?: {
    paths?: string[];
    fix?: boolean;
  },
): LintReport {
  const started = performance.now();
  const files = collectTargetFiles(workspaceDir, options?.paths, isLintableFile);
  let fixedCount = 0;
  const diagnostics: LintDiagnostic[] = [];
  const filesWithIssues = new Set<string>();

  for (const absPath of files) {
    const rel = path.relative(workspaceDir, absPath).replace(/\\/g, '/');
    let content: string;
    try {
      content = fs.readFileSync(absPath, 'utf-8');
    } catch {
      continue;
    }

    if (options?.fix && !rel.toLowerCase().endsWith('.json')) {
      const { updated, fixed } = applyLintFixes(content);
      if (fixed > 0 && updated !== content) {
        fs.writeFileSync(absPath, updated, 'utf-8');
        content = updated;
        fixedCount += fixed;
      }
    }

    const fileDiags = lintSource(rel, content, isTestFileName(rel));
    if (fileDiags.length > 0) {
      filesWithIssues.add(rel);
      diagnostics.push(...fileDiags);
    }
  }

  const errors = diagnostics.filter((d) => d.severity === 'error').length;
  const warnings = diagnostics.filter((d) => d.severity === 'warning').length;

  return {
    filesScanned: files.length,
    filesWithIssues: filesWithIssues.size,
    errors,
    warnings,
    fixedCount,
    diagnostics,
    durationMs: Number((performance.now() - started).toFixed(2)),
  };
}

export function runWorkspaceFormat(
  workspaceDir: string,
  options?: {
    paths?: string[];
    check?: boolean;
  },
): FormatReport {
  const started = performance.now();
  const checkOnly = Boolean(options?.check);
  const cfg = loadFormatConfig(workspaceDir);
  const files = collectTargetFiles(workspaceDir, options?.paths, isFormattableFile);
  const results: FormatFileResult[] = [];
  let changedFiles = 0;

  for (const absPath of files) {
    const rel = path.relative(workspaceDir, absPath).replace(/\\/g, '/');
    let raw: string;
    try {
      raw = fs.readFileSync(absPath, 'utf-8');
    } catch {
      continue;
    }

    const formatted = formatSource(rel, raw, cfg);
    const changed = formatted !== raw;
    if (changed) {
      changedFiles += 1;
      if (!checkOnly) {
        fs.writeFileSync(absPath, formatted, 'utf-8');
      }
    }
    results.push({ file: rel, changed });
  }

  return {
    filesScanned: results.length,
    changedFiles,
    unchangedFiles: Math.max(0, results.length - changedFiles),
    checkOnly,
    files: results,
    durationMs: Number((performance.now() - started).toFixed(2)),
  };
}
