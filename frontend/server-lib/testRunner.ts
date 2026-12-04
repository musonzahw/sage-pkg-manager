import * as esbuild from 'esbuild';
import fs from 'fs';
import { createRequire } from 'module';
import path from 'path';
import util from 'util';
import vm from 'vm';

export interface WorkspaceFileEntry {
  path: string;
  content: string;
  isTest: boolean;
  sizeBytes: number;
  lines: number;
}

export interface TestCaseResult {
  id: string;
  file: string;
  suitePath: string[];
  name: string;
  fullName: string;
  status: 'pass' | 'fail' | 'skip' | 'todo';
  durationMs: number;
  expectCount: number;
  error?: {
    message: string;
    expected?: string;
    received?: string;
    stack?: string;
  };
  logs: string[];
}

export interface TestFileReport {
  file: string;
  transpileMs: number;
  durationMs: number;
  passed: number;
  failed: number;
  skipped: number;
  todo: number;
  expectCalls: number;
  loadError?: string;
  cases: TestCaseResult[];
}

export interface TestRunSummary {
  projectName: string;
  filter: string;
  bail: boolean;
  timeoutMs: number;
  passed: number;
  failed: number;
  skipped: number;
  todo: number;
  totalTests: number;
  totalFiles: number;
  expectCalls: number;
  transpileMs: number;
  durationMs: number;
  files: TestFileReport[];
}

export interface TestStreamEvent {
  type: 'start' | 'file-start' | 'case' | 'file-complete' | 'complete';
  totalFiles?: number;
  file?: string;
  caseResult?: TestCaseResult;
  fileReport?: TestFileReport;
  summary?: TestRunSummary;
}

export function sanitizeWorkspaceName(projectName: string): string {
  return (projectName || 'sage-app').replace(/[^a-zA-Z0-9._-]/g, '-');
}

export function getWorkspaceDir(workspacesRoot: string, projectName: string): string {
  return path.join(workspacesRoot, sanitizeWorkspaceName(projectName));
}

export function isTestFileName(relPath: string): boolean {
  const base = path.basename(relPath);
  return /\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$/.test(base) || /_test\.(ts|tsx|js|jsx)$/.test(base);
}

export function resolveSafeWorkspacePath(workspaceDir: string, relPath: string): string {
  const normalized = path.posix.normalize(relPath.replace(/\\/g, '/')).replace(/^\/+/, '');
  if (
    !normalized ||
    normalized === '.' ||
    normalized.startsWith('..') ||
    normalized.includes('/../') ||
    normalized === 'node_modules' ||
    normalized.startsWith('node_modules/')
  ) {
    throw new Error(`Invalid workspace file path: "${relPath}"`);
  }
  const abs = path.resolve(workspaceDir, normalized);
  const rootWithSep = path.resolve(workspaceDir) + path.sep;
  if (!abs.startsWith(rootWithSep)) {
    throw new Error(`Path escapes workspace root: "${relPath}"`);
  }
  return abs;
}

function listWorkspaceSourceFiles(workspaceDir: string, current = workspaceDir): string[] {
  if (!fs.existsSync(current)) return [];
  const out: string[] = [];
  for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
    if (
      entry.name === 'node_modules' ||
      entry.name === '.git' ||
      entry.name === '.sage' ||
      entry.name === 'dist'
    ) {
      continue;
    }
    const full = path.join(current, entry.name);
    if (entry.isDirectory()) {
      out.push(...listWorkspaceSourceFiles(workspaceDir, full));
    } else if (entry.isFile()) {
      if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(entry.name)) {
        out.push(path.relative(workspaceDir, full).replace(/\\/g, '/'));
      }
    }
  }
  return out.sort();
}

export function ensureWorkspaceTests(
  workspaceDir: string,
  dependencies: Record<string, string> = {},
  devDependencies: Record<string, string> = {},
): WorkspaceFileEntry[] {
  fs.mkdirSync(workspaceDir, { recursive: true });
  const existing = listWorkspaceSourceFiles(workspaceDir);
  const hasAnyTest = existing.some((f) => isTestFileName(f));

  if (!hasAnyTest) {
    const allDeps = { ...dependencies, ...devDependencies };

    const mathHelper = `export function add(a: number, b: number): number {
  return a + b;
}

export function clamp(value: number, min: number, max: number): number {
  if (min > max) {
    throw new RangeError('min cannot exceed max');
  }
  return Math.min(Math.max(value, min), max);
}

export async function fetchQuoteAsync(id: string): Promise<{ id: string; ok: boolean }> {
  await new Promise((resolve) => setTimeout(resolve, 2));
  return { id, ok: id.length > 0 };
}
`;

    const coreTest = `import { describe, test, expect, beforeEach, mock, spyOn } from 'sage:test';
import { add, clamp, fetchQuoteAsync } from './math';

describe('math utilities', () => {
  let seed = 0;

  beforeEach(() => {
    seed = 10;
  });

  test('adds numbers cleanly', () => {
    expect(add(seed, 32)).toBe(42);
    expect([1, 2, 3]).toHaveLength(3);
  });

  test('clamps out-of-range values and throws on invalid bounds', () => {
    expect(clamp(150, 0, 100)).toBe(100);
    expect(clamp(-5, 0, 100)).toBe(0);
    expect(() => clamp(5, 20, 10)).toThrow('min cannot exceed max');
  });

  test('resolves async operations', async () => {
    await expect(fetchQuoteAsync('sage-1')).resolves.toEqual({ id: 'sage-1', ok: true });
  });

  test('tracks mock calls and spies', () => {
    const formatter = mock((name: string) => \`pkg:\${name}\`);
    expect(formatter('zod')).toBe('pkg:zod');
    expect(formatter).toHaveBeenCalledTimes(1);
    expect(formatter).toHaveBeenCalledWith('zod');

    const store = { getVersion: (n: string) => \`\${n}@1.0.0\` };
    const spy = spyOn(store, 'getVersion');
    store.getVersion('sage');
    expect(spy).toHaveBeenCalledWith('sage');
    spy.mockRestore();
  });
});
`;

    const filesToSeed: Array<{ rel: string; content: string }> = [
      { rel: 'src/math.ts', content: mathHelper },
      { rel: 'src/math.test.ts', content: coreTest },
    ];

    if (allDeps['zod']) {
      filesToSeed.push({
        rel: 'src/schema.test.ts',
        content: `import { describe, it, expect } from 'sage:test';
import { z } from 'zod';

const PackageManifest = z.object({
  name: z.string().min(1),
  version: z.string().regex(/^\\d+\\.\\d+\\.\\d+/),
  private: z.boolean().optional(),
});

describe('zod manifest validation (via Sage node_modules)', () => {
  it('accepts a valid package manifest', () => {
    const parsed = PackageManifest.parse({
      name: 'sage-starter',
      version: '0.1.0',
    });
    expect(parsed).toEqual({ name: 'sage-starter', version: '0.1.0' });
  });

  it('rejects invalid semver strings', () => {
    const res = PackageManifest.safeParse({ name: 'broken', version: 'latest' });
    expect(res.success).toBe(false);
  });
});
`,
      });
    } else if (allDeps['semver']) {
      filesToSeed.push({
        rel: 'src/semver.test.ts',
        content: `import { describe, it, expect } from 'sage:test';
import semver from 'semver';

describe('semver resolution (via Sage node_modules)', () => {
  it('picks the highest matching version', () => {
    const matched = semver.maxSatisfying(['1.2.0', '1.9.4', '2.0.0'], '^1.0.0');
    expect(matched).toBe('1.9.4');
  });

  it('validates prerelease ranges', () => {
    expect(semver.satisfies('2.1.0', '>=2.0.0 <3.0.0')).toBe(true);
  });
});
`,
      });
    } else if (allDeps['express']) {
      filesToSeed.push({
        rel: 'src/router.test.ts',
        content: `import { describe, it, expect } from 'sage:test';
import express from 'express';

describe('express app integration (via Sage node_modules)', () => {
  it('initializes an express router and settings', () => {
    const app = express();
    app.set('env', 'test');
    expect(app.get('env')).toBe('test');
    expect(typeof app.use).toBe('function');
  });
});
`,
      });
    } else if (allDeps['react']) {
      filesToSeed.push({
        rel: 'src/react.test.ts',
        content: `import { describe, it, expect } from 'sage:test';
import React from 'react';

describe('react element creation (via Sage node_modules)', () => {
  it('creates an element with props and children', () => {
    const el = React.createElement('button', { type: 'button' }, 'Run sage test');
    expect(el.type).toBe('button');
    expect(el.props.children).toBe('Run sage test');
  });
});
`,
      });
    }

    for (const item of filesToSeed) {
      const target = resolveSafeWorkspacePath(workspaceDir, item.rel);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, item.content, 'utf-8');
    }
  }

  return getWorkspaceFiles(workspaceDir);
}

export function getWorkspaceFiles(workspaceDir: string): WorkspaceFileEntry[] {
  const relPaths = listWorkspaceSourceFiles(workspaceDir);
  return relPaths.map((relPath) => {
    const abs = path.join(workspaceDir, relPath);
    const content = fs.readFileSync(abs, 'utf-8');
    return {
      path: relPath,
      content,
      isTest: isTestFileName(relPath),
      sizeBytes: Buffer.byteLength(content, 'utf-8'),
      lines: content.split('\n').length,
    };
  });
}

class AssertionFailure extends Error {
  expected?: string;
  received?: string;
  constructor(message: string, expected?: string, received?: string) {
    super(message);
    this.name = 'AssertionFailure';
    this.expected = expected;
    this.received = received;
  }
}

function formatInspect(val: unknown): string {
  return util.inspect(val, { depth: 4, colors: false, breakLength: 80 });
}

function isPlainObjectCrossRealm(val: unknown): val is Record<string, unknown> {
  if (typeof val !== 'object' || val === null) return false;
  const proto = Object.getPrototypeOf(val);
  if (proto === null) return true;
  return proto.constructor?.name === 'Object' && Object.getPrototypeOf(proto) === null;
}

function deepEqual(a: unknown, b: unknown, strict = false, seen = new WeakMap<object, WeakSet<object>>()): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (typeof a !== 'object' || typeof b !== 'object') return false;

  let visitedForA = seen.get(a);
  if (visitedForA?.has(b)) return true;
  if (!visitedForA) {
    visitedForA = new WeakSet();
    seen.set(a, visitedForA);
  }
  visitedForA.add(b);

  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!deepEqual(a[i], b[i], strict, seen)) return false;
    }
    return true;
  }

  if (a instanceof Date || b instanceof Date) {
    return a instanceof Date && b instanceof Date && Object.is(a.getTime(), b.getTime());
  }
  if (a instanceof RegExp || b instanceof RegExp) {
    return a instanceof RegExp && b instanceof RegExp && a.source === b.source && a.flags === b.flags;
  }
  if (a instanceof Set || b instanceof Set) {
    if (!(a instanceof Set) || !(b instanceof Set) || a.size !== b.size) return false;
    for (const item of a) {
      if (![...b].some((other) => deepEqual(item, other, strict, seen))) return false;
    }
    return true;
  }
  if (a instanceof Map || b instanceof Map) {
    if (!(a instanceof Map) || !(b instanceof Map) || a.size !== b.size) return false;
    for (const [k, v] of a) {
      if (!b.has(k) || !deepEqual(v, b.get(k), strict, seen)) return false;
    }
    return true;
  }

  if (strict) {
    const nameA = (a as { constructor?: { name?: string } }).constructor?.name;
    const nameB = (b as { constructor?: { name?: string } }).constructor?.name;
    if (nameA !== nameB) return false;
  } else if (!isPlainObjectCrossRealm(a) && !isPlainObjectCrossRealm(b)) {
    const nameA = (a as { constructor?: { name?: string } }).constructor?.name;
    const nameB = (b as { constructor?: { name?: string } }).constructor?.name;
    if (nameA !== nameB) return false;
  }

  const keysA = Object.keys(a as Record<string, unknown>).filter(
    (k) => strict || (a as Record<string, unknown>)[k] !== undefined,
  );
  const keysB = Object.keys(b as Record<string, unknown>).filter(
    (k) => strict || (b as Record<string, unknown>)[k] !== undefined,
  );
  if (keysA.length !== keysB.length) return false;

  for (const key of keysA) {
    if (!Object.prototype.hasOwnProperty.call(b, key)) return false;
    if (
      !deepEqual(
        (a as Record<string, unknown>)[key],
        (b as Record<string, unknown>)[key],
        strict,
        seen,
      )
    ) {
      return false;
    }
  }

  return true;
}

interface SuiteNode {
  name: string;
  parent: SuiteNode | null;
  beforeAll: Array<() => unknown | Promise<unknown>>;
  afterAll: Array<() => unknown | Promise<unknown>>;
  beforeEach: Array<() => unknown | Promise<unknown>>;
  afterEach: Array<() => unknown | Promise<unknown>>;
}

interface RegisteredTest {
  name: string;
  suitePath: string[];
  suiteChain: SuiteNode[];
  fn: () => unknown | Promise<unknown>;
  mode: 'run' | 'skip' | 'todo' | 'only';
}

function createHarnessRuntime(onExpect: () => void) {
  const suiteStack: SuiteNode[] = [];
  const registered: RegisteredTest[] = [];
  const rootSuite: SuiteNode = {
    name: '',
    parent: null,
    beforeAll: [],
    afterAll: [],
    beforeEach: [],
    afterEach: [],
  };

  const currentSuite = (): SuiteNode => suiteStack[suiteStack.length - 1] ?? rootSuite;

  const getSuiteChain = (leaf: SuiteNode): SuiteNode[] => {
    const chain: SuiteNode[] = [];
    let cur: SuiteNode | null = leaf;
    while (cur) {
      chain.unshift(cur);
      cur = cur.parent;
    }
    return chain;
  };

  const createMatchers = (actual: unknown, negated = false) => {
    const check = (cond: boolean, message: string, expected?: string, received?: string) => {
      onExpect();
      const passed = negated ? !cond : cond;
      if (!passed) {
        const msg = negated ? `Expected NOT: ${message}` : message;
        throw new AssertionFailure(msg, expected, received);
      }
    };

    const matchers = {
      get not() {
        return createMatchers(actual, !negated);
      },
      get resolves() {
        return new Proxy(
          {},
          {
            get(_target, prop: string) {
              return async (...args: unknown[]) => {
                const resolved = await Promise.resolve(actual);
                const inner = createMatchers(resolved, negated) as Record<string, unknown>;
                const fn = inner[prop];
                if (typeof fn !== 'function') {
                  throw new Error(`Unknown matcher .resolves.${prop}`);
                }
                return (fn as (...a: unknown[]) => unknown)(...args);
              };
            },
          },
        );
      },
      get rejects() {
        return new Proxy(
          {},
          {
            get(_target, prop: string) {
              return async (...args: unknown[]) => {
                let rejectedErr: unknown;
                let didReject = false;
                try {
                  await Promise.resolve(actual);
                } catch (err) {
                  didReject = true;
                  rejectedErr = err;
                }
                if (!didReject) {
                  onExpect();
                  throw new AssertionFailure(
                    'Expected promise to reject, but it resolved',
                    'rejected promise',
                    formatInspect(actual),
                  );
                }
                if (prop === 'toThrow') {
                  const errMsg =
                    rejectedErr instanceof Error ? rejectedErr.message : String(rejectedErr);
                  const expectedArg = args[0];
                  if (expectedArg !== undefined) {
                    const ok =
                      typeof expectedArg === 'string'
                        ? errMsg.includes(expectedArg)
                        : expectedArg instanceof RegExp
                          ? expectedArg.test(errMsg)
                          : true;
                    check(
                      ok,
                      `Expected rejection "${errMsg}" to match ${String(expectedArg)}`,
                      String(expectedArg),
                      errMsg,
                    );
                    return;
                  }
                  check(true, 'Promise rejected', 'reject', errMsg);
                  return;
                }
                const inner = createMatchers(rejectedErr, negated) as Record<string, unknown>;
                const fn = inner[prop];
                if (typeof fn !== 'function') {
                  throw new Error(`Unknown matcher .rejects.${prop}`);
                }
                return (fn as (...a: unknown[]) => unknown)(...args);
              };
            },
          },
        );
      },
      toBe(expected: unknown) {
        check(
          Object.is(actual, expected),
          `Expected ${formatInspect(actual)} to be ${formatInspect(expected)}`,
          formatInspect(expected),
          formatInspect(actual),
        );
      },
      toEqual(expected: unknown) {
        check(
          deepEqual(actual, expected, false),
          'Expected values to be deeply equal',
          formatInspect(expected),
          formatInspect(actual),
        );
      },
      toStrictEqual(expected: unknown) {
        check(
          deepEqual(actual, expected, true),
          'Expected values to be strictly equal',
          formatInspect(expected),
          formatInspect(actual),
        );
      },
      toBeTruthy() {
        check(
          Boolean(actual),
          `Expected ${formatInspect(actual)} to be truthy`,
          'truthy',
          formatInspect(actual),
        );
      },
      toBeFalsy() {
        check(
          !Boolean(actual),
          `Expected ${formatInspect(actual)} to be falsy`,
          'falsy',
          formatInspect(actual),
        );
      },
      toBeNull() {
        check(
          actual === null,
          `Expected ${formatInspect(actual)} to be null`,
          'null',
          formatInspect(actual),
        );
      },
      toBeUndefined() {
        check(
          actual === undefined,
          `Expected ${formatInspect(actual)} to be undefined`,
          'undefined',
          formatInspect(actual),
        );
      },
      toBeDefined() {
        check(actual !== undefined, 'Expected value to be defined', 'defined', 'undefined');
      },
      toBeNaN() {
        check(
          Number.isNaN(actual),
          `Expected ${formatInspect(actual)} to be NaN`,
          'NaN',
          formatInspect(actual),
        );
      },
      toContain(item: unknown) {
        const ok =
          typeof actual === 'string'
            ? actual.includes(String(item))
            : Array.isArray(actual)
              ? actual.some((el) => Object.is(el, item) || deepEqual(el, item, false))
              : actual instanceof Set
                ? actual.has(item)
                : false;
        check(
          ok,
          `Expected ${formatInspect(actual)} to contain ${formatInspect(item)}`,
          formatInspect(item),
          formatInspect(actual),
        );
      },
      toHaveLength(expectedLen: number) {
        const actualLen =
          actual && typeof (actual as { length?: unknown }).length === 'number'
            ? (actual as { length: number }).length
            : actual instanceof Set || actual instanceof Map
              ? actual.size
              : undefined;
        check(
          actualLen === expectedLen,
          `Expected length ${expectedLen}, received ${String(actualLen)}`,
          String(expectedLen),
          String(actualLen),
        );
      },
      toMatch(pattern: string | RegExp) {
        const re = typeof pattern === 'string' ? new RegExp(pattern) : pattern;
        check(
          typeof actual === 'string' && re.test(actual),
          `Expected ${formatInspect(actual)} to match ${String(pattern)}`,
          String(pattern),
          formatInspect(actual),
        );
      },
      toHaveProperty(keyPath: string, value?: unknown) {
        const segments = keyPath.split('.');
        let cursor: unknown = actual;
        let exists = true;
        for (const seg of segments) {
          if (cursor != null && typeof cursor === 'object' && seg in cursor) {
            cursor = (cursor as Record<string, unknown>)[seg];
          } else {
            exists = false;
            break;
          }
        }
        if (arguments.length >= 2) {
          check(
            exists && deepEqual(cursor, value, false),
            `Expected property "${keyPath}" to equal ${formatInspect(value)}`,
            formatInspect(value),
            exists ? formatInspect(cursor) : '<missing>',
          );
        } else {
          check(
            exists,
            `Expected object to have property "${keyPath}"`,
            keyPath,
            formatInspect(actual),
          );
        }
      },
      toBeGreaterThan(n: number) {
        check(
          typeof actual === 'number' && actual > n,
          `Expected ${String(actual)} > ${n}`,
          `> ${n}`,
          String(actual),
        );
      },
      toBeGreaterThanOrEqual(n: number) {
        check(
          typeof actual === 'number' && actual >= n,
          `Expected ${String(actual)} >= ${n}`,
          `>= ${n}`,
          String(actual),
        );
      },
      toBeLessThan(n: number) {
        check(
          typeof actual === 'number' && actual < n,
          `Expected ${String(actual)} < ${n}`,
          `< ${n}`,
          String(actual),
        );
      },
      toBeLessThanOrEqual(n: number) {
        check(
          typeof actual === 'number' && actual <= n,
          `Expected ${String(actual)} <= ${n}`,
          `<= ${n}`,
          String(actual),
        );
      },
      toBeCloseTo(n: number, precision = 2) {
        const ok =
          typeof actual === 'number' && Math.abs(actual - n) < Math.pow(10, -precision) / 2;
        check(
          ok,
          `Expected ${String(actual)} to be close to ${n}`,
          String(n),
          String(actual),
        );
      },
      toBeInstanceOf(ctor: abstract new (...args: unknown[]) => unknown) {
        check(
          actual instanceof ctor,
          `Expected value to be instance of ${ctor.name}`,
          ctor.name,
          formatInspect(actual),
        );
      },
      toThrow(expected?: string | RegExp) {
        if (typeof actual !== 'function') {
          check(false, 'Expected a function for toThrow()', 'function', typeof actual);
          return;
        }
        let threw = false;
        let thrown: unknown;
        try {
          (actual as () => unknown)();
        } catch (err) {
          threw = true;
          thrown = err;
        }
        if (expected !== undefined && threw) {
          const msg = thrown instanceof Error ? thrown.message : String(thrown);
          const matches =
            typeof expected === 'string'
              ? msg.includes(expected)
              : expected instanceof RegExp
                ? expected.test(msg)
                : true;
          check(
            matches,
            `Expected thrown error "${msg}" to match ${String(expected)}`,
            String(expected),
            msg,
          );
          return;
        }
        check(threw, 'Expected function to throw an error', 'throws', 'did not throw');
      },
      toHaveBeenCalled() {
        const calls = (actual as { mock?: { calls: unknown[][] } })?.mock?.calls?.length ?? 0;
        check(
          calls > 0,
          'Expected mock function to have been called',
          '>= 1 calls',
          `${calls} calls`,
        );
      },
      toHaveBeenCalledTimes(times: number) {
        const calls = (actual as { mock?: { calls: unknown[][] } })?.mock?.calls?.length ?? 0;
        check(
          calls === times,
          `Expected mock function to have been called ${times} times`,
          `${times} calls`,
          `${calls} calls`,
        );
      },
      toHaveBeenCalledWith(...expectedArgs: unknown[]) {
        const calls = (actual as { mock?: { calls: unknown[][] } })?.mock?.calls ?? [];
        const matched = calls.some((c) => deepEqual(c, expectedArgs, false));
        check(
          matched,
          `Expected mock to have been called with ${formatInspect(expectedArgs)}`,
          formatInspect(expectedArgs),
          formatInspect(calls),
        );
      },
    };

    return matchers;
  };

  const expect = (actual: unknown) => createMatchers(actual, false);

  interface MockFn {
    (...args: unknown[]): unknown;
    mock: {
      calls: unknown[][];
      results: Array<{ type: 'return' | 'throw'; value: unknown }>;
    };
    mockReturnValue: (v: unknown) => MockFn;
    mockImplementation: (fn: (...args: unknown[]) => unknown) => MockFn;
    mockClear: () => void;
    mockRestore?: () => void;
  }

  const mock = (impl?: (...args: unknown[]) => unknown): MockFn => {
    let currentImpl = impl;
    let fixedReturn: unknown;
    let hasFixedReturn = false;

    const fn = ((...args: unknown[]) => {
      fn.mock.calls.push(args);
      try {
        const value = hasFixedReturn
          ? fixedReturn
          : currentImpl
            ? currentImpl(...args)
            : undefined;
        fn.mock.results.push({ type: 'return', value });
        return value;
      } catch (err) {
        fn.mock.results.push({ type: 'throw', value: err });
        throw err;
      }
    }) as MockFn;

    fn.mock = { calls: [], results: [] };
    fn.mockReturnValue = (v: unknown) => {
      fixedReturn = v;
      hasFixedReturn = true;
      return fn;
    };
    fn.mockImplementation = (next: (...args: unknown[]) => unknown) => {
      currentImpl = next;
      hasFixedReturn = false;
      return fn;
    };
    fn.mockClear = () => {
      fn.mock.calls = [];
      fn.mock.results = [];
    };
    return fn;
  };

  const spyOn = <T extends Record<string, unknown>, K extends keyof T>(obj: T, key: K): MockFn => {
    const original = obj[key];
    const spy = mock(
      typeof original === 'function'
        ? (...args: unknown[]) => (original as (...a: unknown[]) => unknown).apply(obj, args)
        : undefined,
    );
    spy.mockRestore = () => {
      obj[key] = original;
    };
    obj[key] = spy as unknown as T[K];
    return spy;
  };

  const describe = (name: string, fn: () => void) => {
    const suite: SuiteNode = {
      name,
      parent: currentSuite(),
      beforeAll: [],
      afterAll: [],
      beforeEach: [],
      afterEach: [],
    };
    suiteStack.push(suite);
    try {
      fn();
    } finally {
      suiteStack.pop();
    }
  };

  const addTest = (
    name: string,
    fn: () => unknown | Promise<unknown>,
    mode: RegisteredTest['mode'] = 'run',
  ) => {
    const chain = getSuiteChain(currentSuite());
    const suitePath = chain.slice(1).map((s) => s.name);
    registered.push({ name, suitePath, suiteChain: chain, fn, mode });
  };

  const test = Object.assign(
    (name: string, fn: () => unknown | Promise<unknown>) => addTest(name, fn, 'run'),
    {
      skip: (name: string, fn: () => unknown | Promise<unknown>) => addTest(name, fn, 'skip'),
      todo: (name: string) => addTest(name, () => {}, 'todo'),
      only: (name: string, fn: () => unknown | Promise<unknown>) => addTest(name, fn, 'only'),
    },
  );
  const it = test;

  const beforeAll = (fn: () => unknown | Promise<unknown>) => {
    currentSuite().beforeAll.push(fn);
  };
  const afterAll = (fn: () => unknown | Promise<unknown>) => {
    currentSuite().afterAll.push(fn);
  };
  const beforeEach = (fn: () => unknown | Promise<unknown>) => {
    currentSuite().beforeEach.push(fn);
  };
  const afterEach = (fn: () => unknown | Promise<unknown>) => {
    currentSuite().afterEach.push(fn);
  };

  const testApi = {
    describe,
    test,
    it,
    expect,
    beforeAll,
    afterAll,
    beforeEach,
    afterEach,
    mock,
    spyOn,
    jest: { fn: mock, spyOn },
    vi: { fn: mock, spyOn },
  };

  return { testApi, registered, rootSuite };
}

function getLoader(filePath: string): esbuild.Loader {
  if (filePath.endsWith('.tsx')) return 'tsx';
  if (filePath.endsWith('.ts')) return 'ts';
  if (filePath.endsWith('.jsx')) return 'jsx';
  return 'js';
}

function resolveLocalModule(fromFile: string, request: string): string | null {
  const base = path.resolve(path.dirname(fromFile), request);
  const candidates = [
    base,
    `${base}.ts`,
    `${base}.tsx`,
    `${base}.js`,
    `${base}.jsx`,
    `${base}.mjs`,
    path.join(base, 'index.ts'),
    path.join(base, 'index.tsx'),
    path.join(base, 'index.js'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}

export async function runWorkspaceTests(
  workspaceDir: string,
  projectName: string,
  options?: {
    filter?: string;
    bail?: boolean;
    timeoutMs?: number;
    onEvent?: (event: TestStreamEvent) => void;
  },
): Promise<TestRunSummary> {
  const runStarted = performance.now();
  const filter = (options?.filter ?? '').trim();
  const bail = Boolean(options?.bail);
  const timeoutMs = Math.max(100, Math.min(30000, options?.timeoutMs ?? 5000));

  const allFiles = listWorkspaceSourceFiles(workspaceDir);
  const testFiles = allFiles.filter((rel) => isTestFileName(rel));

  options?.onEvent?.({
    type: 'start',
    totalFiles: testFiles.length,
  });

  const fileReports: TestFileReport[] = [];
  let totalPassed = 0;
  let totalFailed = 0;
  let totalSkipped = 0;
  let totalTodo = 0;
  let totalExpectCalls = 0;
  let totalTranspileMs = 0;
  let stoppedDueToBail = false;

  for (const relFile of testFiles) {
    if (stoppedDueToBail) break;

    options?.onEvent?.({ type: 'file-start', file: relFile });

    const absFile = path.join(workspaceDir, relFile);
    let fileExpectCalls = 0;
    let currentExpects = 0;
    let currentLogs: string[] = [];

    const { testApi, registered, rootSuite } = createHarnessRuntime(() => {
      currentExpects += 1;
      fileExpectCalls += 1;
      totalExpectCalls += 1;
    });

    const captureConsole = {
      log: (...args: unknown[]) => currentLogs.push(args.map((a) => util.format(a)).join(' ')),
      info: (...args: unknown[]) => currentLogs.push(args.map((a) => util.format(a)).join(' ')),
      warn: (...args: unknown[]) =>
        currentLogs.push(`warn: ${args.map((a) => util.format(a)).join(' ')}`),
      error: (...args: unknown[]) =>
        currentLogs.push(`error: ${args.map((a) => util.format(a)).join(' ')}`),
      debug: (...args: unknown[]) => currentLogs.push(args.map((a) => util.format(a)).join(' ')),
    };

    const vmContext = vm.createContext({
      ...testApi,
      console: captureConsole,
      setTimeout,
      clearTimeout,
      setInterval,
      clearInterval,
      queueMicrotask,
      Buffer,
      URL,
      URLSearchParams,
      TextEncoder,
      TextDecoder,
      AbortController,
      AbortSignal,
      fetch,
      performance,
      process: {
        env: { ...process.env, NODE_ENV: 'test' },
        cwd: () => workspaceDir,
        platform: process.platform,
        arch: process.arch,
        version: process.version,
      },
    });

    const moduleCache = new Map<string, { exports: unknown }>();
    let fileTranspileMs = 0;

    const executeLocalFile = (filePath: string): unknown => {
      const cached = moduleCache.get(filePath);
      if (cached) return cached.exports;

      const source = fs.readFileSync(filePath, 'utf-8');
      const tStart = performance.now();
      const transformed = esbuild.transformSync(source, {
        loader: getLoader(filePath),
        format: 'cjs',
        platform: 'node',
        target: 'node22',
        sourcefile: filePath,
      });
      fileTranspileMs += performance.now() - tStart;

      const mod = { exports: {} as Record<string, unknown> };
      moduleCache.set(filePath, mod);

      const nodeRequire = createRequire(filePath);
      const customRequire = (specifier: string): unknown => {
        if (
          specifier === 'sage:test' ||
          specifier === 'bun:test' ||
          specifier === 'vitest'
        ) {
          return testApi;
        }
        if (specifier.startsWith('./') || specifier.startsWith('../')) {
          const resolvedLocal = resolveLocalModule(filePath, specifier);
          if (resolvedLocal) {
            return executeLocalFile(resolvedLocal);
          }
        }
        return nodeRequire(specifier);
      };

      const wrapped = `(function(exports, require, module, __filename, __dirname) {\n${transformed.code}\n})`;
      const compiledFn = vm.runInContext(wrapped, vmContext, {
        filename: filePath,
      }) as (
        exports: unknown,
        require: (id: string) => unknown,
        module: { exports: unknown },
        filename: string,
        dirname: string,
      ) => void;

      compiledFn(mod.exports, customRequire, mod, filePath, path.dirname(filePath));
      return mod.exports;
    };

    const fileRunStart = performance.now();
    let loadError: string | undefined;
    try {
      executeLocalFile(absFile);
    } catch (err) {
      loadError = err instanceof Error ? err.message : String(err);
    }

    totalTranspileMs += fileTranspileMs;

    const cases: TestCaseResult[] = [];
    let filePassed = 0;
    let fileFailed = 0;
    let fileSkipped = 0;
    let fileTodo = 0;

    if (loadError) {
      fileFailed += 1;
      totalFailed += 1;
      const errCase: TestCaseResult = {
        id: `${relFile}::load-error`,
        file: relFile,
        suitePath: [],
        name: 'Module evaluation',
        fullName: `${relFile} > Module evaluation`,
        status: 'fail',
        durationMs: Number((performance.now() - fileRunStart).toFixed(2)),
        expectCount: 0,
        error: { message: loadError },
        logs: [],
      };
      cases.push(errCase);
      options?.onEvent?.({ type: 'case', caseResult: errCase });
      if (bail) stoppedDueToBail = true;
    } else {
      const hasOnly = registered.some((t) => t.mode === 'only');

      const ranBeforeAll = new Set<SuiteNode>();
      for (const t of registered) {
        const fullName = [...t.suitePath, t.name].join(' > ');
        if (
          filter &&
          !fullName.toLowerCase().includes(filter.toLowerCase()) &&
          !relFile.toLowerCase().includes(filter.toLowerCase())
        ) {
          continue;
        }

        if (stoppedDueToBail || t.mode === 'skip' || (hasOnly && t.mode !== 'only')) {
          fileSkipped += 1;
          totalSkipped += 1;
          const skipCase: TestCaseResult = {
            id: `${relFile}::${fullName}::${cases.length}`,
            file: relFile,
            suitePath: t.suitePath,
            name: t.name,
            fullName,
            status: 'skip',
            durationMs: 0,
            expectCount: 0,
            logs: [],
          };
          cases.push(skipCase);
          options?.onEvent?.({ type: 'case', caseResult: skipCase });
          continue;
        }

        if (t.mode === 'todo') {
          fileTodo += 1;
          totalTodo += 1;
          const todoCase: TestCaseResult = {
            id: `${relFile}::${fullName}::${cases.length}`,
            file: relFile,
            suitePath: t.suitePath,
            name: t.name,
            fullName,
            status: 'todo',
            durationMs: 0,
            expectCount: 0,
            logs: [],
          };
          cases.push(todoCase);
          options?.onEvent?.({ type: 'case', caseResult: todoCase });
          continue;
        }

        currentExpects = 0;
        currentLogs = [];
        const testStart = performance.now();

        try {
          for (const suite of t.suiteChain) {
            if (!ranBeforeAll.has(suite)) {
              ranBeforeAll.add(suite);
              for (const hook of suite.beforeAll) {
                await hook();
              }
            }
          }
          for (const suite of t.suiteChain) {
            for (const hook of suite.beforeEach) {
              await hook();
            }
          }

          await Promise.race([
            Promise.resolve(t.fn()),
            new Promise<never>((_, reject) =>
              setTimeout(() => reject(new Error(`Test timed out after ${timeoutMs}ms`)), timeoutMs),
            ),
          ]);

          for (const suite of [...t.suiteChain].reverse()) {
            for (const hook of suite.afterEach) {
              await hook();
            }
          }

          filePassed += 1;
          totalPassed += 1;
          const passCase: TestCaseResult = {
            id: `${relFile}::${fullName}::${cases.length}`,
            file: relFile,
            suitePath: t.suitePath,
            name: t.name,
            fullName,
            status: 'pass',
            durationMs: Number((performance.now() - testStart).toFixed(2)),
            expectCount: currentExpects,
            logs: [...currentLogs],
          };
          cases.push(passCase);
          options?.onEvent?.({ type: 'case', caseResult: passCase });
        } catch (err) {
          fileFailed += 1;
          totalFailed += 1;
          const failure = err as AssertionFailure;
          const failCase: TestCaseResult = {
            id: `${relFile}::${fullName}::${cases.length}`,
            file: relFile,
            suitePath: t.suitePath,
            name: t.name,
            fullName,
            status: 'fail',
            durationMs: Number((performance.now() - testStart).toFixed(2)),
            expectCount: currentExpects,
            error: {
              message: err instanceof Error ? err.message : String(err),
              expected: failure?.expected,
              received: failure?.received,
              stack: err instanceof Error ? err.stack?.split('\n').slice(0, 4).join('\n') : undefined,
            },
            logs: [...currentLogs],
          };
          cases.push(failCase);
          options?.onEvent?.({ type: 'case', caseResult: failCase });
          if (bail) {
            stoppedDueToBail = true;
          }
        }
      }

      for (const hook of rootSuite.afterAll) {
        await hook();
      }
    }

    const fileReport: TestFileReport = {
      file: relFile,
      transpileMs: Number(fileTranspileMs.toFixed(2)),
      durationMs: Number((performance.now() - fileRunStart).toFixed(2)),
      passed: filePassed,
      failed: fileFailed,
      skipped: fileSkipped,
      todo: fileTodo,
      expectCalls: fileExpectCalls,
      loadError,
      cases,
    };

    fileReports.push(fileReport);
    options?.onEvent?.({ type: 'file-complete', fileReport });
  }

  const summary: TestRunSummary = {
    projectName,
    filter,
    bail,
    timeoutMs,
    passed: totalPassed,
    failed: totalFailed,
    skipped: totalSkipped,
    todo: totalTodo,
    totalTests: totalPassed + totalFailed + totalSkipped + totalTodo,
    totalFiles: fileReports.length,
    expectCalls: totalExpectCalls,
    transpileMs: Number(totalTranspileMs.toFixed(2)),
    durationMs: Number((performance.now() - runStarted).toFixed(2)),
    files: fileReports,
  };

  options?.onEvent?.({ type: 'complete', summary });
  return summary;
}
