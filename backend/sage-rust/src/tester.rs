use anyhow::{bail, Context, Result};
use colored::Colorize;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::process::Command;
use tokio::sync::Semaphore;

const TEST_CONCURRENCY: usize = 8;

const SAGE_TEST_HARNESS_JS: &str = r#"
import fs from 'node:fs';
import path from 'node:path';
import util from 'node:util';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

const [, , targetFile, filterArg, bailArg, timeoutArg] = process.argv;
const filter = filterArg || '';
const bail = bailArg === '1';
const timeoutMs = Number(timeoutArg) || 5000;

let expectCalls = 0;
const suiteStack = [];
const registered = [];
const rootHooks = { beforeAll: [], afterAll: [], beforeEach: [], afterEach: [] };

function currentSuite() {
  return suiteStack[suiteStack.length - 1] || null;
}

class AssertionFailure extends Error {
  constructor(message, expected, received) {
    super(message);
    this.name = 'AssertionFailure';
    this.expected = expected;
    this.received = received;
  }
}

function formatVal(v) {
  return util.inspect(v, { depth: 4, colors: false, breakLength: 80 });
}

function deepEqual(a, b) {
  return util.isDeepStrictEqual(a, b);
}

function buildMatchers(actual, negated = false) {
  const assert = (cond, msg, expected, received) => {
    expectCalls += 1;
    const pass = negated ? !cond : cond;
    if (!pass) {
      const prefix = negated ? 'not ' : '';
      throw new AssertionFailure(`${prefix}${msg}`, expected, received);
    }
  };

  return {
    get not() {
      return buildMatchers(actual, !negated);
    },
    toBe(expected) {
      assert(Object.is(actual, expected), `Expected ${formatVal(actual)} to be ${formatVal(expected)}`, formatVal(expected), formatVal(actual));
    },
    toEqual(expected) {
      assert(deepEqual(actual, expected), `Expected values to be deeply equal`, formatVal(expected), formatVal(actual));
    },
    toStrictEqual(expected) {
      assert(deepEqual(actual, expected), `Expected values to be strictly equal`, formatVal(expected), formatVal(actual));
    },
    toBeTruthy() {
      assert(Boolean(actual), `Expected ${formatVal(actual)} to be truthy`, 'truthy', formatVal(actual));
    },
    toBeFalsy() {
      assert(!Boolean(actual), `Expected ${formatVal(actual)} to be falsy`, 'falsy', formatVal(actual));
    },
    toBeNull() {
      assert(actual === null, `Expected ${formatVal(actual)} to be null`, 'null', formatVal(actual));
    },
    toBeUndefined() {
      assert(actual === undefined, `Expected ${formatVal(actual)} to be undefined`, 'undefined', formatVal(actual));
    },
    toBeDefined() {
      assert(actual !== undefined, `Expected value to be defined`, 'defined', 'undefined');
    },
    toContain(item) {
      const ok = Array.isArray(actual) || typeof actual === 'string' ? actual.includes(item) : false;
      assert(ok, `Expected ${formatVal(actual)} to contain ${formatVal(item)}`, formatVal(item), formatVal(actual));
    },
    toHaveLength(len) {
      const actualLen = actual && typeof actual.length === 'number' ? actual.length : undefined;
      assert(actualLen === len, `Expected length ${len}, received ${actualLen}`, String(len), String(actualLen));
    },
    toMatch(pattern) {
      const re = typeof pattern === 'string' ? new RegExp(pattern) : pattern;
      assert(typeof actual === 'string' && re.test(actual), `Expected ${formatVal(actual)} to match ${String(pattern)}`, String(pattern), formatVal(actual));
    },
    toBeGreaterThan(n) {
      assert(typeof actual === 'number' && actual > n, `Expected ${actual} > ${n}`, `> ${n}`, String(actual));
    },
    toBeLessThan(n) {
      assert(typeof actual === 'number' && actual < n, `Expected ${actual} < ${n}`, `< ${n}`, String(actual));
    },
    toBeCloseTo(n, digits = 2) {
      const diff = Math.abs(actual - n);
      const ok = typeof actual === 'number' && diff < Math.pow(10, -digits) / 2;
      assert(ok, `Expected ${actual} to be close to ${n}`, String(n), String(actual));
    },
    toThrow(expected) {
      let threw = false;
      let err = null;
      try {
        actual();
      } catch (e) {
        threw = true;
        err = e;
      }
      if (expected !== undefined && threw) {
        const msg = err instanceof Error ? err.message : String(err);
        const matches = typeof expected === 'string' ? msg.includes(expected) : expected instanceof RegExp ? expected.test(msg) : true;
        assert(matches, `Expected thrown error "${msg}" to match ${String(expected)}`, String(expected), msg);
        return;
      }
      assert(threw, `Expected function to throw`, 'throws', 'did not throw');
    },
    toHaveBeenCalled() {
      const calls = actual?.mock?.calls?.length ?? 0;
      assert(calls > 0, `Expected mock function to have been called`, '>= 1 call', `${calls} calls`);
    },
    toHaveBeenCalledTimes(times) {
      const calls = actual?.mock?.calls?.length ?? 0;
      assert(calls === times, `Expected mock function to have been called ${times} times`, `${times} calls`, `${calls} calls`);
    },
    toHaveBeenCalledWith(...args) {
      const calls = actual?.mock?.calls ?? [];
      const matched = calls.some((c) => deepEqual(c, args));
      assert(matched, `Expected mock function to have been called with ${formatVal(args)}`, formatVal(args), formatVal(calls));
    },
  };
}

function expect(actual) {
  return buildMatchers(actual, false);
}

function mock(impl) {
  let currentImpl = impl;
  let fixedReturn = undefined;
  let hasFixedReturn = false;
  const fn = (...args) => {
    fn.mock.calls.push(args);
    const val = hasFixedReturn ? fixedReturn : currentImpl ? currentImpl(...args) : undefined;
    fn.mock.results.push({ type: 'return', value: val });
    return val;
  };
  fn.mock = { calls: [], results: [] };
  fn.mockReturnValue = (v) => { fixedReturn = v; hasFixedReturn = true; return fn; };
  fn.mockImplementation = (next) => { currentImpl = next; hasFixedReturn = false; return fn; };
  fn.mockClear = () => { fn.mock.calls = []; fn.mock.results = []; };
  return fn;
}

function spyOn(obj, key) {
  const original = obj[key];
  const spy = mock(typeof original === 'function' ? original.bind(obj) : undefined);
  spy.mockRestore = () => { obj[key] = original; };
  obj[key] = spy;
  return spy;
}

function describe(name, fn) {
  const suite = { name, parent: currentSuite(), beforeAll: [], afterAll: [], beforeEach: [], afterEach: [] };
  suiteStack.push(suite);
  try { fn(); } finally { suiteStack.pop(); }
}

function addTest(name, fn, mode = 'run') {
  const pathNames = [];
  let s = currentSuite();
  while (s) { pathNames.unshift(s.name); s = s.parent; }
  registered.push({ name, suitePath: pathNames, suite: currentSuite(), fn, mode });
}

const test = Object.assign((name, fn) => addTest(name, fn, 'run'), {
  skip: (name, fn) => addTest(name, fn, 'skip'),
  todo: (name) => addTest(name, () => {}, 'todo'),
  only: (name, fn) => addTest(name, fn, 'only'),
});
const it = test;

const beforeAll = (fn) => (currentSuite() || rootHooks).beforeAll.push(fn);
const afterAll = (fn) => (currentSuite() || rootHooks).afterAll.push(fn);
const beforeEach = (fn) => (currentSuite() || rootHooks).beforeEach.push(fn);
const afterEach = (fn) => (currentSuite() || rootHooks).afterEach.push(fn);

Object.assign(globalThis, { describe, test, it, expect, beforeAll, afterAll, beforeEach, afterEach, mock, spyOn });

const absTarget = path.resolve(targetFile);
const req = createRequire(absTarget);
const origLoad = req.constructor._load;
req.constructor._load = function (request, parent, isMain) {
  if (request === 'sage:test' || request === 'bun:test') {
    return { describe, test, it, expect, beforeAll, afterAll, beforeEach, afterEach, mock, spyOn };
  }
  return origLoad.apply(this, arguments);
};

// Rewrite sage:test / bun:test imports for ESM files if needed via data URL fallback or CJS require
if (absTarget.endsWith('.ts') || absTarget.endsWith('.tsx')) {
  const src = fs.readFileSync(absTarget, 'utf8')
    .replace(/import\s*\{([^}]+)\}\s*from\s*['"](?:sage:test|bun:test)['"];?/g, '');
  const tmpJs = absTarget + '.__sage_tmp__.mts';
  fs.writeFileSync(tmpJs, src);
  try {
    await import(pathToFileURL(tmpJs).href);
  } finally {
    fs.rmSync(tmpJs, { force: true });
  }
} else {
  await import(pathToFileURL(absTarget).href);
}

const hasOnly = registered.some((t) => t.mode === 'only');
const results = [];
let bailed = false;

for (const hook of rootHooks.beforeAll) await hook();

for (const t of registered) {
  const fullName = [...t.suitePath, t.name].join(' > ');
  if (filter && !fullName.toLowerCase().includes(filter.toLowerCase()) && !targetFile.toLowerCase().includes(filter.toLowerCase())) {
    continue;
  }
  if (bailed || t.mode === 'skip' || (hasOnly && t.mode !== 'only')) {
    results.push({ name: fullName, status: 'skip', durationMs: 0 });
    continue;
  }
  if (t.mode === 'todo') {
    results.push({ name: fullName, status: 'todo', durationMs: 0 });
    continue;
  }
  const start = performance.now();
  try {
    for (const h of rootHooks.beforeEach) await h();
    await Promise.race([
      Promise.resolve(t.fn()),
      new Promise((_, reject) => setTimeout(() => reject(new Error(`Timed out after ${timeoutMs}ms`)), timeoutMs)),
    ]);
    for (const h of rootHooks.afterEach) await h();
    results.push({ name: fullName, status: 'pass', durationMs: performance.now() - start });
  } catch (err) {
    results.push({
      name: fullName,
      status: 'fail',
      durationMs: performance.now() - start,
      error: err instanceof Error ? err.message : String(err),
      expected: err?.expected,
      received: err?.received,
    });
    if (bail) bailed = true;
  }
}

for (const hook of rootHooks.afterAll) await hook();

process.stdout.write('\n__SAGE_TEST_REPORT__' + JSON.stringify({ expectCalls, results }) + '\n');
"#;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarnessReport {
    expect_calls: usize,
    results: Vec<HarnessCaseResult>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarnessCaseResult {
    name: String,
    status: String,
    duration_ms: f64,
    error: Option<String>,
    expected: Option<String>,
    received: Option<String>,
}

fn is_test_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let exts = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"];
    exts.iter().any(|ext| {
        name.ends_with(&format!(".test{}", ext))
            || name.ends_with(&format!(".spec{}", ext))
            || name.ends_with(&format!("_test{}", ext))
    })
}

fn discover_test_files(root: &Path, filter: Option<&str>) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let file_name = entry.file_name();
            let name_str = file_name.to_string_lossy();

            if path.is_dir() {
                if matches!(
                    name_str.as_ref(),
                    "node_modules" | ".git" | ".sage" | "dist" | "target"
                ) {
                    continue;
                }
                stack.push(path);
            } else if path.is_file() && is_test_file(&path) {
                if let Some(f) = filter {
                    let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy();
                    if !rel.to_lowercase().contains(&f.to_lowercase()) {
                        // Still include file so individual test names inside can match filter
                        files.push(path);
                        continue;
                    }
                }
                files.push(path);
            }
        }
    }

    files.sort();
    Ok(files)
}

pub async fn run_tests(
    cwd: &Path,
    filter: Option<String>,
    bail: bool,
    timeout_ms: u64,
    verbose: bool,
) -> Result<()> {
    let started = Instant::now();
    let test_files = discover_test_files(cwd, filter.as_deref())?;

    println!("{} v{}", "sage test".bold(), env!("CARGO_PKG_VERSION"));
    if test_files.is_empty() {
        println!(
            "{} No test files matched (*.test.ts, *.spec.ts, *.test.js).",
            "!".yellow()
        );
        return Ok(());
    }

    let harness_path = std::env::temp_dir().join(format!("sage-test-harness-{}.mjs", std::process::id()));
    std::fs::write(&harness_path, SAGE_TEST_HARNESS_JS)
        .context("Failed to write temporary sage test harness")?;

    let semaphore = Arc::new(Semaphore::new(TEST_CONCURRENCY));
    let mut handles = Vec::new();
    let filter_arc = Arc::new(filter.unwrap_or_default());
    let harness_arc = Arc::new(harness_path.clone());

    for file in &test_files {
        let sem = semaphore.clone();
        let file_path = file.clone();
        let harness = harness_arc.clone();
        let filter_val = filter_arc.clone();

        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore open");
            let output = Command::new("node")
                .arg("--experimental-strip-types")
                .arg(&*harness)
                .arg(&file_path)
                .arg(&*filter_val)
                .arg(if bail { "1" } else { "0" })
                .arg(timeout_ms.to_string())
                .output()
                .await;

            (file_path, output)
        }));
    }

    let mut total_pass = 0usize;
    let mut total_fail = 0usize;
    let mut total_skip = 0usize;
    let mut total_todo = 0usize;
    let mut total_expect = 0usize;

    for handle in handles {
        let (file_path, output_res) = handle.await?;
        let rel = file_path
            .strip_prefix(cwd)
            .unwrap_or(&file_path)
            .display()
            .to_string();

        match output_res {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);

                if let Some(marker_idx) = stdout.rfind("__SAGE_TEST_REPORT__") {
                    let prefix = stdout[..marker_idx].trim();
                    let json_str = stdout[marker_idx + "__SAGE_TEST_REPORT__".len()..].trim();
                    let report: HarnessReport = serde_json::from_str(json_str)
                        .with_context(|| format!("Invalid harness JSON for {}", rel))?;

                    total_expect += report.expect_calls;
                    if !report.results.is_empty() {
                        println!("\n{}:", rel.bold());
                    }
                    if verbose && !prefix.is_empty() {
                        println!("{}", prefix.dimmed());
                    }

                    for case in report.results {
                        match case.status.as_str() {
                            "pass" => {
                                total_pass += 1;
                                println!(
                                    "{} {} {}",
                                    "(pass)".green(),
                                    case.name,
                                    format!("[{:.2}ms]", case.duration_ms).dimmed()
                                );
                            }
                            "fail" => {
                                total_fail += 1;
                                println!(
                                    "{} {} {}",
                                    "(fail)".red().bold(),
                                    case.name,
                                    format!("[{:.2}ms]", case.duration_ms).dimmed()
                                );
                                if let Some(err) = case.error {
                                    println!("  error: {}", err.red());
                                }
                                if let (Some(exp), Some(rec)) = (case.expected, case.received) {
                                    println!("  Expected: {}", exp.green());
                                    println!("  Received: {}", rec.red());
                                }
                            }
                            "todo" => {
                                total_todo += 1;
                                println!("{} {}", "(todo)".cyan(), case.name);
                            }
                            _ => {
                                total_skip += 1;
                                println!("{} {}", "(skip)".yellow(), case.name);
                            }
                        }
                    }
                } else {
                    total_fail += 1;
                    println!("\n{}:", rel.bold());
                    println!("{} Failed to execute test file", "(fail)".red().bold());
                    if !stderr.trim().is_empty() {
                        println!("{}", stderr.trim().red());
                    }
                }
            }
            Err(err) => {
                total_fail += 1;
                println!("\n{}:", rel.bold());
                println!("{} Failed to spawn test runner: {}", "(fail)".red().bold(), err);
            }
        }
    }

    let _ = std::fs::remove_file(&harness_path);

    let total_tests = total_pass + total_fail + total_skip + total_todo;
    println!("\n {} pass", total_pass.to_string().green().bold());
    if total_fail > 0 {
        println!(" {} fail", total_fail.to_string().red().bold());
    } else {
        println!(" 0 fail");
    }
    if total_skip > 0 {
        println!(" {} skip", total_skip);
    }
    if total_todo > 0 {
        println!(" {} todo", total_todo);
    }
    println!(" {} expect() calls", total_expect);
    println!(
        "Ran {} tests across {} files. [{:.2}ms]",
        total_tests,
        test_files.len(),
        started.elapsed().as_secs_f64() * 1000.0
    );

    if total_fail > 0 {
        bail!("{} test(s) failed", total_fail);
    }

    Ok(())
}
