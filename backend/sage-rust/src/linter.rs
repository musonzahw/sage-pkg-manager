use crate::manifest;
use anyhow::{bail, Context, Result};
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LintDiagnostic {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub severity: String,
    pub rule: String,
    pub message: String,
    pub fixable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LintReport {
    pub files_scanned: usize,
    pub files_with_issues: usize,
    pub errors: usize,
    pub warnings: usize,
    pub fixed_count: usize,
    pub diagnostics: Vec<LintDiagnostic>,
    pub duration_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FormatConfig {
    pub tab_width: usize,
    pub use_tabs: bool,
    pub semi: bool,
    pub single_quote: bool,
    pub end_of_line: String,
}

impl Default for FormatConfig {
    fn default() -> Self {
        Self {
            tab_width: 2,
            use_tabs: false,
            semi: true,
            single_quote: true,
            end_of_line: "lf".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FormatFileResult {
    pub file: String,
    pub changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FormatReport {
    pub files_scanned: usize,
    pub changed_files: usize,
    pub unchanged_files: usize,
    pub check_only: bool,
    pub files: Vec<FormatFileResult>,
    pub duration_ms: f64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PartialPrettierJson {
    tab_width: Option<usize>,
    use_tabs: Option<bool>,
    semi: Option<bool>,
    single_quote: Option<bool>,
    end_of_line: Option<String>,
}

pub fn load_format_config(cwd: &Path) -> FormatConfig {
    let mut cfg = FormatConfig::default();

    for candidate in [".prettierrc", ".prettierrc.json"] {
        let p = cwd.join(candidate);
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(parsed) = serde_json::from_str::<PartialPrettierJson>(&raw) {
                apply_partial_prettier(&mut cfg, parsed);
                return cfg;
            }
        }
    }

    if let Ok(pkg) = manifest::read_manifest(cwd) {
        if let Some(val) = pkg.extra.get("prettier") {
            if let Ok(parsed) = serde_json::from_value::<PartialPrettierJson>(val.clone()) {
                apply_partial_prettier(&mut cfg, parsed);
            }
        }
    }

    cfg
}

fn apply_partial_prettier(cfg: &mut FormatConfig, parsed: PartialPrettierJson) {
    if let Some(tw) = parsed.tab_width {
        if (1..=8).contains(&tw) {
            cfg.tab_width = tw;
        }
    }
    if let Some(ut) = parsed.use_tabs {
        cfg.use_tabs = ut;
    }
    if let Some(s) = parsed.semi {
        cfg.semi = s;
    }
    if let Some(sq) = parsed.single_quote {
        cfg.single_quote = sq;
    }
    if let Some(eol) = parsed.end_of_line {
        if matches!(eol.as_str(), "lf" | "crlf") {
            cfg.end_of_line = eol;
        }
    }
}

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        "node_modules" | ".git" | ".sage" | "dist" | "build" | "target" | ".next" | "coverage"
    )
}

fn is_lintable_file(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "json"
    )
}

fn is_formattable_file(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "js" | "jsx"
            | "mjs"
            | "cjs"
            | "ts"
            | "tsx"
            | "mts"
            | "cts"
            | "json"
            | "css"
            | "md"
            | "yaml"
            | "yml"
    )
}

fn is_test_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    name.contains(".test.") || name.contains(".spec.") || name.contains("_test.")
}

fn collect_target_files(
    cwd: &Path,
    targets: &[String],
    predicate: fn(&Path) -> bool,
) -> Result<Vec<PathBuf>> {
    let roots: Vec<PathBuf> = if targets.is_empty() {
        vec![cwd.to_path_buf()]
    } else {
        targets
            .iter()
            .map(|t| {
                let p = PathBuf::from(t);
                if p.is_absolute() { p } else { cwd.join(p) }
            })
            .collect()
    };

    let mut out = BTreeSet::new();
    for root in roots {
        if !root.exists() {
            bail!("Target path does not exist: {}", root.display());
        }
        if root.is_file() {
            if predicate(&root) {
                out.insert(root);
            }
            continue;
        }
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if p.is_dir() {
                    if !should_skip_dir(&name) {
                        stack.push(p);
                    }
                } else if p.is_file() && predicate(&p) {
                    out.insert(p);
                }
            }
        }
    }

    Ok(out.into_iter().collect())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LexState {
    Code,
    SingleQuote,
    DoubleQuote,
    Template,
    LineComment,
    BlockComment,
}

fn push_masked_spaces(masked: &mut String, ch: char) {
    for _ in 0..ch.len_utf8() {
        masked.push(' ');
    }
}

/// Returns a copy of `src` with string/template/comment contents replaced by spaces
/// (preserving newlines and exact byte indices) so pattern-based lint rules never
/// trigger on string literals or comments.
fn mask_non_code(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut masked = String::with_capacity(src.len());
    let mut state = LexState::Code;
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        let next = chars.get(i + 1).copied();

        match state {
            LexState::Code => {
                if ch == '/' && next == Some('/') {
                    masked.push_str("  ");
                    state = LexState::LineComment;
                    i += 2;
                    continue;
                }
                if ch == '/' && next == Some('*') {
                    masked.push_str("  ");
                    state = LexState::BlockComment;
                    i += 2;
                    continue;
                }
                if ch == '\'' {
                    masked.push('\'');
                    state = LexState::SingleQuote;
                    i += 1;
                    continue;
                }
                if ch == '"' {
                    masked.push('"');
                    state = LexState::DoubleQuote;
                    i += 1;
                    continue;
                }
                if ch == '`' {
                    masked.push('`');
                    state = LexState::Template;
                    i += 1;
                    continue;
                }
                masked.push(ch);
            }
            LexState::SingleQuote => {
                if let ('\\', Some(esc)) = (ch, next) {
                    masked.push(' ');
                    if esc == '\n' {
                        masked.push('\n');
                    } else {
                        push_masked_spaces(&mut masked, esc);
                    }
                    i += 2;
                    continue;
                }
                if ch == '\'' || ch == '\n' {
                    masked.push(ch);
                    state = LexState::Code;
                } else {
                    push_masked_spaces(&mut masked, ch);
                }
            }
            LexState::DoubleQuote => {
                if let ('\\', Some(esc)) = (ch, next) {
                    masked.push(' ');
                    if esc == '\n' {
                        masked.push('\n');
                    } else {
                        push_masked_spaces(&mut masked, esc);
                    }
                    i += 2;
                    continue;
                }
                if ch == '"' || ch == '\n' {
                    masked.push(ch);
                    state = LexState::Code;
                } else {
                    push_masked_spaces(&mut masked, ch);
                }
            }
            LexState::Template => {
                if ch == '\\' {
                    if let Some(esc) = next {
                        masked.push(' ');
                        if esc == '\n' {
                            masked.push('\n');
                        } else {
                            push_masked_spaces(&mut masked, esc);
                        }
                        i += 2;
                        continue;
                    }
                }
                if ch == '`' {
                    masked.push('`');
                    state = LexState::Code;
                } else if ch == '\n' {
                    masked.push('\n');
                } else {
                    push_masked_spaces(&mut masked, ch);
                }
            }
            LexState::LineComment => {
                if ch == '\n' {
                    masked.push('\n');
                    state = LexState::Code;
                } else {
                    push_masked_spaces(&mut masked, ch);
                }
            }
            LexState::BlockComment => {
                if ch == '*' && next == Some('/') {
                    masked.push_str("  ");
                    state = LexState::Code;
                    i += 2;
                    continue;
                }
                if ch == '\n' {
                    masked.push('\n');
                } else {
                    push_masked_spaces(&mut masked, ch);
                }
            }
        }
        i += 1;
    }

    masked
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn find_word_column(line: &str, word: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let wlen = word.len();
    let mut start = 0usize;
    while let Some(rel) = line[start..].find(word) {
        let idx = start + rel;
        let before_ok = idx == 0 || !is_ident_char(bytes[idx - 1]);
        let after_idx = idx + wlen;
        let after_ok = after_idx >= bytes.len() || !is_ident_char(bytes[after_idx]);
        if before_ok && after_ok {
            return Some(idx + 1);
        }
        start = after_idx;
    }
    None
}

fn find_loose_equality_col(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let is_eq = bytes[i] == b'=' && bytes[i + 1] == b'=';
        let is_neq = bytes[i] == b'!' && bytes[i + 1] == b'=';
        if is_eq || is_neq {
            let prev_eq = i > 0 && matches!(bytes[i - 1], b'=' | b'!' | b'<' | b'>');
            let next_eq = bytes.get(i + 2) == Some(&b'=');
            let next_gt = bytes.get(i + 2) == Some(&b'>');
            if !prev_eq && !next_eq && !next_gt {
                let after = line[i + 2..].trim_start();
                if !after.starts_with("null") && !after.starts_with("undefined") {
                    return Some(i + 1);
                }
            }
        }
        i += 1;
    }
    None
}

pub fn lint_source(rel_path: &str, raw: &str, is_test: bool) -> Vec<LintDiagnostic> {
    let mut diags = Vec::new();
    let lower = rel_path.to_ascii_lowercase();

    if lower.ends_with(".json") {
        if let Err(err) = serde_json::from_str::<serde_json::Value>(raw) {
            diags.push(LintDiagnostic {
                file: rel_path.to_string(),
                line: err.line(),
                column: err.column(),
                severity: "error".to_string(),
                rule: "valid-json".to_string(),
                message: format!("Invalid JSON: {}", err),
                fixable: false,
            });
        }
        return diags;
    }

    let masked = mask_non_code(raw);
    let raw_lines: Vec<&str> = raw.lines().collect();
    let masked_lines: Vec<&str> = masked.lines().collect();

    for (idx, mline) in masked_lines.iter().enumerate() {
        let line_no = idx + 1;
        let raw_line = raw_lines.get(idx).copied().unwrap_or("");

        if raw_line.ends_with(' ') || raw_line.ends_with('\t') {
            diags.push(LintDiagnostic {
                file: rel_path.to_string(),
                line: line_no,
                column: raw_line.trim_end().len() + 1,
                severity: "warning".to_string(),
                rule: "no-trailing-spaces".to_string(),
                message: "Trailing whitespace".to_string(),
                fixable: true,
            });
        }

        if let Some(col) = find_word_column(mline, "debugger") {
            diags.push(LintDiagnostic {
                file: rel_path.to_string(),
                line: line_no,
                column: col,
                severity: "error".to_string(),
                rule: "no-debugger".to_string(),
                message: "Unexpected 'debugger' statement".to_string(),
                fixable: true,
            });
        }

        if let Some(col) = find_word_column(mline, "var") {
            let trimmed = mline.trim_start();
            if trimmed.starts_with("var ") || trimmed.starts_with("export var ") {
                diags.push(LintDiagnostic {
                    file: rel_path.to_string(),
                    line: line_no,
                    column: col,
                    severity: "error".to_string(),
                    rule: "no-var".to_string(),
                    message: "Unexpected 'var', use 'let' or 'const' instead".to_string(),
                    fixable: true,
                });
            }
        }

        if let Some(col) = find_word_column(mline, "eval") {
            if mline[col - 1..].starts_with("eval(") || mline[col - 1..].starts_with("eval (") {
                diags.push(LintDiagnostic {
                    file: rel_path.to_string(),
                    line: line_no,
                    column: col,
                    severity: "error".to_string(),
                    rule: "no-eval".to_string(),
                    message: "eval can be harmful and opens code-injection risks".to_string(),
                    fixable: false,
                });
            }
        }

        if let Some(col) = find_loose_equality_col(mline) {
            diags.push(LintDiagnostic {
                file: rel_path.to_string(),
                line: line_no,
                column: col,
                severity: "warning".to_string(),
                rule: "eqeqeq".to_string(),
                message: "Expected '===' or '!==' instead of loose equality".to_string(),
                fixable: false,
            });
        }

        if !is_test {
            if let Some(col) = find_word_column(mline, "console") {
                let after = &mline[col - 1..];
                if after.starts_with("console.log(") || after.starts_with("console.debug(") {
                    diags.push(LintDiagnostic {
                        file: rel_path.to_string(),
                        line: line_no,
                        column: col,
                        severity: "warning".to_string(),
                        rule: "no-console".to_string(),
                        message: "Unexpected console statement".to_string(),
                        fixable: false,
                    });
                }
            }
        }

        for fn_name in ["alert", "confirm", "prompt"] {
            if let Some(col) = find_word_column(mline, fn_name) {
                let after = &mline[col - 1..];
                if after.starts_with(&format!("{}(", fn_name)) {
                    diags.push(LintDiagnostic {
                        file: rel_path.to_string(),
                        line: line_no,
                        column: col,
                        severity: "warning".to_string(),
                        rule: "no-alert".to_string(),
                        message: format!("Unexpected {}() call", fn_name),
                        fixable: false,
                    });
                }
            }
        }

        if mline.contains("catch") && mline.contains("{}") {
            if let Some(col) = find_word_column(mline, "catch") {
                diags.push(LintDiagnostic {
                    file: rel_path.to_string(),
                    line: line_no,
                    column: col,
                    severity: "warning".to_string(),
                    rule: "no-empty-catch".to_string(),
                    message: "Empty catch block; handle or rethrow the error".to_string(),
                    fixable: false,
                });
            }
        }
    }

    diags
}

pub fn apply_lint_fixes(raw: &str) -> (String, usize) {
    let had_trailing_nl = raw.ends_with('\n');
    let masked = mask_non_code(raw);
    let masked_lines: Vec<&str> = masked.lines().collect();
    let mut out_lines = Vec::new();
    let mut fixed = 0usize;

    for (idx, line) in raw.lines().enumerate() {
        let mut cur = line.to_string();
        let mline = masked_lines.get(idx).copied().unwrap_or("");

        let trimmed_end = cur.trim_end_matches([' ', '\t']);
        if trimmed_end.len() != cur.len() {
            cur = trimmed_end.to_string();
            fixed += 1;
        }

        if mline.trim() == "debugger;" || mline.trim() == "debugger" {
            fixed += 1;
            continue;
        }

        let trimmed_start = mline.trim_start();
        if trimmed_start.starts_with("var ") || trimmed_start.starts_with("export var ") {
            if let Some(col) = find_word_column(mline, "var") {
                let pos = col - 1;
                if cur.get(pos..pos + 3) == Some("var") {
                    cur.replace_range(pos..pos + 3, "let");
                    fixed += 1;
                }
            }
        }

        out_lines.push(cur);
    }

    let mut result = out_lines.join("\n");
    if had_trailing_nl && !result.is_empty() {
        result.push('\n');
    }
    (result, fixed)
}

pub async fn run_lint(
    cwd: &Path,
    paths: Vec<String>,
    fix: bool,
    max_warnings: Option<usize>,
    json_output: bool,
) -> Result<()> {
    let started = Instant::now();
    let files = collect_target_files(cwd, &paths, is_lintable_file)?;
    let mut fixed_count = 0usize;
    let mut diagnostics = Vec::new();
    let mut files_with_issues = BTreeSet::new();

    for abs_path in &files {
        let rel = abs_path
            .strip_prefix(cwd)
            .unwrap_or(abs_path)
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(mut content) = fs::read_to_string(abs_path) else {
            continue;
        };
        if fix && !rel.to_ascii_lowercase().ends_with(".json") {
            let (updated, fixes) = apply_lint_fixes(&content);
            if fixes > 0 && updated != content {
                fs::write(abs_path, &updated)
                    .with_context(|| format!("Failed writing lint fixes to {}", rel))?;
                content = updated;
                fixed_count += fixes;
            }
        }
        let file_diags = lint_source(&rel, &content, is_test_file(abs_path));
        if !file_diags.is_empty() {
            files_with_issues.insert(rel);
            diagnostics.extend(file_diags);
        }
    }

    let errors = diagnostics.iter().filter(|d| d.severity == "error").count();
    let warnings = diagnostics.iter().filter(|d| d.severity == "warning").count();

    let report = LintReport {
        files_scanned: files.len(),
        files_with_issues: files_with_issues.len(),
        errors,
        warnings,
        fixed_count,
        diagnostics,
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} v{} (default linter)",
            "sage lint".bold(),
            env!("CARGO_PKG_VERSION")
        );
        let mut current_file = String::new();
        for d in &report.diagnostics {
            if d.file != current_file {
                current_file = d.file.clone();
                println!("\n{}", current_file.underline());
            }
            let sev = if d.severity == "error" {
                "error".red().bold()
            } else {
                "warn ".yellow().bold()
            };
            println!(
                "  {:<7} {}  {}  {}",
                format!("{}:{}", d.line, d.column).dimmed(),
                sev,
                d.message,
                d.rule.dimmed()
            );
        }

        if report.fixed_count > 0 {
            println!(
                "\n{} Auto-fixed {} issue(s).",
                "sage".green().bold(),
                report.fixed_count
            );
        }
        println!(
            "\nChecked {} file(s) in {:.1}ms: {} error(s), {} warning(s)",
            report.files_scanned, report.duration_ms, report.errors, report.warnings
        );
    }

    if report.errors > 0 {
        bail!("Lint failed with {} error(s)", report.errors);
    }
    if let Some(limit) = max_warnings {
        if report.warnings > limit {
            bail!(
                "Lint found {} warning(s), exceeding --max-warnings {}",
                report.warnings,
                limit
            );
        }
    }

    Ok(())
}

pub fn format_source(rel_path: &str, raw: &str, cfg: &FormatConfig) -> String {
    let lower = rel_path.to_ascii_lowercase();
    let newline = if cfg.end_of_line == "crlf" { "\r\n" } else { "\n" };

    if lower.ends_with(".json") {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
            let mut buf = Vec::new();
            let indent_str = if cfg.use_tabs {
                "\t".to_string()
            } else {
                " ".repeat(cfg.tab_width)
            };
            let formatter = serde_json::ser::PrettyFormatter::with_indent(indent_str.as_bytes());
            let mut ser = serde_json::Serializer::with_formatter(&mut buf, formatter);
            if serde::Serialize::serialize(&val, &mut ser).is_ok() {
                if let Ok(mut text) = String::from_utf8(buf) {
                    text.push('\n');
                    if newline == "\r\n" {
                        return text.replace('\n', "\r\n");
                    }
                    return text;
                }
            }
        }
    }

    let normalized = raw.replace("\r\n", "\n");
    let is_code = matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some("js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "css")
    );

    if is_code {
        return format_code_lines(&normalized, cfg, newline);
    }

    // Markdown / YAML formatting: trim trailing whitespace, collapse 3+ blank lines, trailing newline
    let mut lines: Vec<String> = Vec::new();
    let mut blank_run = 0usize;
    for line in normalized.lines() {
        let trimmed = line.trim_end_matches([' ', '\t']);
        if trimmed.is_empty() {
            blank_run += 1;
            if blank_run <= 1 {
                lines.push(String::new());
            }
        } else {
            blank_run = 0;
            lines.push(trimmed.to_string());
        }
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return String::new();
    }
    let mut out = lines.join(newline);
    out.push_str(newline);
    out
}

fn format_code_lines(normalized: &str, cfg: &FormatConfig, newline: &str) -> String {
    let masked = mask_non_code(normalized);
    let masked_lines: Vec<&str> = masked.lines().collect();
    let raw_lines: Vec<&str> = normalized.lines().collect();

    let indent_unit = if cfg.use_tabs {
        "\t".to_string()
    } else {
        " ".repeat(cfg.tab_width)
    };

    let mut depth: usize = 0;
    let mut out_lines: Vec<String> = Vec::new();
    let mut blank_run = 0usize;

    for (idx, raw_line) in raw_lines.iter().enumerate() {
        let trimmed_end = raw_line.trim_end_matches([' ', '\t']);
        let trimmed = trimmed_end.trim_start_matches([' ', '\t']);
        let mline = masked_lines.get(idx).copied().unwrap_or("").trim();

        if trimmed.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !out_lines.is_empty() {
                out_lines.push(String::new());
            }
            continue;
        }
        blank_run = 0;

        // Preserve block-comment continuation lines aligned with `*`
        if trimmed.starts_with('*') && !trimmed.starts_with("*/") && mline.is_empty() {
            out_lines.push(format!("{} {}", indent_unit.repeat(depth), trimmed));
            continue;
        }

        let leading_closers = mline
            .chars()
            .take_while(|c| matches!(c, '}' | ']' | ')'))
            .count();
        let line_depth = depth.saturating_sub(leading_closers);

        out_lines.push(format!("{}{}", indent_unit.repeat(line_depth), trimmed));

        let opens = mline
            .chars()
            .filter(|c| matches!(c, '{' | '[' | '('))
            .count();
        let closes = mline
            .chars()
            .filter(|c| matches!(c, '}' | ']' | ')'))
            .count();
        depth = (depth + opens).saturating_sub(closes);
    }

    while out_lines.last().is_some_and(|l| l.is_empty()) {
        out_lines.pop();
    }
    if out_lines.is_empty() {
        return String::new();
    }
    let mut out = out_lines.join(newline);
    out.push_str(newline);
    out
}

pub async fn run_format(
    cwd: &Path,
    paths: Vec<String>,
    check_only: bool,
    json_output: bool,
) -> Result<()> {
    let started = Instant::now();
    let cfg = load_format_config(cwd);
    let files = collect_target_files(cwd, &paths, is_formattable_file)?;
    let mut results = Vec::new();
    let mut changed_files = 0usize;

    for abs_path in &files {
        let rel = abs_path
            .strip_prefix(cwd)
            .unwrap_or(abs_path)
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(raw) = fs::read_to_string(abs_path) else {
            continue;
        };
        let formatted = format_source(&rel, &raw, &cfg);
        let changed = formatted != raw;
        if changed {
            changed_files += 1;
            if !check_only {
                fs::write(abs_path, &formatted)
                    .with_context(|| format!("Failed writing formatted file {}", rel))?;
            }
        }
        results.push(FormatFileResult { file: rel, changed });
    }

    let report = FormatReport {
        files_scanned: results.len(),
        changed_files,
        unchanged_files: results.len().saturating_sub(changed_files),
        check_only,
        files: results,
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} v{} (Prettier-compatible)",
            "sage fmt".bold(),
            env!("CARGO_PKG_VERSION")
        );
        for f in &report.files {
            if f.changed {
                if check_only {
                    println!("  {} {}", "[unformatted]".yellow(), f.file);
                } else {
                    println!("  {} {}", "formatted".green(), f.file);
                }
            }
        }
        if check_only {
            println!(
                "Checked {} file(s) in {:.1}ms ({} need formatting)",
                report.files_scanned, report.duration_ms, report.changed_files
            );
        } else {
            println!(
                "Formatted {} file(s) ({} unchanged) in {:.1}ms",
                report.changed_files, report.unchanged_files, report.duration_ms
            );
        }
    }

    if check_only && report.changed_files > 0 {
        bail!(
            "{} file(s) failed Prettier format check (run `sage fmt` to fix)",
            report.changed_files
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lint_catches_common_js_ts_and_json_issues_and_fixes_safe_ones() {
        let js = "var x = 1;  \ndebugger;\nif (x == 2) {\n  console.log('hi var debugger');\n}\n";
        let diags = lint_source("src/app.ts", js, false);
        let rules: Vec<&str> = diags.iter().map(|d| d.rule.as_str()).collect();
        assert!(rules.contains(&"no-trailing-spaces"));
        assert!(rules.contains(&"no-var"));
        assert!(rules.contains(&"no-debugger"));
        assert!(rules.contains(&"eqeqeq"));
        assert!(rules.contains(&"no-console"));

        let (fixed, count) = apply_lint_fixes(js);
        assert!(count >= 3);
        assert!(!fixed.contains("debugger;"));
        assert!(fixed.starts_with("let x = 1;"));
        assert!(fixed.contains("'hi var debugger'"));

        let bad_json = lint_source("broken.json", "{ bad json }", false);
        assert_eq!(bad_json.len(), 1);
        assert_eq!(bad_json[0].rule, "valid-json");
    }

    #[test]
    fn prettier_formatter_handles_json_and_js_indents_idempotently() {
        let cfg = FormatConfig::default();
        let json_out = format_source("package.json", r#"{"b":1,"a":2}"#, &cfg);
        assert_eq!(json_out, "{\n  \"a\": 2,\n  \"b\": 1\n}\n");

        let messy_ts = "export function add(a: number, b: number) {\nreturn a + b;  \n}\n\n\n";
        let formatted = format_source("src/math.ts", messy_ts, &cfg);
        assert_eq!(
            formatted,
            "export function add(a: number, b: number) {\n  return a + b;\n}\n"
        );
        assert_eq!(format_source("src/math.ts", &formatted, &cfg), formatted);
    }
}
