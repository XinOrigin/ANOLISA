//! Bounded, section-aware detection and compaction planning for Playwright test output.
//!
//! Compact contiguous passing and skipped Playwright list-reporter rows into Stash-recoverable
//! runs while preserving failures, flaky tests, retries, call logs, code frames, stack traces,
//! attachments, console output, summary footers, Markdown fences, and `DiagnosticFailure` anchors.

use std::collections::HashSet;

use super::scope::{self, complete, plain, valid_line};
use super::{BuildLogMode, LineRole, RoutineFamily};

const MAX_PROJECT_BYTES: usize = 64;

pub(super) struct Plan {
    pub(super) roles: Vec<LineRole>,
    pub(super) run_starts: HashSet<usize>,
}

impl Plan {
    fn opaque(line_count: usize) -> Self {
        Self {
            roles: vec![LineRole::Unknown; line_count],
            run_starts: HashSet::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowKind {
    Pass,
    Skip,
    Fail,
    Flaky,
    LineProgress,
    FailureHeader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    TestStream,
    FailureDetail,
    Summary,
}

/// Detects a Playwright test output stream from a bounded head-and-tail sample.
pub(super) fn detect(sample: &[String]) -> bool {
    scope::detect_sampled(
        sample,
        |head| scope::skip_leading_preambles(head, is_static_preamble),
        is_log_head,
        has_strong_evidence,
    )
}

/// Returns `true` when `trimmed` is a Playwright test row (`[project] › file:line:col › title`).
///
/// Used by `classify` and `template` to keep fenced, CRLF, or short Playwright snippets from
/// misrouting into Jest's weak `✓` heuristic or Generic progress templates.
pub(super) fn is_playwright_test_row(trimmed: &str) -> bool {
    parse_playwright_row(trimmed).is_some()
}

/// Plans section-aware line roles for Stash-recoverable Playwright passing/skipped runs.
pub(super) fn plan(lines: &[&str], mode: BuildLogMode) -> Plan {
    let mut plan = Plan::opaque(lines.len());
    let mut section = Section::TestStream;
    let mut open_fence = None;

    for (index, &raw) in lines.iter().enumerate() {
        let raw_body = raw.strip_suffix('\n').unwrap_or(raw);
        if scope::step_fence(&mut open_fence, raw_body) {
            continue;
        }
        let Some(body) = complete(raw) else {
            continue;
        };
        if !plain(body) {
            continue;
        }
        let trimmed = body.trim();
        if trimmed.is_empty() {
            continue;
        }

        if is_running_header(trimmed) {
            section = Section::TestStream;
            plan.roles[index] = LineRole::Phase;
            continue;
        }

        if is_summary_footer(trimmed) {
            section = Section::Summary;
            plan.roles[index] = if is_diagnostic_summary(trimmed) {
                LineRole::Diagnostic
            } else {
                LineRole::Summary
            };
            continue;
        }

        if is_failure_detail_marker(trimmed) {
            section = Section::FailureDetail;
            plan.roles[index] = LineRole::Diagnostic;
            continue;
        }

        match section {
            Section::FailureDetail => {
                plan.roles[index] = LineRole::Diagnostic;
            }
            Section::Summary => {
                plan.roles[index] = LineRole::Summary;
            }
            Section::TestStream => {
                if let Some(kind) = parse_playwright_row(trimmed) {
                    plan.roles[index] = match kind {
                        RowKind::Pass | RowKind::Skip => {
                            if mode == BuildLogMode::DiagnosticFailure
                                && has_diagnostic_failure_anchor(trimmed)
                            {
                                LineRole::Diagnostic
                            } else {
                                LineRole::Routine(RoutineFamily::PlaywrightPass)
                            }
                        }
                        RowKind::Fail | RowKind::Flaky => LineRole::Diagnostic,
                        RowKind::LineProgress => LineRole::Phase,
                        RowKind::FailureHeader => {
                            section = Section::FailureDetail;
                            LineRole::Diagnostic
                        }
                    };
                } else if is_static_preamble(body) {
                    plan.roles[index] = LineRole::Phase;
                } else if has_diagnostic_failure_anchor(trimmed) {
                    plan.roles[index] = LineRole::Diagnostic;
                }
            }
        }
    }

    plan
}

fn is_log_head(line: &str) -> bool {
    if !valid_line(line) {
        return false;
    }
    let trimmed = line.trim();
    is_running_header(trimmed) || parse_playwright_row(trimmed).is_some()
}

fn has_strong_evidence(run: &[String]) -> bool {
    let mut has_header = false;
    let mut row_count = 0usize;
    let mut has_summary = false;
    let mut has_competing_runner = false;

    for line in run {
        if !valid_line(line) {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_running_header(trimmed) {
            has_header = true;
        } else if parse_playwright_row(trimmed).is_some() {
            row_count += 1;
        } else if is_count_summary_line(trimmed) {
            has_summary = true;
        } else if is_competing_runner_line(trimmed) {
            has_competing_runner = true;
        }
    }

    if row_count >= 2 {
        return true;
    }
    has_header && (row_count >= 1 || (has_summary && !has_competing_runner))
}

fn is_competing_runner_line(trimmed: &str) -> bool {
    trimmed.starts_with("Test Suites:")
        || trimmed.starts_with("Test Files  ")
        || trimmed.starts_with("RUN  v")
        || trimmed.starts_with("PASS ")
        || trimmed.starts_with("FAIL ")
}

fn is_static_preamble(line: &str) -> bool {
    if !valid_line(line) {
        return false;
    }
    let trimmed = line.trim();
    if scope::is_exit_anchor(trimmed)
        || scope::is_xtrace(
            trimmed,
            &[
                "playwright",
                "npx",
                "pnpm",
                "yarn",
                "npm",
                "bun",
                "bunx",
                "xvfb-run",
            ],
        )
    {
        return true;
    }
    if is_yarn_banner(trimmed) {
        return true;
    }
    if let Some(cmd) = trimmed.strip_prefix("$ ") {
        return is_runner_invocation(cmd, false);
    }
    if let Some(rest) = trimmed.strip_prefix("> ") {
        return is_npm_script_header(rest) || is_runner_invocation(rest, false);
    }
    is_runner_invocation(trimmed, true)
}

fn is_yarn_banner(trimmed: &str) -> bool {
    let Some(ver) = trimmed.strip_prefix("yarn run v") else {
        return false;
    };
    let mut parts = ver.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    is_digits(major) && parts.clone().count() <= 3 && parts.all(is_digits)
}

fn is_npm_script_header(rest: &str) -> bool {
    let mut parts = rest.split_ascii_whitespace();
    let Some(pkg) = parts.next() else {
        return false;
    };
    let Some(script) = parts.next() else {
        return false;
    };
    if let Some(dir) = parts.next() {
        // pnpm optionally appends the workspace directory after `<pkg> <script>`.
        if !(dir.starts_with('/') || dir.contains(":\\")) || parts.next().is_some() {
            return false;
        }
    }
    if !is_valid_script_token(script) {
        return false;
    }
    if let Some((name, version)) = pkg.rsplit_once('@')
        && !name.is_empty()
        && version
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_digit())
    {
        return is_npm_pkg_name(name);
    }
    // Versionless monorepo header (`> @acme/web test:e2e`, `> web-app test`): require
    // scoped/punctuated npm package syntax or explicit test/script naming so prose
    // blockquotes like `> see below` never match.
    is_npm_pkg_name(pkg)
        && (pkg.starts_with('@')
            || pkg.contains('-')
            || pkg.contains('_')
            || pkg.contains('.')
            || script.contains(':')
            || script.contains('-')
            || script.contains('_')
            || matches!(
                script,
                "test" | "e2e" | "playwright" | "spec" | "verify" | "check" | "ci"
            ))
}

fn is_valid_script_token(script: &str) -> bool {
    !script.is_empty()
        && !script.ends_with(':')
        && !script.ends_with('.')
        && script
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_' | b'.'))
}

fn is_npm_pkg_name(name: &str) -> bool {
    let body = if let Some(rest) = name.strip_prefix('@') {
        let Some((scope, pkg)) = rest.split_once('/') else {
            return false;
        };
        if scope.is_empty() || !is_npm_ident(scope) {
            return false;
        }
        pkg
    } else {
        name
    };
    !body.is_empty() && is_npm_ident(body)
}

fn is_npm_ident(ident: &str) -> bool {
    !ident.starts_with('.')
        && !ident.starts_with('_')
        && !ident.ends_with('.')
        && ident.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
}

fn next_non_flag_token<'a>(
    tokens: &mut impl Iterator<Item = &'a str>,
    value_flags: &[&str],
) -> Option<&'a str> {
    while let Some(tok) = tokens.next() {
        if tok == "--" {
            return tokens.next();
        }
        if tok.starts_with('-') {
            if !tok.contains('=') && value_flags.contains(&tok) {
                let _ = tokens.next();
            }
            continue;
        }
        return Some(tok);
    }
    None
}

fn is_runner_invocation(cmd: &str, require_playwright_target: bool) -> bool {
    let mut tokens = cmd
        .split_ascii_whitespace()
        .skip_while(|token| is_env_assignment(token));
    let Some(first) = tokens.next() else {
        return false;
    };
    let binary = first.rsplit('/').next().unwrap_or(first);
    if !require_playwright_target {
        return matches!(
            binary,
            "playwright"
                | "npx"
                | "pnpm"
                | "yarn"
                | "npm"
                | "bun"
                | "bunx"
                | "cross-env"
                | "xvfb-run"
                | "node"
                | "env"
                | "timeout"
        );
    }
    match binary {
        "playwright" => tokens.next().is_some_and(|sub| sub == "test"),
        "npx" | "bunx" => next_non_flag_token(&mut tokens, &["-p", "--package", "-c", "--call"])
            .is_some_and(|sub| sub == "playwright"),
        "yarn" => {
            next_non_flag_token(&mut tokens, &["--cwd"]).is_some_and(|sub| sub == "playwright")
        }
        "pnpm" => match next_non_flag_token(&mut tokens, &["-F", "--filter", "-C", "--dir"]) {
            Some("playwright") => true,
            Some("exec" | "dlx") => next_non_flag_token(&mut tokens, &[]) == Some("playwright"),
            _ => false,
        },
        "npm" => match next_non_flag_token(&mut tokens, &["-w", "--workspace", "--prefix"]) {
            Some("exec") => next_non_flag_token(&mut tokens, &[]) == Some("playwright"),
            _ => false,
        },
        _ => false,
    }
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn is_digits(value: &str) -> bool {
    (1..=9).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_running_header(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("Running ") else {
        return false;
    };
    let Some((test_count, rest)) = rest.split_once(' ') else {
        return false;
    };
    if !is_digits(test_count) {
        return false;
    }
    let Some(rest) = rest
        .strip_prefix("tests using ")
        .or_else(|| rest.strip_prefix("test using "))
    else {
        return false;
    };
    let Some((worker_count, rest)) = rest.split_once(' ') else {
        return false;
    };
    if !is_digits(worker_count) {
        return false;
    }
    let Some(tail) = rest
        .strip_prefix("workers")
        .or_else(|| rest.strip_prefix("worker"))
    else {
        return false;
    };
    tail.is_empty() || is_shard_suffix(tail)
}

fn is_shard_suffix(tail: &str) -> bool {
    let Some(rest) = tail.strip_prefix(", shard ") else {
        return false;
    };
    let Some((current, total)) = rest.split_once(" of ") else {
        return false;
    };
    is_digits(current) && is_digits(total)
}

fn parse_playwright_row(trimmed: &str) -> Option<RowKind> {
    if let Some(after_num) = strip_failure_header_number(trimmed) {
        return parse_test_locator(after_num).then_some(RowKind::FailureHeader);
    }

    if let Some(after_progress) = strip_line_reporter_progress(trimmed) {
        return parse_test_locator(after_progress).then_some(RowKind::LineProgress);
    }

    let (kind, rest) = if let Some(rest) = trimmed.strip_prefix('✓') {
        (RowKind::Pass, rest)
    } else if let Some(rest) = trimmed.strip_prefix("ok") {
        (RowKind::Pass, rest)
    } else if let Some(rest) = trimmed.strip_prefix('-') {
        (RowKind::Skip, rest)
    } else if let Some(rest) = trimmed
        .strip_prefix('✘')
        .or_else(|| trimmed.strip_prefix('✗'))
        .or_else(|| trimmed.strip_prefix('✕'))
        .or_else(|| trimmed.strip_prefix('×'))
        .or_else(|| trimmed.strip_prefix('x'))
        .or_else(|| trimmed.strip_prefix('F'))
        .or_else(|| trimmed.strip_prefix('T'))
    {
        (RowKind::Fail, rest)
    } else {
        let rest = trimmed
            .strip_prefix('°')
            .or_else(|| trimmed.strip_prefix('±'))?;
        (RowKind::Flaky, rest)
    };

    if !rest.starts_with(' ') {
        return None;
    }
    let rest = rest.trim_start_matches(' ');
    let locator = if let Some((maybe_index, after_index)) = rest.split_once(' ')
        && is_digits(maybe_index)
    {
        after_index.trim_start_matches(' ')
    } else {
        rest
    };

    if !parse_test_locator(locator) {
        return None;
    }
    let kind = if matches!(kind, RowKind::Pass | RowKind::Skip) && has_retry_annotation(locator) {
        RowKind::Flaky
    } else {
        kind
    };
    Some(kind)
}

pub(super) fn has_retry_annotation(value: &str) -> bool {
    let mut rest = value;
    while let Some((_, after)) = rest.split_once("(retry #") {
        let Some((digits, remaining)) = after.split_once(')') else {
            return false;
        };
        let candidate = digits
            .rsplit_once("(retry #")
            .map_or(digits, |(_, tail)| tail);
        if is_digits(candidate) {
            return true;
        }
        rest = remaining;
    }
    false
}

fn strip_failure_header_number(trimmed: &str) -> Option<&str> {
    let (digits, rest) = trimmed.split_once(") ")?;
    is_digits(digits).then(|| rest.trim_start_matches(' '))
}

fn strip_line_reporter_progress(trimmed: &str) -> Option<&str> {
    let inner = trimmed.strip_prefix('[')?;
    let (progress, rest) = inner.split_once("] ")?;
    let (current, total) = progress.split_once('/')?;
    (is_digits(current) && is_digits(total)).then(|| rest.trim_start_matches(' '))
}

/// Validates Playwright's `[<project>] › <path>:<line>:<col> › <title>` or single-project
/// `<path>:<line>:<col> › <title>` (and ASCII `>`) row locators.
fn parse_test_locator(rest: &str) -> bool {
    if let Some(after_open) = rest.strip_prefix('[')
        && let Some((project, after_project)) = after_open.split_once(']')
        && (after_project.starts_with(" › ") || after_project.starts_with(" > "))
    {
        if project.is_empty()
            || project.len() > MAX_PROJECT_BYTES
            || project.contains('[')
            || project.chars().any(char::is_control)
        {
            return false;
        }
        let (sep, after_sep) = if let Some(tail) = after_project.strip_prefix(" › ") {
            (" › ", tail)
        } else if let Some(tail) = after_project.strip_prefix(" > ") {
            (" > ", tail)
        } else {
            return false;
        };
        let Some((location, title)) = after_sep.split_once(sep) else {
            return false;
        };
        return !title.trim().is_empty() && is_file_line_col(location);
    }

    let split = match (rest.split_once(" › "), rest.split_once(" > ")) {
        (Some((l1, t1)), Some((l2, t2))) => Some(if l1.len() <= l2.len() {
            (l1, t1)
        } else {
            (l2, t2)
        }),
        (Some(pair), None) | (None, Some(pair)) => Some(pair),
        (None, None) => None,
    };
    let Some((location, title)) = split else {
        return false;
    };
    !title.trim().is_empty() && is_file_line_col(location)
}

fn is_file_line_col(location: &str) -> bool {
    let Some((before_col, col)) = location.rsplit_once(':') else {
        return false;
    };
    let Some((path, line_num)) = before_col.rsplit_once(':') else {
        return false;
    };
    if !is_digits(line_num) || !is_digits(col) {
        return false;
    }
    if path.is_empty()
        || path.starts_with("http://")
        || path.starts_with("https://")
        || path.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return false;
    }
    let Some((stem, ext)) = path.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && !stem.ends_with('/')
        && !stem.ends_with('\\')
        && (1..=8).contains(&ext.len())
        && ext.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn strip_optional_duration(rest: &str) -> &str {
    if let Some((label, dur)) = rest.strip_suffix(')').and_then(|s| s.rsplit_once(" ("))
        && is_duration(dur)
    {
        label
    } else {
        rest
    }
}

fn is_count_summary_line(trimmed: &str) -> bool {
    let Some((count, rest)) = trimmed.split_once(' ') else {
        return false;
    };
    is_digits(count)
        && matches!(
            strip_optional_duration(rest),
            "failed" | "flaky" | "skipped" | "did not run" | "interrupted" | "passed"
        )
}

fn is_duration(value: &str) -> bool {
    let Some(num) = value
        .strip_suffix("ms")
        .or_else(|| value.strip_suffix('s'))
        .or_else(|| value.strip_suffix('m'))
        .or_else(|| value.strip_suffix('h'))
    else {
        return false;
    };
    let mut parts = num.split('.');
    let first_ok = parts
        .next()
        .is_some_and(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    let second_ok = parts
        .next()
        .is_none_or(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    first_ok && second_ok && parts.next().is_none()
}

fn is_summary_footer(trimmed: &str) -> bool {
    is_count_summary_line(trimmed)
        || trimmed.starts_with("Slow test file:")
        || trimmed.starts_with("Consider running tests from slow files in parallel")
        || trimmed.starts_with("To open last HTML report run:")
        || trimmed.starts_with("Serving HTML report at ")
}

fn is_diagnostic_summary(trimmed: &str) -> bool {
    let Some((count, rest)) = trimmed.split_once(' ') else {
        return false;
    };
    is_digits(count)
        && matches!(
            strip_optional_duration(rest),
            "failed" | "flaky" | "interrupted"
        )
}

fn is_failure_detail_marker(trimmed: &str) -> bool {
    trimmed.starts_with("Retry #")
        || trimmed.starts_with("attachment #")
        || trimmed.starts_with("Error Context:")
        || trimmed == "Call log:"
}

/// Guards every anchor inspected by `tokenless_runtime::post_tool::fact_guard::verify`
/// plus Playwright failure/timeout/assertion keywords so `DiagnosticFailure` mode never
/// drops any diagnostic fact or `file:line` location.
fn has_diagnostic_failure_anchor(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    [
        "error",
        "fail",
        "exception",
        "panic",
        "traceback",
        "assertion",
        "timeout",
        "timed out",
        "expected",
        "received",
        "exit code",
        "exit status",
        "stdout ----",
        "--- fail:",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
        || trimmed.starts_with("--> ")
        || trimmed.starts_with("at ")
        || trimmed.starts_with("File \"")
        || trimmed.starts_with("● ")
}
