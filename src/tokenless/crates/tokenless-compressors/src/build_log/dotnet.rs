//! Section-aware build-log detection and Stash compaction for `dotnet test` / VSTest output.
//!
//! Compacts consecutive passing/skipped test result rows (`  Passed <TestName> [<duration>]`
//! and `  Skipped <TestName>[ [<duration>]]`) into Stash-recoverable markers while preserving
//! all MSBuild restore/build preambles, assembly headers, failing test rows, `Error Message:`,
//! `Stack Trace:`, `Standard Output Messages:`, `Standard Error Messages:`, `Debug Trace Messages:`,
//! `TestContext Messages:`, summary footers, and `DiagnosticFailure` anchors verbatim.
//!
//! Performs zero lossless layout edits (`recovery: none` yields 0 savings and 0 Stash writes).

use super::BuildLogMode;
use super::classify::{LineRole, RoutineFamily};
use super::scope::{self, complete, plain, valid_line};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Normal,
    FailureDetail,
    Stdio,
    Summary,
}

/// Detects a `dotnet test` / VSTest output stream from a bounded head-and-tail sample.
///
/// Requires LF-only plain lines outside Markdown fences (rejecting CRLF, control chars,
/// oversized lines, and fenced snippets).
pub(super) fn detect(sample: &[String]) -> bool {
    scope::detect_sampled(
        sample,
        |head| scope::skip_leading_preambles(head, is_dotnet_preamble),
        is_log_head,
        has_strong_evidence,
    )
}

/// Classifies every line of a `dotnet test` log for optional Stash-backed omission.
pub(super) fn plan(lines: &[&str], mode: BuildLogMode) -> Vec<LineRole> {
    let mut roles = vec![LineRole::Summary; lines.len()];
    let mut open_fence = None;
    let mut section = Section::Normal;

    for (index, &raw) in lines.iter().enumerate() {
        let raw_body = raw.strip_suffix('\n').unwrap_or(raw);
        if scope::step_fence(&mut open_fence, raw_body) {
            roles[index] = protected_role(section);
            continue;
        }
        let Some(line) = complete(raw) else {
            roles[index] = protected_role(section);
            continue;
        };
        if !plain(line) {
            roles[index] = protected_role(section);
            continue;
        }

        let trimmed = line.trim();

        // Explicit assembly header resets any section back to Normal.
        if is_test_run_for(line) {
            section = Section::Normal;
            roles[index] = LineRole::Phase;
            continue;
        }

        // Explicit unindented summary footer exits FailureDetail/Stdio/Normal into Summary.
        if is_inline_summary_footer(line) || is_total_tests_summary(line) {
            section = Section::Summary;
            roles[index] = if line.starts_with("Failed!") {
                LineRole::Diagnostic
            } else {
                LineRole::Summary
            };
            continue;
        }

        match section {
            Section::Stdio => {
                // Hold Stdio across blank lines and arbitrary output until an explicit
                // unindented summary footer or a new `Test run for ` assembly header.
                roles[index] = LineRole::Diagnostic;
            }
            Section::FailureDetail => {
                if is_stdio_header(trimmed) {
                    section = Section::Stdio;
                    roles[index] = LineRole::Diagnostic;
                } else if is_passed_row(line) {
                    // Genuine `  Passed <TestName> [<duration>]` exits FailureDetail
                    // (when not inside Stdio) back to Normal.
                    section = Section::Normal;
                    roles[index] = pass_row_role(trimmed, mode);
                } else {
                    // Hold FailureDetail across blank lines, error messages, and stack traces.
                    roles[index] = LineRole::Diagnostic;
                }
            }
            Section::Summary => {
                roles[index] = if trimmed == "Test Run Failed." {
                    LineRole::Diagnostic
                } else {
                    LineRole::Summary
                };
            }
            Section::Normal => {
                if is_stdio_header(trimmed) {
                    section = Section::Stdio;
                    roles[index] = LineRole::Diagnostic;
                } else if is_failed_row(line) || is_failure_detail_header(trimmed) {
                    section = Section::FailureDetail;
                    roles[index] = LineRole::Diagnostic;
                } else if trimmed == "Test Run Failed." {
                    section = Section::Summary;
                    roles[index] = LineRole::Diagnostic;
                } else if trimmed == "Test Run Successful." {
                    section = Section::Summary;
                    roles[index] = LineRole::Summary;
                } else if is_passed_row(line) || is_skipped_row(line) {
                    roles[index] = pass_row_role(trimmed, mode);
                } else if is_vstest_version(line)
                    || is_mstest_cli_banner(line)
                    || is_starting_execution(line)
                    || is_matched_files(line)
                {
                    roles[index] = LineRole::Phase;
                } else {
                    roles[index] = LineRole::Summary;
                }
            }
        }
    }

    roles
}

/// Prevents `dotnet test` timed result rows from entering standalone Generic progress rules.
pub(super) fn is_dotnet_test_row(trimmed: &str) -> bool {
    is_timed_status_row(trimmed, "Passed ")
        || is_timed_status_row(trimmed, "Failed ")
        || is_timed_status_row(trimmed, "Skipped ")
}

fn protected_role(section: Section) -> LineRole {
    if matches!(section, Section::FailureDetail | Section::Stdio) {
        LineRole::Diagnostic
    } else {
        LineRole::Summary
    }
}

fn pass_row_role(trimmed: &str, mode: BuildLogMode) -> LineRole {
    if mode == BuildLogMode::DiagnosticFailure && has_diagnostic_failure_anchor(trimmed) {
        LineRole::Diagnostic
    } else {
        LineRole::Routine(RoutineFamily::DotnetTestPass)
    }
}

fn has_diagnostic_failure_anchor(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("error")
        || lower.contains("fail")
        || lower.contains("exception")
        || lower.contains("panic")
        || lower.contains("assert")
        || lower.contains("timeout")
        || lower.contains("traceback")
        || trimmed.contains("stdout ----")
        || trimmed
            .as_bytes()
            .windows(2)
            .any(|pair| pair[0] == b':' && pair[1].is_ascii_digit())
}

fn is_dotnet_preamble(line: &str) -> bool {
    if !valid_line(line) {
        return false;
    }
    let trimmed = line.trim();
    line.starts_with("$ ")
        || scope::is_exit_anchor(line)
        || scope::is_xtrace(line, &["dotnet", "dotnet.exe", "vstest.console.exe"])
        || trimmed == "Determining projects to restore..."
        || trimmed == "All projects are up-to-date for restore."
        || trimmed == "Nothing to do. None of the projects specified contain packages to restore."
        || (trimmed.starts_with("Restored ") && trimmed.ends_with(")."))
        || is_msbuild_output_arrow(trimmed)
        || (trimmed.starts_with("MSBuild version ") && trimmed.contains(" for .NET"))
        || trimmed == "Copyright (c) Microsoft Corporation.  All rights reserved."
}

fn is_msbuild_output_arrow(trimmed: &str) -> bool {
    let Some((project, artifact)) = trimmed.split_once(" -> ") else {
        return false;
    };
    let project = project.trim();
    let artifact = artifact.trim();
    !project.is_empty()
        && !project.contains(char::is_whitespace)
        && (artifact.ends_with(".dll") || artifact.ends_with(".exe"))
        && artifact.len() > 4
}

fn is_test_run_for(line: &str) -> bool {
    if !valid_line(line) {
        return false;
    }
    let Some(rest) = line.strip_prefix("Test run for ") else {
        return false;
    };
    let Some((path, framework)) = rest
        .split_once(".dll (")
        .or_else(|| rest.split_once(".exe ("))
    else {
        return false;
    };
    let Some(tfm) = framework.strip_suffix(')') else {
        return false;
    };
    !path.trim().is_empty() && !tfm.trim().is_empty()
}

fn is_vstest_version(line: &str) -> bool {
    if !valid_line(line) {
        return false;
    }
    let Some(rest) = line.strip_prefix("VSTest version ") else {
        return false;
    };
    rest.as_bytes().first().is_some_and(u8::is_ascii_digit) && rest.contains('.')
}

fn is_mstest_cli_banner(line: &str) -> bool {
    valid_line(line) && line.starts_with("Microsoft (R) Test Execution Command Line Tool Version ")
}

fn is_starting_execution(line: &str) -> bool {
    valid_line(line) && line == "Starting test execution, please wait..."
}

fn is_matched_files(line: &str) -> bool {
    if !valid_line(line) {
        return false;
    }
    let Some(rest) = line.strip_prefix("A total of ") else {
        return false;
    };
    let Some(count) = rest.strip_suffix(" test files matched the specified pattern.") else {
        return false;
    };
    !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit())
}

fn is_inline_summary_footer(line: &str) -> bool {
    valid_line(line)
        && (line.starts_with("Passed!") || line.starts_with("Failed!"))
        && line.contains("Failed:")
        && line.contains("Passed:")
        && line.contains("Total:")
}

fn is_total_tests_summary(line: &str) -> bool {
    if !valid_line(line) {
        return false;
    }
    let Some(rest) = line.strip_prefix("Total tests:") else {
        return false;
    };
    let count = rest.trim();
    !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit())
}

fn is_test_run_verdict(line: &str) -> bool {
    if !valid_line(line) {
        return false;
    }
    let trimmed = line.trim();
    trimmed == "Test Run Successful." || trimmed == "Test Run Failed."
}

fn is_failure_detail_header(trimmed: &str) -> bool {
    matches!(trimmed, "Error Message:" | "Stack Trace:")
}

fn is_stdio_header(trimmed: &str) -> bool {
    matches!(
        trimmed,
        "Standard Output Messages:"
            | "Standard Error Messages:"
            | "Debug Trace Messages:"
            | "TestContext Messages:"
    )
}

fn is_valid_test_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(' ')
        && !name.ends_with(' ')
        && name.chars().any(char::is_alphanumeric)
}

fn is_duration_number(token: &str) -> bool {
    if token.is_empty() || token.len() > 10 {
        return false;
    }
    if let Some((whole, frac)) = token.split_once('.') {
        !whole.is_empty()
            && !frac.is_empty()
            && whole.bytes().all(|b| b.is_ascii_digit())
            && frac.bytes().all(|b| b.is_ascii_digit())
    } else {
        token.bytes().all(|b| b.is_ascii_digit())
    }
}

fn duration_unit_rank(unit: &str) -> Option<u8> {
    match unit {
        "d" => Some(4),
        "h" => Some(3),
        "m" => Some(2),
        "s" => Some(1),
        "ms" => Some(0),
        _ => None,
    }
}

fn is_dotnet_duration(inner: &str) -> bool {
    if inner == "< 1 ms" {
        return true;
    }
    let mut parts = inner.split(' ');
    let mut pairs = 0usize;
    let mut prev_rank: Option<u8> = None;
    while let Some(num) = parts.next() {
        let Some(unit) = parts.next() else {
            return false;
        };
        if !is_duration_number(num) {
            return false;
        }
        let Some(rank) = duration_unit_rank(unit) else {
            return false;
        };
        if prev_rank.is_some_and(|prev| rank >= prev) {
            return false;
        }
        prev_rank = Some(rank);
        pairs += 1;
        if pairs > 4 {
            return false;
        }
    }
    pairs > 0
}

fn strip_timed_name(rest: &str) -> Option<&str> {
    let (name, bracketed) = rest.rsplit_once(" [")?;
    let duration = bracketed.strip_suffix(']')?;
    (is_dotnet_duration(duration) && is_valid_test_name(name)).then_some(name)
}

fn is_timed_status_row(trimmed: &str, prefix: &str) -> bool {
    trimmed
        .strip_prefix(prefix)
        .and_then(strip_timed_name)
        .is_some()
}

fn is_passed_row(line: &str) -> bool {
    valid_line(line)
        && line
            .strip_prefix("  Passed ")
            .and_then(strip_timed_name)
            .is_some()
}

fn is_skipped_row(line: &str) -> bool {
    if !valid_line(line) {
        return false;
    }
    let Some(rest) = line.strip_prefix("  Skipped ") else {
        return false;
    };
    strip_timed_name(rest).is_some() || is_valid_test_name(rest)
}

fn is_timed_failed_row(line: &str) -> bool {
    valid_line(line)
        && line
            .strip_prefix("  Failed ")
            .and_then(strip_timed_name)
            .is_some()
}

fn is_failed_row(line: &str) -> bool {
    if !valid_line(line) {
        return false;
    }
    let Some(rest) = line.strip_prefix("  Failed ") else {
        return false;
    };
    strip_timed_name(rest).is_some() || is_valid_test_name(rest)
}

fn is_log_head(line: &str) -> bool {
    is_test_run_for(line)
        || is_vstest_version(line)
        || is_mstest_cli_banner(line)
        || is_starting_execution(line)
        || is_matched_files(line)
        || is_passed_row(line)
        || is_timed_failed_row(line)
}

fn has_strong_evidence(run: &[String]) -> bool {
    let mut has_test_run_for = false;
    let mut has_other_header = false;
    let mut has_inline_summary = false;
    let mut has_total_summary = false;
    let mut timed_rows = 0usize;
    let mut any_rows = 0usize;

    for line in run {
        if !valid_line(line) {
            continue;
        }
        if is_test_run_for(line) {
            has_test_run_for = true;
        } else if is_vstest_version(line)
            || is_mstest_cli_banner(line)
            || is_starting_execution(line)
            || is_matched_files(line)
        {
            has_other_header = true;
        } else if is_inline_summary_footer(line) {
            has_inline_summary = true;
        } else if is_total_tests_summary(line) || is_test_run_verdict(line) {
            has_total_summary = true;
        } else if is_passed_row(line) || is_timed_failed_row(line) {
            timed_rows += 1;
            any_rows += 1;
        } else if is_skipped_row(line) || is_failed_row(line) {
            any_rows += 1;
        }
    }

    let has_header = has_test_run_for || has_other_header;
    let has_summary = has_inline_summary || has_total_summary;

    (has_test_run_for && has_other_header)
        || (has_header && (any_rows > 0 || has_summary))
        || (has_inline_summary && timed_rows > 0)
        || (timed_rows >= 2 && has_summary)
}
