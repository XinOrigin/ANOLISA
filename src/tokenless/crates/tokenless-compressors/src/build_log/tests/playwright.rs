use super::super::*;

use std::sync::atomic::AtomicUsize;

use tokenless_ccr::{InMemoryStore, RecoveryMethod, recovery_hashes, recovery_instruction};
use tokenless_protocol::estimate_tokens;

use super::{AlwaysFail, FailAfterFirst};

fn playwright_passing_log(count: usize) -> String {
    let browsers = ["chromium", "firefox", "webkit"];
    let mut output = format!("Running {count} tests using 4 workers\n\n");
    for index in 1..=count {
        let browser = browsers[(index - 1) % browsers.len()];
        let line_no = 10 + index * 3;
        if index % 15 == 0 {
            output.push_str(&format!(
                "  -  {index:>2} [{browser}] › tests/feature_{index:02}.spec.ts:{line_no}:5 › feature {index:02} skipped on ci\n"
            ));
        } else {
            output.push_str(&format!(
                "  ✓  {index:>2} [{browser}] › tests/feature_{index:02}.spec.ts:{line_no}:5 › renders workflow view {index:02} (1.2s)\n"
            ));
        }
    }
    let skipped = count / 15;
    let passed = count - skipped;
    output.push('\n');
    if skipped > 0 {
        output.push_str(&format!("  {skipped} skipped\n"));
    }
    output.push_str(&format!("  {passed} passed (12.4s)\n"));
    output
}

fn playwright_mixed_failure_log() -> String {
    let mut output = String::from("Running 40 tests using 4 workers\n\n");
    for index in 1..=18 {
        let line_no = 10 + index * 2;
        if index == 9 {
            output.push_str(&format!(
                "  ✓  {index:>2} [chromium] › tests/logs.spec.ts:{line_no}:5 › renders --- FAIL: TestBadge in preview (0.7s)\n"
            ));
        } else if index == 10 {
            output.push_str(&format!(
                "  ✓  {index:>2} [chromium] › tests/banner.spec.ts:{line_no}:5 › displays error toast on 422 response (0.8s)\n"
            ));
        } else {
            output.push_str(&format!(
                "  ✓  {index:>2} [chromium] › tests/auth_{index:02}.spec.ts:{line_no}:5 › validates session flow {index:02} (0.9s)\n"
            ));
        }
    }
    output.push_str(
        "  ✘  19 [firefox] › tests/pay.spec.ts:44:7 › checkout confirms order (5.2s)\n\
         \x20 °  20 [webkit] › tests/flaky.spec.ts:8:3 › dashboard loads charts (3.1s)\n\
         [stdout] payment-gateway mock listening on 127.0.0.1:4199\n",
    );
    for index in 21..=39 {
        let line_no = 10 + index * 2;
        output.push_str(&format!(
            "  ✓  {index:>2} [webkit] › tests/nav_{index:02}.spec.ts:{line_no}:5 › navigates panel route {index:02} (0.6s)\n"
        ));
    }
    output.push_str(
        "  -  40 [firefox] › tests/beta.spec.ts:15:5 › beta checkout flow\n\
         \n\
         \x20 1) [firefox] › tests/pay.spec.ts:44:7 › checkout confirms order ───────────────────────\n\
         \n\
         \x20   Error: expect(locator).toBeVisible() failed\n\
         \n\
         \x20   Locator: getByRole('heading', { name: 'Order Confirmed' })\n\
         \x20   Expected: visible\n\
         \x20   Received: <element(s) not found>\n\
         \x20   Timeout:  5000ms\n\
         \n\
         \x20   Call log:\n\
         \x20     - Expect \"toBeVisible\" with timeout 5000ms\n\
         \x20     - waiting for getByRole('heading', { name: 'Order Confirmed' })\n\
         \n\
         \x20     42 |   await page.getByRole('button', { name: 'Submit' }).click();\n\
         \x20     43 |   const heading = page.getByRole('heading', { name: 'Order Confirmed' });\n\
         \x20   > 44 |   await expect(heading).toBeVisible();\n\
         \x20        |                         ^\n\
         \x20     45 | });\n\
         \n\
         \x20       at /workspace/tests/pay.spec.ts:44:25\n\
         \n\
         \x20   Retry #1 ────────────────────────────────────────────────────────────────────────────\n\
         \n\
         \x20   Error: expect(locator).toBeVisible() failed\n\
         \x20   Expected: visible\n\
         \x20   Received: <element(s) not found>\n\
         \n\
         \x20   attachment #1: screenshot (image/png) ───────────────────────────────────────────────\n\
         \x20   test-results/pay-checkout-confirms-order-firefox/test-failed-1.png\n\
         \x20   ─────────────────────────────────────────────────────────────────────────────────────\n\
         \n\
         \x20   Error Context: test-results/pay-checkout-confirms-order-firefox/error-context.md\n\
         \n\
         \x20 1 failed\n\
         \x20   [firefox] › tests/pay.spec.ts:44:7 › checkout confirms order ────────────────────────\n\
         \x20 1 flaky\n\
         \x20   [webkit] › tests/flaky.spec.ts:8:3 › dashboard loads charts ─────────────────────────\n\
         \x20 1 skipped\n\
         \x20 37 passed (14.2s)\n\
         \x20 Slow test file: [firefox] › tests/pay.spec.ts (10.4s)\n\
         \n\
         \x20 To open last HTML report run:\n\
         \n\
         \x20   npx playwright show-report\n",
    );
    output
}

fn expand_markers_count(
    output: &str,
    store: &dyn StashStore,
    method: &RecoveryMethod,
) -> (String, usize) {
    let mut restored = String::new();
    let mut references = 0usize;
    for line in output.split_inclusive('\n') {
        let hashes = recovery_hashes(line, method);
        if hashes.is_empty() {
            restored.push_str(line);
            continue;
        }
        assert_eq!(hashes.len(), 1);
        references += 1;
        let payload = store.retrieve(hashes[0]).unwrap().unwrap();
        let expected_line = format!(
            "{} passing test lines omitted. {}\n",
            payload.lines().count(),
            recovery_instruction(hashes[0], method)
        );
        assert_eq!(line, expected_line);
        restored.push_str(&payload);
    }
    (restored, references)
}

fn expand_markers(
    outcome: &BuildLogOutcome,
    store: &dyn StashStore,
    method: &RecoveryMethod,
) -> String {
    let (restored, references) = expand_markers_count(&outcome.output, store, method);
    assert_eq!(references, outcome.metrics.omitted_blocks);
    restored
}

#[test]
fn detects_unicode_ascii_multi_browser_and_preambled_playwright_logs() {
    let unicode = playwright_passing_log(12);
    assert!(matches!(
        detect_log(&unicode).route,
        Some(DetectedRoute::Stage1(Stage1Selection::Playwright))
    ));

    let ascii = "\
Running 3 tests using 1 worker\n\
\n\
  ok  1 [chromium] > tests/auth.spec.ts:12:5 > login works (1.2s)\n\
  ok  2 [Desktop Chrome] > tests/auth.spec.ts:24:5 > logout works (0.8s)\n\
  x   3 [Mobile Safari] > tests/pay.spec.ts:44:7 > checkout fails (2.4s)\n\
\n\
  1 failed\n\
  2 passed (4.4s)\n";
    assert!(matches!(
        detect_log(ascii).route,
        Some(DetectedRoute::Stage1(Stage1Selection::Playwright))
    ));

    let sharded = "\
Running 2 tests using 2 workers, shard 1 of 2\n\
  ✓   1 [chromium] › tests/a.spec.ts:1:5 › alpha (0.5s)\n\
  °   2 [webkit] › tests/b.spec.ts:2:5 › flaky retry (1.1s)\n\
  1 flaky\n\
  1 passed (1.6s)\n";
    assert!(matches!(
        detect_log(sharded).route,
        Some(DetectedRoute::Stage1(Stage1Selection::Playwright))
    ));

    let partial_rows = "\
  ✓   1 [chromium] › tests/a.spec.ts:10:5 › first check (0.3s)\n\
  -   2 [webkit] › tests/b.spec.ts:20:5 › second skipped\n";
    assert!(matches!(
        detect_log(partial_rows).route,
        Some(DetectedRoute::Stage1(Stage1Selection::Playwright))
    ));

    let single_project = "\
Running 3 tests using 1 worker\n\n\
  ✓  1 tests/auth.spec.ts:12:5 › login works (1.2s)\n\
  ok 2 tests/auth.spec.ts:24:5 > logout works (0.8s)\n\
  -  3 tests/skip.spec.ts:30:5 › skipped case\n\n\
  1 skipped\n\
  2 passed (2.0s)\n";
    assert!(matches!(
        detect_log(single_project).route,
        Some(DetectedRoute::Stage1(Stage1Selection::Playwright))
    ));

    let line_reporter = "\
Running 45 tests using 4 workers\n\n\
[1/45] tests/auth.spec.ts:12:5 › login\n\
[2/45] tests/auth.spec.ts:24:5 › logout\n\
[3/45] [chromium] › tests/nav.spec.ts:8:3 › nav\n";
    assert!(matches!(
        detect_log(line_reporter).route,
        Some(DetectedRoute::Stage1(Stage1Selection::Playwright))
    ));

    for preamble in [
        "$ npx playwright test --reporter=list\n\n",
        "> my-app@1.0.0 test:e2e\n> playwright test\n\n",
        "> @acme/web test:e2e\n> playwright test\n\n",
        "> web-app test\n> playwright test\n\n",
        "yarn run v1.22.22\n$ playwright test\n\n",
        "pnpm --filter web exec playwright test\n\n",
        "$ pnpm --filter @acme/web exec playwright test\n\n",
        "npm --workspace=web exec -- playwright test\n\n",
        "pnpm exec playwright test\n\n",
        "npx playwright test\n\n",
        "+ npx playwright test\n",
    ] {
        let with_preamble = format!("{preamble}{unicode}");
        assert!(
            matches!(
                detect_log(&with_preamble).route,
                Some(DetectedRoute::Stage1(Stage1Selection::Playwright))
            ),
            "preamble failed detection: {preamble:?}"
        );
    }
}

#[test]
fn rejects_jest_vitest_mocha_pytest_fences_shell_transcripts_and_prose() {
    let jest = "\
PASS src/auth.test.ts\n\
PASS src/pay.test.ts\n\
FAIL src/nav.test.ts\n\
  ✓ renders header (12 ms)\n\
  ✕ highlights active tab (8 ms)\n\
Test Suites: 1 failed, 2 passed, 3 total\n\
Tests:       1 failed, 1 passed, 2 total\n";
    assert!(matches!(
        detect_log(jest).route,
        Some(DetectedRoute::Scored(BuildLogFormat::Jest))
    ));

    let pytest = "\
============================= test session starts ==============================\n\
tests/test_auth.py::test_login PASSED [ 50%]\n\
tests/test_auth.py::test_logout PASSED [100%]\n\
2 passed in 0.42s\n";
    assert!(matches!(
        detect_log(pytest).route,
        Some(DetectedRoute::Scored(BuildLogFormat::Pytest))
    ));

    let vitest = "\
 RUN  v2.1.8 /workspace/app\n\
\n\
 ✓ src/auth.test.ts (3 tests) 12ms\n\
 ✓ src/pay.test.ts (4 tests) 18ms\n\
\n\
 Test Files  2 passed (2)\n\
      Tests  7 passed (7)\n\
   Duration  1.12s\n";
    assert!(!matches!(
        detect_log(vitest).route,
        Some(DetectedRoute::Stage1(Stage1Selection::Playwright))
    ));

    let mocha = "\
  AuthService\n\
    ✓ validates password (12ms)\n\
    ✓ issues token (8ms)\n\
\n\
  2 passing (24ms)\n";
    assert!(!BuildLogCompressor::detect(mocha));

    let fenced_backticks = format!("```text\n{}```\n", playwright_passing_log(15));
    assert!(!BuildLogCompressor::detect(&fenced_backticks));

    let fenced_tildes = format!("~~~text\n{}~~~\n", playwright_passing_log(15));
    assert!(!BuildLogCompressor::detect(&fenced_tildes));

    let fenced_failing = format!("```text\n{}```\n", playwright_mixed_failure_log());
    assert!(!BuildLogCompressor::detect(&fenced_failing));
    let fenced_failing_store = InMemoryStore::new();
    let fenced_failing_out =
        BuildLogCompressor.compress(&fenced_failing, Some(&fenced_failing_store));
    assert_eq!(fenced_failing_out.output, fenced_failing);
    assert!(fenced_failing_out.operations.is_empty());
    assert!(fenced_failing_out.stash_writes.is_empty());

    let anchored_fenced_failing = format!(
        "$ cat report.md\n```md\n{}```\n",
        playwright_mixed_failure_log()
    );
    assert!(!BuildLogCompressor::detect(&anchored_fenced_failing));

    let prose_blockquote = format!("> see below\n{}", playwright_passing_log(10));
    assert!(!BuildLogCompressor::detect(&prose_blockquote));

    let yarn_prose = "yarn run v1.22.22\nHere is a plain note, not a test runner.\n";
    assert!(!BuildLogCompressor::detect(yarn_prose));

    let shell_transcript = format!(
        "$ ls -la\nREADME.md\n$ cat playwright.log\n{}",
        playwright_passing_log(15)
    );
    assert!(!BuildLogCompressor::detect(&shell_transcript));

    let generic_lists = "\
  1 failed\n\
  2 skipped\n\
  10 passed (1.2s)\n";
    assert!(!BuildLogCompressor::detect(generic_lists));

    let prose_arrows = "\
  ✓   1 [info] > not-a-file-locator > first bullet\n\
  ✓   2 [info] > also:not:digits > second bullet\n\
  ✓   3 [info] > plain-text > third bullet\n";
    assert!(!matches!(
        detect_log(prose_arrows).route,
        Some(DetectedRoute::Stage1(Stage1Selection::Playwright))
    ));
}

#[test]
fn compacts_45_test_passing_suite_with_exact_round_trip_and_token_savings() {
    let input = playwright_passing_log(45);
    let store = InMemoryStore::new();
    let outcome = BuildLogCompressor.compress(&input, Some(&store));

    assert_eq!(outcome.operations, [BuildLogOperation::Reduction]);
    assert_eq!(outcome.recoverability, crate::Recoverability::Retrievable);
    assert_eq!(outcome.metrics.omitted_blocks, 1);
    assert_eq!(outcome.metrics.omitted_lines, 41);
    assert!(outcome.output.contains("Running 45 tests using 4 workers"));
    assert!(outcome.output.contains("tests/feature_01.spec.ts"));
    assert!(outcome.output.contains("tests/feature_02.spec.ts"));
    assert!(outcome.output.contains("tests/feature_44.spec.ts"));
    assert!(outcome.output.contains("tests/feature_45.spec.ts"));
    assert!(outcome.output.contains("41 passing test lines omitted."));
    assert!(outcome.output.contains("42 passed (12.4s)"));
    assert!(outcome.output.contains("3 skipped"));

    let before = estimate_tokens(&input);
    let after = estimate_tokens(&outcome.output);
    assert_eq!((before, after), (961, 125));
    assert_eq!(
        expand_markers(&outcome, &store, &RecoveryMethod::Shell),
        input
    );

    // Windows ASCII list reporter (`ok` + `>`) also compacts and round-trips losslessly.
    let ascii_input = input.replace("  ✓  ", "  ok ").replace(" › ", " > ");
    let ascii_store = InMemoryStore::new();
    let ascii_outcome = BuildLogCompressor.compress(&ascii_input, Some(&ascii_store));
    assert_eq!(ascii_outcome.metrics.omitted_blocks, 1);
    assert_eq!(ascii_outcome.metrics.omitted_lines, 41);
    assert_eq!(
        expand_markers(&ascii_outcome, &ascii_store, &RecoveryMethod::Shell),
        ascii_input
    );

    // Single-project rows (without `[project]` tag) also compact and round-trip cleanly.
    let single_project_input = input
        .replace("[chromium] › ", "")
        .replace("[firefox] › ", "")
        .replace("[webkit] › ", "");
    let single_store = InMemoryStore::new();
    let single_outcome = BuildLogCompressor.compress(&single_project_input, Some(&single_store));
    assert_eq!(single_outcome.metrics.omitted_blocks, 1);
    assert_eq!(single_outcome.metrics.omitted_lines, 41);
    assert_eq!(
        expand_markers(&single_outcome, &single_store, &RecoveryMethod::Shell),
        single_project_input
    );
}

#[test]
fn retains_failures_flaky_retries_call_logs_attachments_and_diagnostic_anchors() {
    let input = playwright_mixed_failure_log();
    let required_always = [
        "✘  19 [firefox] › tests/pay.spec.ts:44:7 › checkout confirms order (5.2s)",
        "°  20 [webkit] › tests/flaky.spec.ts:8:3 › dashboard loads charts (3.1s)",
        "[stdout] payment-gateway mock listening on 127.0.0.1:4199",
        "1) [firefox] › tests/pay.spec.ts:44:7 › checkout confirms order",
        "Error: expect(locator).toBeVisible() failed",
        "Expected: visible",
        "Received: <element(s) not found>",
        "Timeout:  5000ms",
        "Call log:",
        "> 44 |   await expect(heading).toBeVisible();",
        "at /workspace/tests/pay.spec.ts:44:25",
        "Retry #1",
        "attachment #1: screenshot (image/png)",
        "test-results/pay-checkout-confirms-order-firefox/test-failed-1.png",
        "Error Context: test-results/pay-checkout-confirms-order-firefox/error-context.md",
        "1 failed",
        "1 flaky",
        "1 skipped",
        "37 passed (14.2s)",
        "Slow test file: [firefox] › tests/pay.spec.ts (10.4s)",
        "To open last HTML report run:",
        "npx playwright show-report",
    ];

    // Success mode compacts both passing spans while keeping every diagnostic & footer line.
    let success_store = InMemoryStore::new();
    let success = BuildLogCompressor.compress_with_options(
        &input,
        Some(&success_store),
        &RecoveryMethod::Shell,
        BuildLogMode::Success,
    );
    assert_eq!(success.operations, [BuildLogOperation::Reduction]);
    assert_eq!(success.metrics.omitted_blocks, 2);
    for needle in required_always {
        assert!(
            success.output.contains(needle),
            "Success mode dropped `{needle}`"
        );
    }
    assert_eq!(
        expand_markers(&success, &success_store, &RecoveryMethod::Shell),
        input
    );

    // DiagnosticFailure mode additionally guards `--- FAIL: ` and `error` anchors on passing rows.
    let diag_store = InMemoryStore::new();
    let diag = BuildLogCompressor.compress_with_options(
        &input,
        Some(&diag_store),
        &RecoveryMethod::Shell,
        BuildLogMode::DiagnosticFailure,
    );
    assert_eq!(diag.operations, [BuildLogOperation::Reduction]);
    assert!(diag.metrics.omitted_blocks >= 1);
    for needle in required_always {
        assert!(
            diag.output.contains(needle),
            "DiagnosticFailure mode dropped `{needle}`"
        );
    }
    assert!(
        diag.output.contains("--- FAIL: TestBadge"),
        "DiagnosticFailure mode must preserve `--- FAIL: ` anchor"
    );
    assert!(
        diag.output.contains("displays error toast on 422 response"),
        "DiagnosticFailure mode must preserve `error` + file:line anchor"
    );
    assert_eq!(estimate_tokens(&input), 1236);
    assert_eq!(estimate_tokens(&success.output), 674);
    assert_eq!(estimate_tokens(&diag.output), 945);
    assert_eq!(
        expand_markers(&diag, &diag_store, &RecoveryMethod::Shell),
        input
    );
}

#[test]
fn strips_ansi_sgr_and_is_idempotent_on_second_pass() {
    let plain = playwright_passing_log(30);
    let colored = plain
        .replace("✓", "\x1b[32m✓\x1b[0m")
        .replace("(1.2s)", "\x1b[2m(1.2s)\x1b[0m");

    let store = InMemoryStore::new();
    let pass1 = BuildLogCompressor.compress(&colored, Some(&store));
    assert_eq!(
        pass1.operations,
        [
            BuildLogOperation::TerminalCleanup,
            BuildLogOperation::Reduction,
        ]
    );
    assert!(!pass1.output.contains('\x1b'));
    assert_eq!(pass1.metrics.omitted_blocks, 1);
    assert_eq!(
        expand_markers(&pass1, &store, &RecoveryMethod::Shell),
        plain
    );

    let pass2_store = InMemoryStore::new();
    let pass2 = BuildLogCompressor.compress(&pass1.output, Some(&pass2_store));
    assert_eq!(pass2.output, pass1.output);
    assert!(pass2.operations.is_empty());
    assert_eq!(pass2.recoverability, crate::Recoverability::Lossless);
    assert_eq!(pass2.metrics.omitted_blocks, 0);
    assert!(pass2.stash_writes.is_empty());
}

#[test]
fn isolates_crlf_control_chars_oversized_lines_and_embedded_fences() {
    let input = playwright_passing_log(30);

    // Full CRLF logs (passing and failing, including `$ ` anchored) are isolated from Playwright and Generic.
    for crlf in [
        input.replace('\n', "\r\n"),
        playwright_mixed_failure_log().replace('\n', "\r\n"),
        format!("$ npx playwright test\r\n{}", input.replace('\n', "\r\n")),
    ] {
        assert!(!BuildLogCompressor::detect(&crlf));
        let crlf_store = InMemoryStore::new();
        let crlf_out = BuildLogCompressor.compress(&crlf, Some(&crlf_store));
        assert_eq!(crlf_out.output, crlf);
        assert!(crlf_out.operations.is_empty());
        assert!(crlf_out.stash_writes.is_empty());
    }

    // Embedded Markdown fences inside a Generic log are never counted or reduced.
    let mut fenced_generic = String::from("$ ./run.sh\n");
    fenced_generic.push_str("```text\n");
    for i in 1..=12 {
        fenced_generic.push_str(&format!("processing fenced step {i} of 12\n"));
    }
    fenced_generic.push_str("```\n");
    for i in 1..=12 {
        fenced_generic.push_str(&format!("processing real step {i} of 12\n"));
    }
    let fenced_generic_store = InMemoryStore::new();
    let fenced_generic_out =
        BuildLogCompressor.compress(&fenced_generic, Some(&fenced_generic_store));
    assert_eq!(fenced_generic_out.metrics.omitted_blocks, 1);
    assert!(
        fenced_generic_out
            .output
            .contains("processing fenced step 5 of 12")
    );

    // Single oversized lines (>4096 bytes and >64 KiB DOM dumps) and control-char lines stay
    // isolated locally without disabling compaction for surrounding passing runs.
    let oversized = format!(
        "  ✓  99 [chromium] › tests/huge.spec.ts:1:1 › {}\n",
        "x".repeat(4200)
    );
    let huge_dom_snapshot = format!("[stdout] dom={}\n", "d".repeat(70 * 1024));
    let control_line = "  ✓ 100 [chromium] › tests/ctrl.spec.ts:2:1 › bell\x07title (0.2s)\n";
    let fenced_block = "\
```text\n\
  ✓ 101 [chromium] › tests/fenced.spec.ts:1:1 › fenced one (0.1s)\n\
  ✓ 102 [chromium] › tests/fenced.spec.ts:2:1 › fenced two (0.1s)\n\
  ✓ 103 [chromium] › tests/fenced.spec.ts:3:1 › fenced three (0.1s)\n\
  ✓ 104 [chromium] › tests/fenced.spec.ts:4:1 › fenced four (0.1s)\n\
  ✓ 105 [chromium] › tests/fenced.spec.ts:5:1 › fenced five (0.1s)\n\
  ✓ 106 [chromium] › tests/fenced.spec.ts:6:1 › fenced six (0.1s)\n\
  ✓ 107 [chromium] › tests/fenced.spec.ts:7:1 › fenced seven (0.1s)\n\
  ✓ 108 [chromium] › tests/fenced.spec.ts:8:1 › fenced eight (0.1s)\n\
  ✓ 109 [chromium] › tests/fenced.spec.ts:9:1 › fenced nine (0.1s)\n\
  ✓ 110 [chromium] › tests/fenced.spec.ts:10:1 › fenced ten (0.1s)\n\
```\n";

    let mut mixed = playwright_passing_log(14);
    let insert_at = mixed.find("  14 passed").unwrap();
    mixed.insert_str(
        insert_at,
        &format!("{oversized}{huge_dom_snapshot}{control_line}{fenced_block}"),
    );

    let store = InMemoryStore::new();
    let outcome = BuildLogCompressor.compress(&mixed, Some(&store));
    assert_eq!(outcome.metrics.omitted_blocks, 1);
    assert!(outcome.output.contains(&oversized));
    assert!(outcome.output.contains(&huge_dom_snapshot));
    assert!(outcome.output.contains(control_line));
    assert!(outcome.output.contains(fenced_block));
    assert_eq!(
        expand_markers(&outcome, &store, &RecoveryMethod::Shell),
        mixed
    );
}

#[test]
fn rolls_back_on_stash_failures_and_respects_no_recovery() {
    let input = playwright_mixed_failure_log();

    // Missing store or RecoveryMethod::None fails open without mutating output.
    let no_store = BuildLogCompressor.compress(&input, None);
    assert_eq!(no_store.output, input);
    assert!(no_store.operations.is_empty());
    assert!(no_store.stash_writes.is_empty());

    let store = InMemoryStore::new();
    let no_recovery =
        BuildLogCompressor.compress_with_recovery(&input, Some(&store), &RecoveryMethod::None);
    assert_eq!(no_recovery.output, input);
    assert!(no_recovery.operations.is_empty());
    assert!(no_recovery.stash_writes.is_empty());

    // AlwaysFail rolls back cleanly.
    let failed = BuildLogCompressor.compress(&input, Some(&AlwaysFail));
    assert_eq!(failed.output, input);
    assert!(failed.operations.is_empty());
    assert_eq!(failed.recoverability, crate::Recoverability::Lossless);
    assert_eq!(failed.metrics.stash_errors, 1);
    assert_eq!(failed.metrics.omitted_blocks, 0);

    // Mid-run failure across 2 omission blocks rolls back completely.
    let mid_fail = FailAfterFirst {
        inner: InMemoryStore::new(),
        calls: AtomicUsize::new(0),
    };
    let rolled_back = BuildLogCompressor.compress(&input, Some(&mid_fail));
    assert_eq!(rolled_back.output, input);
    assert!(rolled_back.operations.is_empty());
    assert_eq!(rolled_back.recoverability, crate::Recoverability::Lossless);
    assert_eq!(rolled_back.metrics.stash_errors, 1);
    assert_eq!(rolled_back.metrics.omitted_blocks, 0);
}

#[test]
fn enforces_max_omission_blocks_cap() {
    let mut input = String::from("Running 280 tests using 4 workers\n\n");
    let mut idx = 1usize;
    for block in 0..28 {
        for _ in 0..10 {
            input.push_str(&format!(
                "  ✓ {idx:>3} [chromium] › tests/block_{block:02}.spec.ts:{idx}:5 › verifies scenario {idx:03} (0.4s)\n"
            ));
            idx += 1;
        }
        input.push_str(&format!("[stdout] checkpoint {block:02}\n"));
    }
    input.push_str("\n  280 passed (48.0s)\n");

    let store = InMemoryStore::new();
    let pass1 = BuildLogCompressor.compress(&input, Some(&store));
    assert_eq!(pass1.metrics.omitted_blocks, MAX_OMISSION_BLOCKS);
    assert_eq!(
        expand_markers(&pass1, &store, &RecoveryMethod::Shell),
        input
    );

    let pass2 = BuildLogCompressor.compress(&pass1.output, Some(&store));
    assert_eq!(pass2.metrics.omitted_blocks, 4);
    let (restored_pass2, total_refs) =
        expand_markers_count(&pass2.output, &store, &RecoveryMethod::Shell);
    assert_eq!(total_refs, 28);
    assert_eq!(restored_pass2, input);

    let pass3_store = InMemoryStore::new();
    let pass3 = BuildLogCompressor.compress(&pass2.output, Some(&pass3_store));
    assert_eq!(pass3.output, pass2.output);
    assert!(pass3.operations.is_empty());
    assert_eq!(pass3.metrics.omitted_blocks, 0);
    assert!(pass3.stash_writes.is_empty());
}

#[test]
fn preserves_ascii_failure_timeout_and_flaky_markers_verbatim() {
    let mut input = String::from("Running 25 tests using 2 workers\n\n");
    for i in 1..=10 {
        input.push_str(&format!(
            "  ok {i:>2} tests/pass_{i:02}.spec.ts:{}:5 > passes step {i:02} (0.4s)\n",
            10 + i
        ));
    }
    let f_row = "  F  11 tests/fail.spec.ts:21:5 > fails assertion check (1.2s)\n";
    let t_row = "  T  12 tests/timeout.spec.ts:32:5 > times out waiting (30.0s)\n";
    let pm_row = "  ±  13 tests/flaky.spec.ts:43:5 > recovers on retry (2.1s)\n";
    input.push_str(f_row);
    input.push_str(t_row);
    input.push_str(pm_row);
    for i in 14..=25 {
        input.push_str(&format!(
            "  ok {i:>2} tests/after_{i:02}.spec.ts:{}:5 > passes after {i:02} (0.4s)\n",
            10 + i
        ));
    }
    input.push_str("\n  2 failed\n  1 flaky\n  22 passed (36.0s)\n");

    for mode in [BuildLogMode::Success, BuildLogMode::DiagnosticFailure] {
        let store = InMemoryStore::new();
        let outcome = BuildLogCompressor.compress_with_options(
            &input,
            Some(&store),
            &RecoveryMethod::Shell,
            mode,
        );
        assert_eq!(outcome.operations, [BuildLogOperation::Reduction]);
        assert_eq!(outcome.metrics.omitted_blocks, 2);
        assert!(outcome.output.contains(f_row));
        assert!(outcome.output.contains(t_row));
        assert!(outcome.output.contains(pm_row));
        assert_eq!(
            expand_markers(&outcome, &store, &RecoveryMethod::Shell),
            input
        );
    }
}

#[test]
fn preserves_retried_passing_rows_as_diagnostic_in_success_mode() {
    let mut input = String::from("Running 31 tests using 4 workers\n\n");
    for index in 1..=14 {
        input.push_str(&format!(
            "  ✓  {index:>2} [chromium] › tests/before_{index:02}.spec.ts:{}:5 › renders screen {index:02} (0.8s)\n",
            10 + index * 2
        ));
    }
    let retried_unicode =
        "  ✓  15 [chromium] › tests/flaky.spec.ts:8:3 › dashboard loads (retry #1) (1.2s)\n";
    let retried_ascii =
        "  ok 16 [webkit] > tests/flaky.spec.ts:18:3 > chart settles (retry #2) (0.9s)\n";
    let retried_skip = "  -  17 [firefox] › tests/flaky.spec.ts:28:3 › guarded branch (retry #1)\n";
    input.push_str(retried_unicode);
    input.push_str(retried_ascii);
    input.push_str(retried_skip);
    for index in 18..=31 {
        input.push_str(&format!(
            "  ✓  {index:>2} [chromium] › tests/after_{index:02}.spec.ts:{}:5 › renders screen {index:02} (0.8s)\n",
            10 + index * 2
        ));
    }
    input.push_str("\n  2 flaky\n  1 skipped\n  28 passed (11.5s)\n");

    for mode in [BuildLogMode::Success, BuildLogMode::DiagnosticFailure] {
        let store = InMemoryStore::new();
        let outcome = BuildLogCompressor.compress_with_options(
            &input,
            Some(&store),
            &RecoveryMethod::Shell,
            mode,
        );
        assert_eq!(outcome.operations, [BuildLogOperation::Reduction]);
        assert_eq!(outcome.metrics.omitted_blocks, 2);
        assert_eq!(outcome.metrics.omitted_lines, 20);
        assert!(outcome.output.contains(retried_unicode));
        assert!(outcome.output.contains(retried_ascii));
        assert!(outcome.output.contains(retried_skip));
        assert_eq!(
            expand_markers(&outcome, &store, &RecoveryMethod::Shell),
            input
        );
    }
}

#[test]
fn retry_annotation_handles_unclosed_and_nested_markers_in_linear_time() {
    use super::super::playwright::has_retry_annotation;

    assert!(has_retry_annotation("renders (retry #1) (1.2s)"));
    assert!(has_retry_annotation("title (retry #bar) (retry #12)"));
    assert!(has_retry_annotation("title (retry #bar(retry #3)"));
    assert!(!has_retry_annotation("title (retry #)"));
    assert!(!has_retry_annotation("title (retry #1a)"));

    let unclosed = "(retry #".repeat(50_000);
    assert!(!has_retry_annotation(&unclosed));

    let single_close = format!("{unclosed})");
    assert!(!has_retry_annotation(&single_close));
}
