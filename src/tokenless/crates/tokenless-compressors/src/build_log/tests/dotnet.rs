use super::super::*;
use super::{AlwaysFail, FailAfterFirst};

use std::sync::atomic::AtomicUsize;

use tokenless_ccr::{InMemoryStore, RecoveryMethod, recovery_hashes};

fn restore_all_markers(output: &str, store: &dyn StashStore, method: &RecoveryMethod) -> String {
    let mut restored = output.to_owned();
    for hash in recovery_hashes(output, method) {
        let marker_line = restored
            .lines()
            .find(|line| line.contains(hash))
            .expect("marker line for stashed hash")
            .to_owned();
        let payload = store
            .retrieve(hash)
            .expect("stash retrieve succeeds")
            .expect("stashed payload exists");
        restored = restored.replacen(&format!("{marker_line}\n"), &payload, 1);
    }
    restored
}

fn dotnet_passing_log(count: usize) -> String {
    let mut out = String::from(concat!(
        "$ dotnet test --verbosity normal\n",
        "  Determining projects to restore...\n",
        "  All projects are up-to-date for restore.\n",
        "  MyApp -> /repo/MyApp/bin/Debug/net8.0/MyApp.dll\n",
        "  MyApp.Tests -> /repo/MyApp.Tests/bin/Debug/net8.0/MyApp.Tests.dll\n",
        "Test run for /repo/MyApp.Tests/bin/Debug/net8.0/MyApp.Tests.dll (.NETCoreApp,Version=v8.0)\n",
        "VSTest version 17.10.0 (x64)\n",
        "\n",
        "Starting test execution, please wait...\n",
        "A total of 1 test files matched the specified pattern.\n",
    ));
    for idx in 0..count {
        match idx % 5 {
            0 => out.push_str(&format!(
                "  Passed MyApp.Tests.MathTests.Adds_Numbers_{idx:02} [< 1 ms]\n"
            )),
            1 => out.push_str(&format!(
                "  Passed MyApp.Tests.ParserTests.Parses_Input(input: \"alpha beta {idx:02}\", expected: {idx}) [12 ms]\n"
            )),
            2 => out.push_str(&format!(
                "  Passed MyApp.Tests.Workflow.Runs End To End Case {idx:02} [1 s]\n"
            )),
            3 => out.push_str(&format!(
                "  Passed MyApp.Tests.LongRunning.Completes_Batch_{idx:02} [1 m 2 s]\n"
            )),
            _ => {
                if idx % 2 == 0 {
                    out.push_str(&format!(
                        "  Skipped MyApp.Tests.Integration.Pending_Case_{idx:02}\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "  Skipped MyApp.Tests.Integration.Pending_Timed_{idx:02} [< 1 ms]\n"
                    ));
                }
            }
        }
    }
    out.push_str(&format!(
        "\nPassed!  - Failed:     0, Passed:    {}, Skipped:     {}, Total:    {count}, Duration: 2 s - MyApp.Tests.dll (net8.0)\n",
        count - count / 5,
        count / 5,
    ));
    out
}

fn dotnet_mixed_failure_log() -> String {
    let mut out = String::from(concat!(
        "$ dotnet test --verbosity normal\n",
        "  Determining projects to restore...\n",
        "  All projects are up-to-date for restore.\n",
        "  MyApp.Tests -> /repo/MyApp.Tests/bin/Debug/net8.0/MyApp.Tests.dll\n",
        "Test run for /repo/MyApp.Tests/bin/Debug/net8.0/MyApp.Tests.dll (.NETCoreApp,Version=v8.0)\n",
        "VSTest version 17.10.0 (x64)\n",
        "\n",
        "Starting test execution, please wait...\n",
        "A total of 1 test files matched the specified pattern.\n",
    ));
    // 14 passing tests before first failure (no diagnostic anchors).
    for idx in 1..=14 {
        out.push_str(&format!(
            "  Passed MyApp.Tests.CoreSuite.Validates_Record_{idx:02} [4 ms]\n"
        ));
    }
    // Failing test #1: Error Message + Stack Trace (with blank line, NO Stdio).
    out.push_str(concat!(
        "  Failed MyApp.Tests.AuthSuite.Rejects_Expired_Token [18 ms]\n",
        "  Error Message:\n",
        "   Assert.Equal() Failure: Values differ\n",
        "\n",
        "Expected: 401\n",
        "Actual:   200\n",
        "  Stack Trace:\n",
        "     at MyApp.Tests.AuthSuite.Rejects_Expired_Token() in /repo/tests/AuthSuite.cs:line 42\n",
        "     at System.RuntimeMethodHandle.InvokeMethod(Object target, Void** arguments)\n",
    ));
    // 13 passing tests after non-stdio failure (exits FailureDetail -> Normal),
    // with two FactInvariantGuard anchor rows in the middle of the run.
    for idx in 15..=23 {
        out.push_str(&format!(
            "  Passed MyApp.Tests.CoreSuite.Checks_Pipeline_{idx:02} [3 ms]\n"
        ));
    }
    out.push_str(concat!(
        "  Passed MyApp.Tests.ErrorSuite.Returns_Error_At(loc: \"src/Api.cs:88\") [5 ms]\n",
        "  Passed MyApp.Tests.FailSuite.Handles_Fail_Marker(tag: \"--- FAIL: FakeCase\") [6 ms]\n",
        "  Passed MyApp.Tests.CoreSuite.Checks_Pipeline_26 [3 ms]\n",
        "  Passed MyApp.Tests.CoreSuite.Checks_Pipeline_27 [3 ms]\n",
    ));
    // Failing test #2: enters Stdio with blank lines AND a spoofed `  Passed ` row inside stderr.
    out.push_str(concat!(
        "  Failed MyApp.Tests.DbSuite.Handles_Connection_Drop [27 ms]\n",
        "  Error Message:\n",
        "   System.InvalidOperationException : Connection pool exhausted\n",
        "  Stack Trace:\n",
        "     at MyApp.Tests.DbSuite.Handles_Connection_Drop() in /repo/tests/DbSuite.cs:line 91\n",
        "  Standard Error Messages:\n",
        "   [err] socket reset during query\n",
        "\n",
        "  Passed MyApp.Tests.Spoofed.Stdio_Line_Must_Stay [1 ms]\n",
        "   [err] retry budget exhausted\n",
    ));
    // Remaining 11 passing rows appear after Stdio before the summary footer;
    // because Stdio holds until explicit summary or new `Test run for `, they stay protected.
    for idx in 28..=38 {
        out.push_str(&format!(
            "  Passed MyApp.Tests.TailSuite.After_Stdio_{idx:02} [2 ms]\n"
        ));
    }
    out.push_str(concat!(
        "\n",
        "Failed!  - Failed:     2, Passed:    38, Skipped:     0, Total:    40, Duration: 840 ms - MyApp.Tests.dll (net8.0)\n",
    ));
    out
}

#[test]
fn detects_dotnet_test_variants_with_msbuild_preambles_and_classic_summary() {
    let modern = dotnet_passing_log(15);
    assert!(BuildLogCompressor::detect(&modern));
    assert!(matches!(
        detect_log(&modern).route,
        Some(DetectedRoute::Stage1(Stage1Selection::Dotnet))
    ));

    let classic_vstest = "\
Microsoft (R) Test Execution Command Line Tool Version 17.8.0 (x64)\n\
Copyright (c) Microsoft Corporation.  All rights reserved.\n\
\n\
Starting test execution, please wait...\n\
A total of 1 test files matched the specified pattern.\n\
  Passed NUnitSuite.Checks_Value(\"hello world\") [< 1 ms]\n\
  Passed NUnitSuite.Checks_Timing [1 s]\n\
  Skipped NUnitSuite.Manual_Case\n\
\n\
Total tests: 3\n\
     Passed: 2\n\
    Skipped: 1\n\
 Total time: 1.0500 Seconds\n";
    assert!(BuildLogCompressor::detect(classic_vstest));
    assert!(matches!(
        detect_log(classic_vstest).route,
        Some(DetectedRoute::Stage1(Stage1Selection::Dotnet))
    ));
}

#[test]
fn negative_isolation_never_hijacks_other_dialects_fences_crlf_or_prose() {
    let cargo = "$ cargo test\nrunning 12 tests\n".to_owned()
        + &(0..12)
            .map(|i| format!("test mod::case_{i:02} ... ok\n"))
            .collect::<String>()
        + "test result: ok. 12 passed; 0 failed; finished in 0.10s\n";
    assert!(matches!(
        detect_log(&cargo).route,
        Some(DetectedRoute::Scored(BuildLogFormat::Cargo))
    ));

    let go = "=== RUN   TestAlpha\n--- PASS: TestAlpha (0.00s)\nPASS\nok  \tpkg/a\t0.01s\n";
    assert!(matches!(
        detect_log(go).route,
        Some(DetectedRoute::Scored(BuildLogFormat::Go))
    ));

    let jest = "PASS src/a.test.ts\n  ✓ works (3 ms)\nTest Suites: 1 passed, 1 total\nTests:       1 passed, 1 total\n";
    assert!(matches!(
        detect_log(jest).route,
        Some(DetectedRoute::Scored(BuildLogFormat::Jest))
    ));

    let pytest =
        "==== test session starts ====\ntests/test_a.py::test_ok PASSED\n1 passed in 0.10s\n";
    assert!(matches!(
        detect_log(pytest).route,
        Some(DetectedRoute::Scored(BuildLogFormat::Pytest))
    ));

    let ctest = "Test project /build\n    Start 1: alpha\n1/2 Test #1: alpha ......   Passed    0.01 sec\n    Start 2: beta\n2/2 Test #2: beta .......   Passed    0.02 sec\n100% tests passed, 0 tests failed out of 2\n";
    assert!(matches!(
        detect_log(ctest).route,
        Some(DetectedRoute::Stage1(Stage1Selection::Ctest))
    ));

    // Markdown-fenced dotnet snippet (both backtick and tilde fences)
    let raw_dotnet = dotnet_passing_log(15);
    let fenced_backtick = format!("Example `dotnet test` output:\n```text\n{raw_dotnet}```\n");
    let fenced_tilde = format!("Example `dotnet test` output:\n~~~console\n{raw_dotnet}~~~\n");
    for fenced in [&fenced_backtick, &fenced_tilde] {
        assert!(!BuildLogCompressor::detect(fenced));
        let store = InMemoryStore::new();
        let out = BuildLogCompressor.compress(fenced, Some(&store));
        assert_eq!(out.output, *fenced);
        assert!(out.operations.is_empty());
        assert!(out.stash_writes.is_empty());
    }

    // CRLF dotnet log must pass through untouched
    let crlf_dotnet = raw_dotnet.replace('\n', "\r\n");
    assert!(!BuildLogCompressor::detect(&crlf_dotnet));
    let store = InMemoryStore::new();
    let crlf_out = BuildLogCompressor.compress(&crlf_dotnet, Some(&store));
    assert_eq!(crlf_out.output, crlf_dotnet);
    assert!(crlf_out.operations.is_empty());
    assert!(crlf_out.stash_writes.is_empty());

    // Generic prose and untimed/headerless lists
    let prose_cases = [
        "  Passed review [1]\n  Passed QA [2]\n  Passed deploy [3]\n",
        "  Passed step one [12 ms]\n  Passed step two [15 ms]\n  Passed step three [18 ms]\n",
        "Test run for notes only\n  Passed item [12 ms]\n",
        "Starting test execution, please wait...\nJust a status note in documentation.\n",
        "  Skipped item one\n  Skipped item two\n  Skipped item three\n",
    ];
    for prose in prose_cases {
        assert!(
            !BuildLogCompressor::detect(prose),
            "unexpectedly detected prose:\n{prose}"
        );
    }
}

#[test]
fn markdown_fenced_cargo_pytest_and_jest_snippets_pass_through_unchanged() {
    let cargo_rows = (0..14)
        .map(|i| format!("test parser::case_{i:02} ... ok\n"))
        .collect::<String>();
    let fenced_cargo = format!(
        "# Guide\n```text\n$ cargo test\nrunning 14 tests\n{cargo_rows}test result: ok. 14 passed; 0 failed; finished in 0.2s\n```\n"
    );

    let pytest_rows = (0..14)
        .map(|i| format!("tests/test_api.py::test_case_{i:02} PASSED\n"))
        .collect::<String>();
    let fenced_pytest = format!(
        "# Guide\n```console\n==== test session starts ====\n{pytest_rows}14 passed in 0.40s\n```\n"
    );

    let jest_rows = (0..14)
        .map(|i| format!("PASS src/suite_{i:02}.test.ts\n"))
        .collect::<String>();
    let fenced_jest = format!(
        "# Guide\n~~~\n{jest_rows}Test Suites: 14 passed, 14 total\nTests:       14 passed, 14 total\n~~~\n"
    );

    let generic_rows = (0..14)
        .map(|i| format!("processing item {i:02} of 14 completed\n"))
        .collect::<String>();
    let fenced_generic = format!("```sh\n$ ./run.sh\n{generic_rows}exit code: 0\n```\n");

    for (name, sample) in [
        ("cargo", &fenced_cargo),
        ("pytest", &fenced_pytest),
        ("jest", &fenced_jest),
        ("generic", &fenced_generic),
    ] {
        assert!(
            !BuildLogCompressor::detect(sample),
            "fenced {name} should not detect"
        );
        let store = InMemoryStore::new();
        let outcome = BuildLogCompressor.compress(sample, Some(&store));
        assert_eq!(outcome.output, *sample, "fenced {name} must stay verbatim");
        assert!(outcome.operations.is_empty(), "fenced {name} ops");
        assert!(outcome.stash_writes.is_empty(), "fenced {name} stash");
    }

    // Even inside a real unfenced Cargo log, an embedded Markdown fence must not be reduced.
    let mixed = format!(
        "$ cargo test\nrunning 14 tests\n{cargo_rows}```text\n{cargo_rows}```\ntest result: ok. 14 passed; 0 failed; finished in 0.2s\n"
    );
    let store = InMemoryStore::new();
    let outcome = BuildLogCompressor.compress(&mixed, Some(&store));
    assert_eq!(outcome.metrics.omitted_blocks, 1);
    assert!(
        outcome
            .output
            .contains(&format!("```text\n{cargo_rows}```"))
    );
}

#[test]
fn passing_45_tests_round_trips_and_measures_savings_with_zero_lossless_edits() {
    let input = dotnet_passing_log(45);
    let store = InMemoryStore::new();

    // recovery: none -> zero lossless layout edits -> 0 savings, 0 Stash writes
    let none =
        BuildLogCompressor.compress_with_recovery(&input, Some(&store), &RecoveryMethod::None);
    assert_eq!(none.output, input);
    assert!(none.operations.is_empty());
    assert!(none.stash_writes.is_empty());
    assert_eq!(none.recoverability, crate::Recoverability::Lossless);
    assert_eq!(store.len(), 0);

    // With Shell recovery -> compacts 41 middle rows, preserves 2+2 edges and summary
    let outcome =
        BuildLogCompressor.compress_with_recovery(&input, Some(&store), &RecoveryMethod::Shell);
    assert_eq!(outcome.operations, [BuildLogOperation::Reduction]);
    assert_eq!(outcome.recoverability, crate::Recoverability::Retrievable);
    assert_eq!(outcome.metrics.omitted_blocks, 1);
    assert_eq!(outcome.metrics.omitted_lines, 41);
    assert_eq!(outcome.stash_writes.len(), 1);
    assert!(outcome.output.contains("41 passing test lines omitted."));
    assert!(
        outcome
            .output
            .contains("  Passed MyApp.Tests.MathTests.Adds_Numbers_00 [< 1 ms]")
    );
    assert!(
        outcome
            .output
            .contains("  Skipped MyApp.Tests.Integration.Pending_Case_44")
    );
    assert!(
        outcome
            .output
            .contains("Passed!  - Failed:     0, Passed:    36, Skipped:     9, Total:    45")
    );

    let before_tokens = estimate_tokens(&input);
    let after_tokens = estimate_tokens(&outcome.output);
    let savings_pct = (before_tokens - after_tokens) * 100 / before_tokens;
    assert!(
        savings_pct >= 70,
        "expected >=70% savings on 45-test passing dotnet fixture, got {savings_pct}% ({before_tokens} -> {after_tokens})"
    );

    let restored = restore_all_markers(&outcome.output, &store, &RecoveryMethod::Shell);
    assert_eq!(restored, input);
}

#[test]
fn mixed_40_tests_preserves_failure_detail_stdio_blank_lines_and_diagnostic_anchors() {
    let input = dotnet_mixed_failure_log();

    // Success mode: compacts both pre-failure run (14 -> 10 omitted) and post-non-stdio run (13 -> 9 omitted),
    // while holding FailureDetail and Stdio across blank lines and keeping spoofed `  Passed ` inside Stdio verbatim.
    let success_store = InMemoryStore::new();
    let success = BuildLogCompressor.compress_with_options(
        &input,
        Some(&success_store),
        &RecoveryMethod::Shell,
        BuildLogMode::Success,
    );
    assert_eq!(success.operations, [BuildLogOperation::Reduction]);
    assert_eq!(success.recoverability, crate::Recoverability::Retrievable);
    assert_eq!(success.metrics.omitted_blocks, 2);
    assert_eq!(success.metrics.omitted_lines, 19);
    assert_eq!(
        restore_all_markers(&success.output, &success_store, &RecoveryMethod::Shell),
        input
    );

    // DiagnosticFailure mode: protects passing tests containing Error / Fail / :line / --- FAIL: anchors!
    // Block 1 (14 lines) omits 10; Block 2 splits at lines 10-11 (anchor rows), leaving 9 lines (15..=23) which omits 5.
    let diag_store = InMemoryStore::new();
    let diag = BuildLogCompressor.compress_with_options(
        &input,
        Some(&diag_store),
        &RecoveryMethod::Shell,
        BuildLogMode::DiagnosticFailure,
    );
    assert_eq!(diag.operations, [BuildLogOperation::Reduction]);
    assert_eq!(diag.recoverability, crate::Recoverability::Retrievable);
    assert_eq!(diag.metrics.omitted_blocks, 2);
    assert_eq!(diag.metrics.omitted_lines, 15);
    assert_eq!(
        restore_all_markers(&diag.output, &diag_store, &RecoveryMethod::Shell),
        input
    );

    // Under Success mode, the middle anchor-bearing rows were omitted (not merely edge-kept);
    // under DiagnosticFailure mode, both anchor-bearing rows stay visible verbatim.
    assert!(!success.output.contains(
        "  Passed MyApp.Tests.ErrorSuite.Returns_Error_At(loc: \"src/Api.cs:88\") [5 ms]"
    ));
    assert!(!success.output.contains(
        "  Passed MyApp.Tests.FailSuite.Handles_Fail_Marker(tag: \"--- FAIL: FakeCase\") [6 ms]"
    ));

    for (label, output) in [
        ("Success", &success.output),
        ("DiagnosticFailure", &diag.output),
    ] {
        for required in [
            "  Failed MyApp.Tests.AuthSuite.Rejects_Expired_Token [18 ms]",
            "  Error Message:\n   Assert.Equal() Failure: Values differ\n\nExpected: 401\nActual:   200\n",
            "at MyApp.Tests.AuthSuite.Rejects_Expired_Token() in /repo/tests/AuthSuite.cs:line 42",
            "  Failed MyApp.Tests.DbSuite.Handles_Connection_Drop [27 ms]",
            "System.InvalidOperationException : Connection pool exhausted",
            "  Standard Error Messages:\n   [err] socket reset during query\n\n  Passed MyApp.Tests.Spoofed.Stdio_Line_Must_Stay [1 ms]\n   [err] retry budget exhausted\n",
            "  Passed MyApp.Tests.TailSuite.After_Stdio_28 [2 ms]",
            "Failed!  - Failed:     2, Passed:    38, Skipped:     0, Total:    40",
        ] {
            assert!(
                output.contains(required),
                "{label}: missing required content `{required}`"
            );
        }
    }

    // Under DiagnosticFailure, the two anchor-bearing passing rows must stay visible verbatim.
    assert!(diag.output.contains(
        "  Passed MyApp.Tests.ErrorSuite.Returns_Error_At(loc: \"src/Api.cs:88\") [5 ms]"
    ));
    assert!(diag.output.contains(
        "  Passed MyApp.Tests.FailSuite.Handles_Fail_Marker(tag: \"--- FAIL: FakeCase\") [6 ms]"
    ));

    // A new `Test run for ` assembly header resets Stdio/Summary back to Normal.
    let multi_assembly = format!("{input}{}", dotnet_passing_log(12));
    let multi_store = InMemoryStore::new();
    let multi = BuildLogCompressor.compress_with_options(
        &multi_assembly,
        Some(&multi_store),
        &RecoveryMethod::Shell,
        BuildLogMode::DiagnosticFailure,
    );
    assert_eq!(multi.metrics.omitted_blocks, 3);
    assert_eq!(
        restore_all_markers(&multi.output, &multi_store, &RecoveryMethod::Shell),
        multi_assembly
    );
}

#[test]
fn ansi_sgr_cleanup_and_second_pass_idempotency() {
    let raw = dotnet_passing_log(20);
    let colored = raw
        .replace("  Passed ", "\x1b[32m  Passed \x1b[0m")
        .replace("Passed!", "\x1b[1;32mPassed!\x1b[0m");
    let store = InMemoryStore::new();
    let pass1 = BuildLogCompressor.compress(&colored, Some(&store));
    assert_eq!(
        pass1.operations,
        [
            BuildLogOperation::TerminalCleanup,
            BuildLogOperation::Reduction
        ]
    );
    assert!(!pass1.output.contains('\x1b'));
    assert_eq!(
        restore_all_markers(&pass1.output, &store, &RecoveryMethod::Shell),
        raw
    );

    let pass2_store = InMemoryStore::new();
    let pass2 = BuildLogCompressor.compress(&pass1.output, Some(&pass2_store));
    assert_eq!(pass2.output, pass1.output);
    assert!(pass2.operations.is_empty());
    assert!(pass2.stash_writes.is_empty());
    assert_eq!(pass2.metrics.omitted_blocks, 0);
}

#[test]
fn caps_at_24_blocks_per_pass_and_stabilizes_by_pass_3() {
    let mut input = String::new();
    for asm in 0..28 {
        input.push_str(&format!(
            "Test run for /repo/Proj{asm:02}.Tests/bin/Debug/net8.0/Proj{asm:02}.Tests.dll (.NETCoreApp,Version=v8.0)\n\
             VSTest version 17.10.0 (x64)\n\
             Starting test execution, please wait...\n"
        ));
        for case in 0..11 {
            input.push_str(&format!(
                "  Passed Proj{asm:02}.Tests.Suite.Case_{case:02}_LongDescriptiveIdentifier [12 ms]\n"
            ));
        }
        input.push_str(&format!(
            "Passed!  - Failed:     0, Passed:    11, Skipped:     0, Total:    11, Duration: 132 ms - Proj{asm:02}.Tests.dll (net8.0)\n"
        ));
    }

    let store = InMemoryStore::new();
    let pass1 = BuildLogCompressor.compress(&input, Some(&store));
    assert_eq!(pass1.metrics.omitted_blocks, 24);
    assert_eq!(pass1.metrics.omitted_lines, 24 * 7);

    let pass2 = BuildLogCompressor.compress(&pass1.output, Some(&store));
    assert_eq!(pass2.metrics.omitted_blocks, 4);
    assert_eq!(pass2.metrics.omitted_lines, 4 * 7);

    let pass3 = BuildLogCompressor.compress(&pass2.output, Some(&store));
    assert_eq!(pass3.output, pass2.output);
    assert!(pass3.operations.is_empty());
    assert!(pass3.stash_writes.is_empty());
    assert_eq!(pass3.metrics.omitted_blocks, 0);

    // Substituting all 28 stashed blocks recovers exact original byte-for-byte.
    let restored = restore_all_markers(&pass2.output, &store, &RecoveryMethod::Shell);
    assert_eq!(restored, input);
}

#[test]
fn stash_failure_rolls_back_and_oversized_line_stays_isolated() {
    let input = dotnet_passing_log(20);
    let failed = BuildLogCompressor.compress(&input, Some(&AlwaysFail));
    assert_eq!(failed.output, input);
    assert!(failed.operations.is_empty());
    assert_eq!(failed.recoverability, crate::Recoverability::Lossless);
    assert_eq!(failed.metrics.stash_errors, 1);

    let two_block = format!("{}{}", dotnet_passing_log(12), dotnet_passing_log(12));
    let mid_fail = FailAfterFirst {
        inner: InMemoryStore::new(),
        calls: AtomicUsize::new(0),
    };
    let rolled = BuildLogCompressor.compress(&two_block, Some(&mid_fail));
    assert_eq!(rolled.output, two_block);
    assert!(rolled.operations.is_empty());
    assert_eq!(rolled.recoverability, crate::Recoverability::Lossless);
    assert_eq!(rolled.metrics.stash_errors, 1);
    assert_eq!(rolled.stash_writes.len(), 1);

    // Oversized line (> MAX_LINE_BYTES) is isolated locally without aborting surrounding runs.
    let oversized_row = format!(
        "  Passed MyApp.Tests.HugeParam.Case(\"{}\") [2 ms]\n",
        "x".repeat(4200)
    );
    let with_oversized_in_normal = format!(
        "Test run for /repo/MyApp.Tests.dll (.NETCoreApp,Version=v8.0)\n\
         VSTest version 17.10.0 (x64)\n\
         Starting test execution, please wait...\n\
         {}{oversized_row}{}Passed!  - Failed:     0, Passed:    25, Skipped:     0, Total:    25, Duration: 90 ms - MyApp.Tests.dll (net8.0)\n",
        (0..12)
            .map(|i| format!("  Passed MyApp.Tests.BeforeHuge.Case_{i:02} [3 ms]\n"))
            .collect::<String>(),
        (0..12)
            .map(|i| format!("  Passed MyApp.Tests.AfterHuge.Case_{i:02} [3 ms]\n"))
            .collect::<String>(),
    );
    let store = InMemoryStore::new();
    let out = BuildLogCompressor.compress(&with_oversized_in_normal, Some(&store));
    assert_eq!(out.metrics.omitted_blocks, 2);
    assert!(out.output.contains(&oversized_row));
    assert_eq!(
        restore_all_markers(&out.output, &store, &RecoveryMethod::Shell),
        with_oversized_in_normal
    );
}

#[test]
fn summary_test_run_failed_never_escapes_back_to_compacting_passed_rows() {
    let mut input = String::from(concat!(
        "Test run for /repo/MyApp.Tests/bin/Debug/net8.0/MyApp.Tests.dll (.NETCoreApp,Version=v8.0)\n",
        "VSTest version 17.10.0 (x64)\n",
        "\n",
        "Starting test execution, please wait...\n",
        "A total of 1 test files matched the specified pattern.\n",
        "  Failed MyApp.Tests.RunnerSuite.Captures_Subprocess_Output [15 ms]\n",
        "  Standard Output Messages:\n",
        "Total tests: 12\n",
        "Test Run Failed.\n",
    ));
    for idx in 1..=12 {
        input.push_str(&format!("  Passed Sub.Case_{idx:02} [1 ms]\n"));
    }
    input.push_str(
        "Failed!  - Failed:     1, Passed:     0, Skipped:     0, Total:     1, Duration: 15 ms - MyApp.Tests.dll (net8.0)\n",
    );

    for mode in [BuildLogMode::Success, BuildLogMode::DiagnosticFailure] {
        let store = InMemoryStore::new();
        let out = BuildLogCompressor.compress_with_options(
            &input,
            Some(&store),
            &RecoveryMethod::Shell,
            mode,
        );
        assert_eq!(
            out.output, input,
            "{mode:?}: stdio block must stay verbatim"
        );
        assert!(
            out.operations.is_empty(),
            "{mode:?}: expected no operations"
        );
        assert_eq!(out.metrics.omitted_blocks, 0, "{mode:?}: expected 0 blocks");
        assert_eq!(out.metrics.omitted_lines, 0, "{mode:?}: expected 0 lines");
        assert!(
            out.stash_writes.is_empty(),
            "{mode:?}: expected 0 stash writes"
        );
    }
}
