# Copyright 2026 Alibaba Cloud
# Licensed under the Apache License, Version 2.0.

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "assets" / "scripts"
EPOCH_UTC = datetime(1970, 1, 1, tzinfo=UTC)


def _load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"l4_parsing_{name}", SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _utc_ns(iso_dt: datetime) -> int:
    delta = iso_dt.astimezone(UTC) - EPOCH_UTC
    return (delta.days * 86_400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1_000


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _seed_scored_cell(
    root: Path,
    host_dir: str,
    repeat: int,
    arm: str,
    selected: list[str],
    eval_payload: object,
    run_id: str = "run-1",
    eval_dir_name: str | None = None,
) -> Path:
    run_dir = root / host_dir / "out" / f"repeat-{repeat}" / f"arm-{arm}" / "run"
    preds = run_dir / "preds.json"
    _write_json(preds, {iid: {"instance_id": iid} for iid in selected})
    _write_json(run_dir / "run_metadata.json", {"instance_ids": selected})
    digest = hashlib.sha256(preds.read_bytes()).hexdigest()
    eval_cell = root / host_dir / "eval" / (eval_dir_name or f"repeat-{repeat}-arm-{arm}")
    _write_json(eval_cell / "evaluate" / f"model.{run_id}.json", eval_payload)
    (eval_cell / ".eval-complete").write_text(f"{digest} {run_id}\n", encoding="utf-8")
    return eval_cell


def test_recovery_events_cross_timezone_legacy_schema(tmp_path: Path) -> None:
    capture = _load_script("extract_tool_results")
    db = tmp_path / "stats.sqlite"
    since_ns = _utc_ns(datetime(2026, 12, 4, 0, 0, 0, 500_000, tzinfo=UTC))
    with contextlib.closing(sqlite3.connect(db)) as conn:
        with conn:
            conn.execute(
                "CREATE TABLE retrieve_events "
                "(hash TEXT, outcome TEXT, tool_use_id TEXT, session_id TEXT, timestamp TEXT)"
            )
            conn.executemany(
                "INSERT INTO retrieve_events VALUES (?, ?, ?, ?, ?)",
                [
                    ("k-z-early", "hit", "c1", "case", "2026-12-04T00:00:00Z"),
                    ("k-plus8-early", "hit", "c2", "case", "2026-12-04T08:00:00+08:00"),
                    ("k-minus5-exact", "hit", "c3", "case", "2026-12-03T19:00:00.500000-05:00"),
                    ("k-plus8-after", "miss", "c4", "case", "2026-12-04T08:00:01+08:00"),
                    ("k-nanos-after", "hit", "c5", "case", "2026-12-04T00:00:00.500000001Z"),
                    ("k-date-z-bad", "hit", "c9", "case", "2026-12-05Z"),
                    ("k-invalid", "hit", "c6", "case", "not-a-timestamp"),
                    ("k-null", "hit", "c7", "case", None),
                    ("k-other", "hit", "c8", "other", "2026-12-04T00:00:05Z"),
                ],
            )
        events = capture.recovery_events(conn, since_ns, "case")

    assert events == [
        {"key": "k-minus5-exact", "outcome": "hit", "call_id": "c3"},
        {"key": "k-plus8-after", "outcome": "miss", "call_id": "c4"},
        {"key": "k-nanos-after", "outcome": "hit", "call_id": "c5"},
    ]


def test_recovery_events_prefers_timestamp_ns_and_falls_back_to_iso(tmp_path: Path) -> None:
    capture = _load_script("extract_tool_results")
    db = tmp_path / "stats.sqlite"
    since_ns = _utc_ns(datetime(2026, 12, 4, 0, 0, 0, 500_000, tzinfo=UTC)) + 100
    with contextlib.closing(sqlite3.connect(db)) as conn:
        with conn:
            conn.execute(
                "CREATE TABLE retrieve_events "
                "(hash TEXT, outcome TEXT, tool_use_id TEXT, "
                "session_id TEXT, timestamp TEXT, timestamp_ns INTEGER)"
            )
            conn.executemany(
                "INSERT INTO retrieve_events VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        "k-ns-before", "hit", "c1", "case",
                        "2026-12-04T08:00:00.500000099+08:00", since_ns - 1,
                    ),
                    (
                        "k-ns-exact", "hit", "c2", "case",
                        "2026-12-03T19:00:00.500000100-05:00", since_ns,
                    ),
                    ("k-null-ns-after", "miss", "c3", "case", "2026-12-03T19:00:01-05:00", None),
                    ("k-null-ns-early-z", "hit", "c4", "case", "2026-12-04T00:00:00Z", None),
                    ("k-null-ns-bad", "hit", "c5", "case", "not-a-timestamp", None),
                ],
            )
        events = capture.recovery_events(conn, since_ns, "case")

    assert events == [
        {"key": "k-ns-exact", "outcome": "hit", "call_id": "c2"},
        {"key": "k-null-ns-after", "outcome": "miss", "call_id": "c3"},
    ]


def test_extract_tool_results_ns_since_and_quoted_table_name(tmp_path: Path) -> None:
    capture = _load_script("extract_tool_results")
    since_str = "2026-12-04T00:00:00.500000100Z"
    since_ns = _utc_ns(datetime(2026, 12, 4, 0, 0, 0, 500_000, tzinfo=UTC)) + 100

    profile_db = tmp_path / "profile.sqlite"
    with contextlib.closing(sqlite3.connect(profile_db)) as conn, conn:
        conn.execute('CREATE TABLE "weird""table" (body TEXT)')
        conn.execute(
            'INSERT INTO "weird""table" VALUES (?)',
            (json.dumps({"tool_call_id": "call_quoted_1"}),),
        )
    assert any("call_quoted_1" in text for text in capture.strings_in(profile_db))

    stats_db = tmp_path / "stats.sqlite"
    with contextlib.closing(sqlite3.connect(stats_db)) as conn, conn:
        conn.execute(
            "CREATE TABLE stats (id INTEGER PRIMARY KEY, session_id TEXT, "
            "tool_use_id TEXT, operation TEXT, before_text TEXT, after_text TEXT, "
            "content_type TEXT, recoverability TEXT, applied_operations TEXT, "
            "before_tokens INTEGER, after_tokens INTEGER, timestamp_ns INTEGER)"
        )
        conn.executemany(
            "INSERT INTO stats VALUES (?, ?, ?, 'compress-response', ?, ?, "
            "'text', 'retrievable', '[]', 100, 20, ?)",
            [
                (1, "django__django-12345", "call_early", "A" * 240, "B" * 40, since_ns - 50),
                (2, "django__django-12345", "call_exact", "C" * 240, "D" * 40, since_ns),
            ],
        )

    out_path = tmp_path / "out.json"
    cmd = [
        sys.executable,
        str(SCRIPTS / "extract_tool_results.py"),
        "--arm",
        "b",
        "--stats-db",
        str(stats_db),
    ]
    res = subprocess.run(
        [*cmd, "--since", since_str, "--output", str(out_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert [row["call_id"] for row in data["rows"]] == ["call_exact"]

    bad = subprocess.run(
        [*cmd, "--since", "not-a-timestamp", "--output", str(tmp_path / "bad.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == 2
    assert "Traceback" not in bad.stderr
    assert capture._parse_iso_ns(since_str) == since_ns
    assert capture._parse_iso_ns("2026-12-04Z") is None
    assert capture._parse_iso_ns("2026-12-04T08:00:00+0800") == _utc_ns(
        datetime(2026, 12, 4, 0, 0, 0, tzinfo=UTC)
    )


def test_report_date_orders_utc_instants_across_timezones(tmp_path: Path) -> None:
    analysis = _load_script("analyze_runs")
    cases = (
        ("c1", (("a", "2026-12-04T01:00:00+08:00"), ("b", "2026-12-03T23:30:00Z")), "2026-12-03"),
        ("c2", (("a", "2026-12-03T23:00:00Z"), ("b", "2026-12-03T19:30:00-05:00")), "2026-12-04"),
    )
    for label, entries, expected in cases:
        root = tmp_path / label
        for arm, ended in entries:
            _write_json(
                root / "host1" / "out" / "repeat-1" / f"arm-{arm}" / "run" / "run_metadata.json",
                {"ended_at": ended},
            )
        bad_utf8 = root / "host1" / "out" / "repeat-1" / "arm-c" / "run" / "run_metadata.json"
        bad_utf8.parent.mkdir(parents=True, exist_ok=True)
        bad_utf8.write_bytes(b"\xff\xfe{bad")
        assert analysis.report_date(str(root), {"host1": "host1"}) == expected
    assert analysis._parse_utc("2026-12-04Z") is None


def test_run_integrity_naive_and_z_independent_of_local_tz_and_skips_incomplete(
    tmp_path: Path,
) -> None:
    repeat = tmp_path / "host1" / "out" / "repeat-1"
    _write_json(
        repeat / "arm-a" / "run" / "run_metadata.json",
        {"started_at": "2026-12-04T00:00:00", "ended_at": "2026-12-04T01:00:00Z"},
    )
    _write_json(
        repeat / "arm-b" / "run" / "run_metadata.json",
        {"started_at": "2026-12-04T01:05:00Z", "ended_at": "2026-12-04T02:05:00"},
    )
    _write_json(
        repeat / "arm-c" / "run" / "run_metadata.json",
        {"started_at": "2026-12-04T02:10:00Z"},
    )
    bad_meta = repeat / "arm-d" / "run" / "run_metadata.json"
    bad_meta.parent.mkdir(parents=True, exist_ok=True)
    bad_meta.write_text("{truncated", encoding="utf-8")
    bad_utf8 = repeat / "arm-e" / "run" / "run_metadata.json"
    bad_utf8.parent.mkdir(parents=True, exist_ok=True)
    bad_utf8.write_bytes(b"\xff\xfe{bad")

    probe = (
        "import importlib.util, json, sys\n"
        "spec = importlib.util.spec_from_file_location('ar', sys.argv[1])\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "mod.ARMS = ['a', 'b', 'c', 'd', 'e']\n"
        "print(json.dumps(mod.run_integrity(sys.argv[2], {'host1': 'host1'})))\n"
    )
    res = subprocess.run(
        [sys.executable, "-c", probe, str(SCRIPTS / "analyze_runs.py"), str(tmp_path)],
        env={**os.environ, "TZ": "Asia/Shanghai"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    integrity = json.loads(res.stdout)["by_host"]["host1"]
    assert integrity["arm_order"] == ["a", "b"]
    assert integrity["arms"]["a"]["duration_minutes"] == 60.0
    assert integrity["arms"]["b"]["duration_minutes"] == 60.0
    assert integrity["inter_arm_gap_seconds"] == [300]
    assert integrity["contiguous"] is True


def test_gates_handles_malformed_json_and_multi_alias_hosts(tmp_path: Path) -> None:
    analysis = _load_script("analyze_runs")
    h1 = tmp_path / "host1" / "out" / "repeat-1"
    _write_json(
        h1 / "model-created.before.json", {"data": [{"id": "qwen-a", "created": 1700000000}]}
    )
    (h1 / "model-created.after.json").write_text("{truncated", encoding="utf-8")

    h2 = tmp_path / "host2" / "out" / "repeat-1"
    multi = {
        "data": [{"id": "qwen-a", "created": 1700000000}, {"id": "qwen-b", "created": 1700000099}]
    }
    _write_json(h2 / "model-created.before.json", multi)
    _write_json(h2 / "model-created.after.json", multi)

    h3 = tmp_path / "host3" / "out" / "repeat-1"
    _write_json(h3 / "model-created.before.json", ["not-a-dict"])
    _write_json(h3 / "model-created.after.json", {"data": "not-a-list"})

    h4 = tmp_path / "host4" / "out" / "repeat-1"
    h4.mkdir(parents=True)
    (h4 / "model-created.before.json").write_bytes(b"\xff\xfe{bad")

    result = analysis.gates(
        str(tmp_path),
        {"host1": "host1", "host2": "host2", "host3": "host3", "host4": "host4"},
        {
            "host1": ["qwen-a"],
            "host2": ["qwen-a", "qwen-b"],
            "host3": ["qwen-a"],
            "host4": ["qwen-a"],
        },
    )
    assert result["host1"]["model_created_before"] == 1700000000
    assert result["host1"]["model_created_after"] is None
    assert result["host1"]["model_created_stable"] is None
    assert result["host2"]["model_alias"] == ["qwen-a", "qwen-b"]
    assert result["host2"]["model_created_before"] is None
    assert result["host2"]["model_created_after"] is None
    assert result["host2"]["model_created_stable"] is None
    assert result["host3"]["model_created_before"] is None
    assert result["host3"]["model_created_after"] is None
    assert result["host3"]["model_created_stable"] is None
    assert result["host4"]["model_created_before"] is None
    assert result["host4"]["model_created_stable"] is None


def test_proxy_skips_non_dict_json_lines(tmp_path: Path) -> None:
    analysis = _load_script("analyze_runs")
    analysis.ARMS = ["a", "c"]
    log = tmp_path / "host1" / "logs" / "proxy_c.repeat1.requests.jsonl"
    log.parent.mkdir(parents=True)
    row1 = {"input_tokens_original": 1000, "input_tokens_optimized": 600, "tokens_saved": 400}
    row2 = {"input_tokens_original": 1000, "input_tokens_optimized": 1000, "tokens_saved": 0}
    log.write_text(
        "\n".join([json.dumps(row1), "null", "[1, 2, 3]", '"plain"', "{bad", json.dumps(row2)])
        + "\n",
        encoding="utf-8",
    )

    result = analysis.proxy(str(tmp_path), {"host1": "host1"})
    assert result["c"]["requests"] == 2
    assert result["c"]["orig_input_tokens"] == 2000
    assert result["c"]["optimized_input_tokens"] == 1600
    assert result["c"]["tokens_saved"] == 400
    assert result["c"]["requests_active_pct"] == 50.0


def test_guard_clean_parses_tab_delimited_arms(tmp_path: Path) -> None:
    analysis = _load_script("analyze_runs")
    analysis.ARMS = ["a", "b"]
    summary = tmp_path / "host1" / "out" / "repeat-1" / "sweep-summary.txt"
    summary.parent.mkdir(parents=True)
    summary.write_text(
        "[sweep] sweep repeat=1 arms=a,b\tinstances=1\n"
        "[sweep] all arms produced evidence-backed results\n",
        encoding="utf-8",
    )
    assert analysis.guard_clean(str(tmp_path), {"host1": "host1"}, 1) == {"host1": {"a": 1, "b": 1}}


def test_reproducibility_eol_arms_and_returncode_flip(tmp_path: Path) -> None:
    repro = _load_script("analyze_reproducibility")
    runs = tmp_path / "runs"
    for repeat, rc in ((1, 0), (2, 1)):
        rep_dir = runs / "host1" / "out" / f"repeat-{repeat}"
        rep_dir.mkdir(parents=True)
        (rep_dir / "sweep-summary.txt").write_text(
            f"[sweep] sweep repeat={repeat} arms=a,b\n"
            "[sweep] all arms produced evidence-backed results\n",
            encoding="utf-8",
        )
        arm_dir = rep_dir / "arm-b"
        _write_json(
            arm_dir / "report.json", {"instances": {"case": {"prompt_tokens": 100, "requests": 2}}}
        )
        _write_json(
            arm_dir / "run" / "results" / "case.json",
            {
                "instance_id": "case",
                "success": True,
                "patch_produced": True,
                "openclaw_returncode": rc,
                "duration_seconds": 12.0,
            },
        )

    c1 = repro.read_cell(str(runs), "host1", 1, "b")
    c2 = repro.read_cell(str(runs), "host1", 2, "b")
    assert c1 is not None and c1["case"]["ok"] is True
    assert c2 is not None and c2["case"]["ok"] is False

    out_path = tmp_path / "repro.json"
    cmd = [
        sys.executable, str(SCRIPTS / "analyze_reproducibility.py"),
        "--runs", str(runs), "--repeats", "1,2", "--out", str(out_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    doc = json.loads(out_path.read_text(encoding="utf-8"))
    assert doc["repeats_present_by_arm_host"]["b"] == {"host1": [1, 2]}
    assert doc["by_arm"]["b"]["verdict_flips"] == 1


def test_reproducibility_corrupt_report_recorded_in_excluded_cells(tmp_path: Path) -> None:
    repro = _load_script("analyze_reproducibility")
    runs = tmp_path / "runs"
    for repeat in (1, 2, 3, 4, 5):
        rep_dir = runs / "host1" / "out" / f"repeat-{repeat}"
        rep_dir.mkdir(parents=True)
        (rep_dir / "sweep-summary.txt").write_text(
            f"[sweep] sweep repeat={repeat} arms=a\n"
            "[sweep] all arms produced evidence-backed results\n",
            encoding="utf-8",
        )
        arm_dir = rep_dir / "arm-a"
        (arm_dir / "run" / "results").mkdir(parents=True)
        if repeat == 3:
            (arm_dir / "report.json").write_text("{truncated", encoding="utf-8")
            continue
        if repeat == 4:
            (arm_dir / "report.json").write_bytes(b"\xff\xfe{bad")
            continue
        _write_json(
            arm_dir / "report.json", {"instances": {"case": {"prompt_tokens": 100, "requests": 1}}}
        )
        good_res = {
            "instance_id": "case", "success": True, "patch_produced": True, "openclaw_returncode": 0
        }
        payload: object = "not-a-dict" if repeat == 5 else good_res
        _write_json(arm_dir / "run" / "results" / "case.json", payload)

    assert repro.read_cell(str(runs), "host1", 3, "a") is None
    assert repro.read_cell(str(runs), "host1", 4, "a") is None
    assert repro.read_cell(str(runs), "host1", 5, "a") is None

    out_path = tmp_path / "repro.json"
    cmd = [
        sys.executable, str(SCRIPTS / "analyze_reproducibility.py"),
        "--runs", str(runs), "--repeats", "1,2,3,4,5", "--out", str(out_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    doc = json.loads(out_path.read_text(encoding="utf-8"))
    assert doc["repeats_present_by_arm_host"]["a"] == {"host1": [1, 2]}
    assert {(c["host"], c["arm"], c["repeat"]) for c in doc["excluded_cells"]} == {
        ("host1", "a", 3),
        ("host1", "a", 4),
        ("host1", "a", 5),
    }


def test_solve_rate_logs_ancestor_scores_while_nested_logs_excluded(tmp_path: Path) -> None:
    solve = _load_script("analyze_solve_rate")
    evals_root = tmp_path / "logs" / "campaign"
    eval_cell = _seed_scored_cell(
        evals_root,
        "host1",
        1,
        "a",
        ["case-1"],
        {"submitted_instances": 1, "completed_instances": 1, "resolved_ids": ["case-1"]},
    )
    nested_cell = eval_cell / "evaluate" / "logs" / "repeat-1-arm-a"
    _write_json(
        nested_cell / "evaluate" / "decoy.run-1.json",
        {"submitted_instances": 1, "resolved_ids": ["case-1"]},
    )
    (nested_cell / ".eval-complete").write_text("invalid-marker\n", encoding="utf-8")

    reports = solve.load_reports(str(evals_root), str(evals_root))
    assert len(reports) == 1
    assert reports[0]["host"] == "host1"
    assert reports[0]["resolved"] == ["case-1"]


def test_solve_rate_host10_under_host9_parent_and_ignores_suffixed_repeat_dir(
    tmp_path: Path,
) -> None:
    solve = _load_script("analyze_solve_rate")
    evals_root = tmp_path / "host9" / "campaign"
    valid = {"submitted_instances": 1, "completed_instances": 1, "resolved_ids": ["case-1"]}
    _seed_scored_cell(evals_root, "host10-10.0.0.10", 1, "a", ["case-1"], valid)
    _seed_scored_cell(
        evals_root,
        "host10-10.0.0.10",
        1,
        "a",
        ["case-1"],
        valid,
        eval_dir_name="repeat-1-arm-a-old",
    )
    _seed_scored_cell(
        evals_root, "host10-10.0.0.10", 1, "b", ["case-2"], "not-a-dict", run_id="run-2"
    )
    _seed_scored_cell(
        evals_root,
        "worker-alpha",
        1,
        "a",
        ["case-3"],
        {"submitted_instances": 1, "completed_instances": 1, "resolved_ids": ["case-3"]},
        run_id="run-3",
    )
    bad_utf8_cell = _seed_scored_cell(
        evals_root, "host10-10.0.0.10", 1, "c", ["case-4"], valid, run_id="run-4"
    )
    (bad_utf8_cell / "evaluate" / "model.run-4.json").write_bytes(b"\xff\xfe{bad")

    reports = solve.load_reports(str(evals_root), str(evals_root))
    assert {(r["host"], r["arm"]) for r in reports} == {("host10", "a"), ("worker-alpha", "a")}

    # Per-host --evals <root>/host10-10.0.0.10/eval resolves host10 cleanly.
    per_host = solve.load_reports(str(evals_root / "host10-10.0.0.10" / "eval"))
    assert [(r["host"], r["arm"]) for r in per_host] == [("host10", "a")]

    # Legacy <evals>/worker-alpha/repeat-1-arm-a (without eval/ or --runs) resolves worker-alpha.
    legacy_root = tmp_path / "host9" / "legacy"
    _write_json(
        legacy_root / "worker-alpha" / "repeat-1-arm-a" / "evaluate" / "model.run-1.json",
        {"submitted_instances": 1, "completed_instances": 1, "resolved_ids": ["case-5"]},
    )
    legacy_reports = solve.load_reports(str(legacy_root), allow_legacy=True)
    assert [(r["host"], r["arm"]) for r in legacy_reports] == [("worker-alpha", "a")]


@pytest.mark.parametrize(
    "bad_submitted",
    [None, 1, True, -1],
    ids=["missing", "less-than-resolved", "bool", "negative"],
)
def test_solve_rate_rejects_invalid_submitted_per_cell_before_pooling(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_submitted: object,
) -> None:
    solve = _load_script("analyze_solve_rate")
    _seed_scored_cell(
        tmp_path,
        "host1",
        1,
        "a",
        ["h1-1", "h1-2", "h1-3", "h1-4", "h1-5"],
        {"submitted_instances": 5, "completed_instances": 5, "resolved_ids": ["h1-1"]},
    )
    host2_payload: dict[str, object] = {"completed_instances": 2, "resolved_ids": ["h2-1", "h2-2"]}
    if bad_submitted is not None:
        host2_payload["submitted_instances"] = bad_submitted
    _seed_scored_cell(tmp_path, "host2", 1, "a", ["h2-1", "h2-2"], host2_payload)

    out_path = tmp_path / "solve_rate.json"
    argv = [
        "analyze_solve_rate.py", "--evals", str(tmp_path),
        "--runs", str(tmp_path), "--out", str(out_path),
    ]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit, match="host2"):
        solve.main()
    assert not out_path.exists()
