"""Offline regression tests for resource gate validation and artifact resilience."""

from __future__ import annotations

import csv
import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

SINGLE_RUN = Path(__file__).parents[1] / "single_run"
for _p in (SINGLE_RUN, Path(__file__).parent):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import check_resource_limits  # noqa: E402
import resource_report  # noqa: E402
import resource_run  # noqa: E402
from test_resource_report import artifacts, row  # noqa: E402

HUGE_INT = 10**1000
_PROM_OK = (
    "agentsight_ring_buffer_dropped_total 0\nagentsight_channel_dropped_total 0\n"
    'agentsight_ffi_dropped_total{reason="count"} 0\n'
)


def _load_summary(root: Path) -> dict[str, Any]:
    def _reject(token: str) -> Any:
        raise ValueError(f"non-standard JSON constant: {token}")

    return json.loads((root / "resource-summary.json").read_text("utf-8"), parse_constant=_reject)


def _write_run(output: Path, label: str = "run", *, ffi: bool = False) -> Path:
    directory = artifacts(output, label, 20.0, 200.0)
    if not ffi:
        return directory
    worker = {**json.loads((directory / "worker-result.json").read_text("utf-8")), "trace_returncode": 0}
    for name, data in (
        ("worker-result.json", json.dumps(worker)), ("clients-ready.json", '{"request_ids": ["preflight-0"]}'),
        ("ffi-consumer.json", '{"completed": true, "llm_events": 2}'), ("internal-metrics.prom", _PROM_OK),
    ):
        (directory / name).write_text(data, encoding="utf-8")
    return directory


def _valid_gate_summary() -> dict[str, Any]:
    return {
        "valid": True, "rss_unit": "MiB", "cpu_unit": "% of one logical CPU (100% = one logical CPU)",
        "settings": dict(check_resource_limits.EXPECTED_SETTINGS),
        "runs": {"run": {"valid": True, "measurement_window": {"start": 10, "end": 310}, "rss_average_mib": 265, "rss_peak_mib": 300, "cpu_average_pct": 25}},
    }


def _dummy_args(config_path: Path, output_dir: Path) -> SimpleNamespace:
    return SimpleNamespace(
        worker=None, no_sudo=True, config=config_path, output_dir=output_dir, ffi=False, ffi_api="typed",
        ab=False, baseline=None, baseline_bin=None, baseline_lib=None, candidate="working-tree",
        candidate_bin=None, candidate_lib=None, connection_capacity=32, ring_buffer_mb=None,
        cpu_budget_percent=None, agents=2, tokens_per_second=100.0, duration=2.0, tokens_per_response=100,
        payload_kb=4, startup_delay=0.0, rate_tolerance=0.1, port=0, validation_wait_seconds=1.0,
        ready_timeout=1.0, max_results_gb=30, min_free_disk_gb=5, min_available_memory_mb=2048,
        max_agentsight_rss_mb=1536,
    )


def _patch_linux_env(monkeypatch: pytest.MonkeyPatch, args: SimpleNamespace) -> None:
    for obj, attr, val in (
        (resource_run, "arguments", lambda _c: args), (resource_run.sys, "platform", "linux"),
        (resource_run.shutil, "which", lambda _t: "/usr/bin/true"), (resource_run.signal, "signal", lambda _s, _h: None),
    ):
        monkeypatch.setattr(obj, attr, val)


@pytest.mark.parametrize(("ffi", "field"), [(False, "returncode"), (True, "trace_returncode")])
@pytest.mark.parametrize("bad_code", [False, True, 0.0, "0", None, 1, [], {}])
def test_summarize_rejects_boolean_and_non_int_exit_codes(tmp_path: Path, ffi: bool, field: str, bad_code: Any) -> None:
    directory = _write_run(tmp_path, "run", ffi=ffi)
    worker_path = directory / "worker-result.json"
    worker_path.write_text(json.dumps({**json.loads(worker_path.read_text("utf-8")), field: bad_code}), "utf-8")
    measured = resource_report.summarize(directory, {"mode": "ffi"} if ffi else {})
    assert not measured["valid"]
    if ffi:
        assert measured["ffi_error"] == "FFI consumer did not finish successfully"
    else:
        assert not resource_report.report(tmp_path, {"run": {}})
        summary = _load_summary(tmp_path)
        assert not summary["valid"] and not summary["runs"]["run"]["valid"]


def test_summarize_accepts_exact_zero_exit_codes_for_cli_and_ffi(tmp_path: Path) -> None:
    cli = resource_report.summarize(_write_run(tmp_path / "cli", "run", ffi=False), {})
    ffi = resource_report.summarize(_write_run(tmp_path / "ffi", "run", ffi=True), {"mode": "ffi"})
    assert cli["valid"] and cli["resource_error"] is None
    assert ffi["valid"] and ffi["ffi_error"] is None


@pytest.mark.parametrize(("reason", "observed", "limit", "expected"), [
    ("agentsight_rss", True, 1536, "agentsight_rss"), ("agentsight_rss", 1600, False, "agentsight_rss"),
    ("available_memory", False, True, "available_memory"), ("agentsight_rss", HUGE_INT, 1536, "agentsight_rss"),
    ("free_disk", 1024**3, HUGE_INT, "free_disk"), ("results_budget", -HUGE_INT, 1024**3, "results_budget"),
    ("agentsight_rss", float("nan"), 1536, "agentsight_rss"), ("agentsight_rss", float("inf"), 1536, "agentsight_rss"),
    ("agentsight_rss", 1600, float("-inf"), "agentsight_rss"), (["unhashable"], 10, 20, "['unhashable']"),
])
def test_safety_message_rejects_bool_overflow_and_non_finite_values(
    reason: Any, observed: Any, limit: Any, expected: str
) -> None:
    assert resource_report.safety_message({"reason": reason, "observed": observed, "limit": limit}) == expected


def test_safety_message_preserves_valid_guard_formatting() -> None:
    ram = {"reason": "available_memory", "observed": 1915854848, "limit": 2147483648}
    rss = {"reason": "agentsight_rss", "observed": 1537.5, "limit": 1536}
    assert resource_report.safety_message(ram) == "host available RAM 1827.10 MiB < 2048.00 MiB"
    assert resource_report.safety_message(rss) == "AgentSight RSS 1537.50 MiB > 1536.00 MiB"


def test_report_handles_oversized_safety_stop_without_overflow(tmp_path: Path) -> None:
    stop = {"reason": "agentsight_rss", "observed": HUGE_INT, "limit": 1536}
    (_write_run(tmp_path) / "safety-stop.json").write_text(json.dumps(stop), "utf-8")
    assert not resource_report.report(tmp_path, {"run": {}})
    assert "run stopped by resource guard: agentsight_rss" in (tmp_path / "resource-report.txt").read_text("utf-8")
    assert not _load_summary(tmp_path)["valid"]


def test_report_sanitizes_non_finite_values_to_strict_json(tmp_path: Path) -> None:
    (_write_run(tmp_path) / "agents/start.json").write_text('{"start": NaN, "end": Infinity}', "utf-8")
    (tmp_path / "settings.json").write_text(
        '{"agents": 32, "tokens_per_second": NaN, "duration": Infinity, "nested": [-Infinity, {"value": NaN}]}', "utf-8"
    )
    assert not resource_report.report(tmp_path, {"run": {}})
    summary = _load_summary(tmp_path)
    s = summary["settings"]
    assert not summary["valid"] and summary["runs"]["run"]["measurement_window"] == {"start": None, "end": None}
    assert s["tokens_per_second"] is None and s["duration"] is None and s["nested"] == [None, {"value": None}]


@pytest.mark.parametrize("corrupt_mode", ["invalid-utf8", "nul-byte", "directory"])
def test_corrupt_metrics_csv_fails_closed_without_crashing(tmp_path: Path, corrupt_mode: str) -> None:
    metrics = _write_run(tmp_path) / "metrics.csv"
    if corrupt_mode == "directory":
        metrics.unlink()
        metrics.mkdir()
    else:
        raw = b"monotonic_timestamp,process_alive,rss_mb\n10,1," + (b"\xff\xfe\n" if corrupt_mode == "invalid-utf8" else b"100\x00\n")
        metrics.write_bytes(raw)
    assert not resource_report.report(tmp_path, {"run": {}})
    summary = _load_summary(tmp_path)
    run = summary["runs"]["run"]
    assert not summary["valid"] and not run["valid"] and run["resource_error"] == "unreadable or corrupt metrics.csv"
    assert "unreadable or corrupt metrics.csv" in (tmp_path / "resource-report.txt").read_text("utf-8")


@pytest.mark.parametrize("mode", ["cli", "ffi"])
@pytest.mark.parametrize("corrupt_kind", ["invalid-utf8", "directory"])
def test_corrupt_internal_metrics_prom_fails_closed_without_crashing(tmp_path: Path, mode: str, corrupt_kind: str) -> None:
    ffi = mode == "ffi"
    prom = _write_run(tmp_path, ffi=ffi) / "internal-metrics.prom"
    if prom.exists():
        prom.unlink()
    if corrupt_kind == "invalid-utf8":
        prom.write_bytes(b"\xff\xfe\x00")
    else:
        prom.mkdir()
    assert not resource_report.report(tmp_path, {"run": {"mode": "ffi"} if ffi else {}})
    summary = _load_summary(tmp_path)
    run = summary["runs"]["run"]
    assert not summary["valid"] and not run["valid"] and run["capture"] == "FAIL" and run["resource_error"]


def test_overflowing_resource_and_drop_aggregates_fail_closed_without_type_error(tmp_path: Path) -> None:
    assert resource_report.drops_require_failure({"ring_buffer_dropped": {"before_load": 0.0, "load": 0.0, "tail": 0.0, "unattributed": None}})
    rss_s = resource_report.resource_stats([row(10, "", "", 1e308), row(11, 1, 10, 1e308)], 10, 12)
    assert not rss_s["rss_samples_valid"] and rss_s["rss_average_mib"] is None
    cpu_s = resource_report.resource_stats([row(0, "", "", 100), row(1000, 1000, 1e308, 100)], 0, 1000)
    assert not cpu_s["cpu_samples_valid"] and cpu_s["cpu_average_pct"] is None and cpu_s["cpu_seconds"] is None
    assert _write_run(tmp_path, "before").is_dir()
    after_dir = _write_run(tmp_path, "after")
    rows = [{**row(t, iv, c, 1e308), "ring_buffer_dropped": "9e307"} for t, iv, c in ((10, "", ""), (11, 1, 20), (12, 1, 20))]
    with (after_dir / "metrics.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (after_dir / "metrics-baseline.json").write_text(json.dumps({"ring_buffer_dropped": 1e308, "counter_timestamp": 11}), "utf-8")
    assert not resource_report.report(tmp_path, {"before": {}, "after": {}})
    summary = _load_summary(tmp_path)
    after_run = summary["runs"]["after"]
    assert not summary["valid"] and not summary["comparison"] and not after_run["valid"]
    assert after_run["probe_drop_phases"]["ring_buffer_dropped"]["unattributed"] is None


@pytest.mark.parametrize("window", [
    {"start": HUGE_INT, "end": HUGE_INT + 300}, {"start": 10, "end": HUGE_INT}, {"start": -HUGE_INT, "end": 300},
    {"start": False, "end": 300}, {"start": True, "end": 301}, {"start": -(10**308), "end": 10**308},
])
def test_check_resource_limits_rejects_overflowing_and_bool_windows(window: dict[str, Any]) -> None:
    summary = _valid_gate_summary()
    summary["runs"]["run"]["measurement_window"] = window
    passed, text = check_resource_limits.evaluate(summary)
    assert not passed and "Result: FAIL" in text


@pytest.mark.parametrize("metric", list(check_resource_limits.LIMITS))
def test_check_resource_limits_rejects_overflowing_int_metrics(metric: str) -> None:
    summary = _valid_gate_summary()
    summary["runs"]["run"][metric] = HUGE_INT
    passed, text = check_resource_limits.evaluate(summary)
    assert not passed and "| INVALID |" in text and "Result: FAIL" in text
    assert f"Missing or invalid metric: runs.run.{metric}." in text


def test_check_resource_limits_cli_emits_fail_without_traceback_on_overflow(tmp_path: Path) -> None:
    summary = _valid_gate_summary()
    summary["runs"]["run"]["measurement_window"] = {"start": HUGE_INT, "end": HUGE_INT + 300}
    summary_path, job_summary = tmp_path / "resource-summary.json", tmp_path / "job-summary.md"
    summary_path.write_text(json.dumps(summary), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-B", str(SINGLE_RUN / "check_resource_limits.py"), "--summary", str(summary_path)],
        env={**os.environ, "GITHUB_STEP_SUMMARY": str(job_summary)}, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 1 and "Traceback" not in result.stderr
    assert "Result: FAIL" in result.stdout and "Result: FAIL" in job_summary.read_text("utf-8")


def test_check_resource_limits_accepts_valid_summary() -> None:
    passed, text = check_resource_limits.evaluate(_valid_gate_summary())
    assert passed and "265 MiB" in text and "25 %" in text and "Result: PASS" in text


def test_check_cancel_allows_absent_file_and_respects_valid_signal(tmp_path: Path) -> None:
    assert resource_run.check_cancel(tmp_path) is None
    (tmp_path / "cancel.json").write_text(json.dumps({"signal": signal.SIGINT}), "utf-8")
    with pytest.raises(resource_run.Interrupted) as exc_info:
        resource_run.check_cancel(tmp_path)
    assert exc_info.value.signum == int(signal.SIGINT)


@pytest.mark.parametrize("payload", [
    b'{"signal":', b"", b"\xff\xfe", b"null", b"[]", b"15", b"{}", b'{"signal": true}',
    b'{"signal": false}', b'{"signal": 0}', b'{"signal": -5}', b'{"signal": 128}',
    b'{"signal": "SIGTERM"}', b'{"signal": 15.0}', None,
])
def test_check_cancel_handles_corrupt_or_unreadable_cancel_marker(tmp_path: Path, payload: bytes | None) -> None:
    marker = tmp_path / "cancel.json"
    if payload is None:
        marker.mkdir()
    else:
        marker.write_bytes(payload)
    with pytest.raises(resource_run.Interrupted) as exc_info:
        resource_run.check_cancel(tmp_path)
    assert exc_info.value.signum == int(signal.SIGTERM)


@pytest.mark.parametrize(("kind", "bad_value", "match"), [
    *[("runtime_limits", v, "runtime_limits") for v in (None, [], "invalid", 123, True)],
    *[("storage", v, "storage") for v in (None, [], "invalid", 123, True)],
    *[("root", v, "JSON object") for v in (None, [], "invalid", 123)],
])
def test_prepare_config_and_main_reject_invalid_shapes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, bad_value: Any, match: str
) -> None:
    config_path = tmp_path / "config.json"
    args = _dummy_args(config_path, tmp_path / "out")
    raw: Any = {"runtime_limits": {"runtime_limits": bad_value}, "storage": {"storage": bad_value, "runtime_limits": {}}, "root": bad_value}[kind]
    snapshot = dict(raw) if isinstance(raw, dict) else raw
    with pytest.raises(TypeError, match=match):
        resource_run.prepare_config(raw, args)
    if isinstance(raw, dict):
        assert raw == snapshot
    if kind == "runtime_limits":
        config_path.write_text(json.dumps(raw), encoding="utf-8")
        _patch_linux_env(monkeypatch, args)
        with pytest.raises(TypeError, match="runtime_limits"):
            resource_run.main()


def test_prepare_config_valid_happy_paths(tmp_path: Path) -> None:
    args = _dummy_args(tmp_path / "config.json", tmp_path / "out")
    args.connection_capacity, args.ring_buffer_mb = 64, 128
    assert resource_run.prepare_config({}, args)["runtime_limits"] == {"connection_capacity": 64, "ring_buffer_mb": 128, "cpu_budget_percent": 25}
    args.ring_buffer_mb = None
    existing = {"runtime_limits": {"ring_buffer_mb": 64, "cpu_budget_percent": 40}}
    assert resource_run.prepare_config(existing, args)["runtime_limits"] == {"ring_buffer_mb": 64, "connection_capacity": 64, "cpu_budget_percent": 40}


@pytest.mark.parametrize("failure_mode", ["corrupt-csv", "report-error", "close-error"])
def test_main_finally_remains_resilient_on_corrupt_csv_or_cleanup_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], failure_mode: str
) -> None:
    config_path, output_dir = tmp_path / "config.json", tmp_path / "out"
    config_path.write_text('{"runtime_limits": {}}', encoding="utf-8")
    args = _dummy_args(config_path, output_dir)
    rendered_labels, created_inputs = [], []

    class DummyInputs:
        def __init__(self, _repo: Path, output: Path, *, ffi: bool = False) -> None:
            self.output, self.ffi, self.closed = output, ffi, False
            created_inputs.append(self)
        def prepare(self, label: str, _ref: str, _binary: Path | None) -> dict[str, Any]:
            run_dir = self.output / label
            run_dir.mkdir(parents=True, exist_ok=True)
            return {"kind": "binary", "path": "fake", "binary": str(run_dir / "agentsight")}
        def build(self, *_a: Any) -> None:
            return None
        def close(self) -> None:
            self.closed = True
            if failure_mode == "close-error":
                raise OSError("simulated worktree cleanup error")

    def fake_run_logged(_command: list[str], log: Path, **kwargs: Any) -> int:
        if kwargs.get("worker"):
            _write_run(log.parent.parent, log.parent.name)
            if failure_mode == "corrupt-csv":
                (log.parent / "metrics.csv").write_bytes(b"\xff\xfe\x00")
        return 0

    _patch_linux_env(monkeypatch, args)
    for obj, attr, val in (
        (resource_run, "ensure_python", lambda *_a, **_kw: None),
        (resource_run.subprocess, "check_output", lambda *_a, **_kw: str(tmp_path)),
        (resource_run, "Inputs", DummyInputs), (resource_run, "run_logged", fake_run_logged),
        (resource_run, "render_metrics_report", lambda d, _c: (rendered_labels.append(d), (None, None))[1]),
    ):
        monkeypatch.setattr(obj, attr, val)
    if failure_mode == "report-error":
        def _crash(*_a: Any) -> bool:
            raise OSError("simulated report write error")
        monkeypatch.setattr(resource_run, "report", _crash)

    assert resource_run.main() == 1 and rendered_labels == [output_dir.resolve() / "run"]
    assert len(created_inputs) == 1 and created_inputs[0].closed is True
    err_path = output_dir / "run-error.txt"
    err_text = err_path.read_text("utf-8") if err_path.exists() else ""
    if failure_mode == "report-error":
        assert "cannot generate resource report" in capsys.readouterr().err and "simulated report write error" in err_text
    elif failure_mode == "close-error":
        assert "simulated worktree cleanup error" in err_text and not _load_summary(output_dir)["valid"]
    else:
        summary = _load_summary(output_dir)
        assert not summary["valid"] and summary["runs"]["run"]["resource_error"] == "unreadable or corrupt metrics.csv"
