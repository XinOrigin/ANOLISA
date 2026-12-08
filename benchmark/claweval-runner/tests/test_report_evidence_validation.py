# Copyright 2026 Alibaba Cloud
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Offline unit tests for null/non-string field handling in report scripts."""

import importlib.util
import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest
import yaml

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def _load_script(name: str, module_name: str) -> Any:
    spec = importlib.util.spec_from_file_location(module_name, SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fake_llm_client(answers: list[str], captured: list[str] | None = None) -> Any:
    it = iter(answers)

    def create(**kwargs: Any) -> Any:
        if captured is not None:
            captured.append(kwargs["messages"][0]["content"])
        msg = types.SimpleNamespace(content=next(it))
        return types.SimpleNamespace(choices=[types.SimpleNamespace(message=msg)])

    return types.SimpleNamespace(
        chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=create))
    )


@pytest.fixture
def report_evidence(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.syspath_prepend(str(SCRIPTS))
    return _load_script("report_evidence", "validation_report_evidence")


@pytest.fixture
def report_formatting(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.syspath_prepend(str(SCRIPTS))
    return _load_script("report_formatting", "validation_report_formatting")


@pytest.fixture
def trial_reports(monkeypatch: pytest.MonkeyPatch) -> Any:
    openai = types.ModuleType("openai")
    openai.OpenAI = object
    monkeypatch.setitem(sys.modules, "openai", openai)
    monkeypatch.syspath_prepend(str(SCRIPTS))
    evidence = _load_script("report_evidence", "report_evidence")
    monkeypatch.setitem(sys.modules, "report_evidence", evidence)
    return _load_script("generate_trial_reports", "validation_generate_trial_reports")


def test_project_task_supports_plain_string_prompt_and_utf8_yaml(
    report_evidence: Any, tmp_path: Path
) -> None:
    task_dir = tmp_path / "T100"
    task_dir.mkdir()
    long_prompt, long_solution = "请分析报告内容 " * 60, "解决方案 " * 90
    payload = {
        "task_id": "T100", "task_name": "中文任务", "category": "ops", "difficulty": "medium",
        "prompt": long_prompt, "judge_rubric": "核对关键指标", "reference_solution": long_solution,
        "scoring_components": [{"name": "completion", "weight": 1.0}],
        "primary_dimensions": ["completion"],
    }
    (task_dir / "task.yaml").write_text(
        yaml.safe_dump(payload, allow_unicode=True), encoding="utf-8"
    )
    info = report_evidence.load_task_info("T100", str(tmp_path))
    assert info["task_id"] == "T100" and info["task_name"] == "中文任务"
    assert info["prompt"] == long_prompt[:300]
    assert info["reference_solution"] == long_solution[:300]
    assert info["judge_rubric"] == "核对关键指标" and info["primary_dimensions"] == ["completion"]


@pytest.mark.parametrize(
    "raw_prompt", [None, {"text": None}, {"text": 123}, 42, ["list-prompt"], True]
)
def test_project_task_handles_null_and_non_dict_prompt(
    report_evidence: Any, raw_prompt: Any
) -> None:
    raw = {
        "task_id": None, "task_name": None, "category": None, "difficulty": None,
        "prompt": raw_prompt, "scoring_components": None, "judge_rubric": None,
        "reference_solution": None, "primary_dimensions": None,
    }
    assert report_evidence.project_task("T101", raw) == {
        "task_id": "T101", "task_name": "", "category": "", "difficulty": "",
        "prompt": "", "scoring_components": [], "judge_rubric": "",
        "reference_solution": "", "primary_dimensions": [],
    }


def test_project_task_handles_non_string_fields_and_empty_yaml(
    report_evidence: Any, tmp_path: Path
) -> None:
    projected = report_evidence.project_task(
        "T102",
        {
            "prompt": {"text": "ok"}, "reference_solution": 12345,
            "judge_rubric": ["not", "a", "string"],
            "scoring_components": "invalid", "primary_dimensions": "invalid",
        },
    )
    assert projected["prompt"] == "ok" and projected["reference_solution"] == ""
    assert projected["judge_rubric"] == ""
    assert projected["scoring_components"] == [] and projected["primary_dimensions"] == []

    empty_dir = tmp_path / "T_empty"
    empty_dir.mkdir()
    (empty_dir / "task.yaml").write_text("", encoding="utf-8")
    empty_info = report_evidence.load_task_info("T_empty", str(tmp_path))
    assert empty_info["task_id"] == "T_empty" and empty_info["prompt"] == ""
    assert empty_info["reference_solution"] == ""

    for folder, body in (("T_null_id", "task_id: null\n"), ("T_empty_id", 'task_id: ""\n')):
        d = tmp_path / folder
        d.mkdir()
        (d / "task.yaml").write_text(f"{body}task_name: Fallback\n", encoding="utf-8")
    indexed = report_evidence.index_report_tasks(str(tmp_path), {"T_null_id", "T_empty_id"})
    assert indexed["T_null_id"]["task_name"] == "Fallback"
    assert indexed["T_empty_id"]["task_name"] == "Fallback"


def test_load_grading_result_reads_utf8_and_skips_non_dict_events(
    report_evidence: Any, tmp_path: Path
) -> None:
    trace = tmp_path / "T103_abcd1234.jsonl"
    grading = {"type": "grading_result", "passed": True, "reasoning": "通过"}
    trace_end = {"type": "trace_end", "total_turns": 3, "wall_time_s": 1.5}
    lines = ["null", '["list"]', json.dumps(grading, ensure_ascii=False), json.dumps(trace_end)]
    trace.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert report_evidence.load_grading_result(str(trace)) == (grading, trace_end)


@pytest.mark.parametrize(
    "trace_field, expected",
    [
        (None, ""), ("", ""), (123, ""), (["traces/T001_abc.jsonl"], ""),
        ("single.jsonl", ""), ("traces/run/M001_clock_8a61ea06.jsonl", "8a61ea06"),
        ("M001_clock_8a61ea06.jsonl", "8a61ea06"),
        (Path("traces/M001_clock_8a61ea06.jsonl"), "8a61ea06"),
    ],
)
def test_extract_trial_hash_validates_input_type(
    report_formatting: Any, trace_field: Any, expected: str
) -> None:
    assert report_formatting.extract_trial_hash(trace_field) == expected


def test_build_table_handles_null_trace_and_null_trials(report_formatting: Any) -> None:
    data = [
        {
            "task_id": "T001", "task_name": None, "difficulty": None,
            "avg_score": 0.5, "avg_passed": False,
            "trials": [
                {"trace": None, "task_score": 0.5, "passed": False},
                {"trace": 999, "task_score": 0.5, "passed": False},
            ],
        },
        {"task_id": "T002", "task_name": "Worker fail", "trials": None, "error": "worker crashed"},
    ]
    rows = report_formatting.build_table(data)
    h = rows[0]
    assert h[-1] == "Failure Reason" and len(rows) == 4
    assert rows[1][:3] == ["T001", "", ""]
    assert rows[1][h.index("Trial ID")] == "" and rows[2][h.index("Trial ID")] == ""
    assert rows[3][0] == "T002" and rows[3][h.index("Overall")] == "ERROR"
    assert rows[3][h.index("Failure Reason")] == "worker crashed"


def test_build_table_surfaces_ce_runner_all_errored_trials(report_formatting: Any) -> None:
    data = [
        {
            "task_id": "T010", "task_name": "Sandbox run", "difficulty": "medium",
            "avg_score": 0.0, "pass_at_1": 0.0, "pass_hat_k": 0.0, "avg_passed": False,
            "error": "agent failed: gateway timeout",
            "trials": [
                {
                    "trial": 1, "task_score": 0.0, "passed": False,
                    "error": "agent failed: gateway timeout",
                    "trace_file": None, "wall_time_s": 12.5,
                },
                {
                    "trial": 2, "task_score": 0.0, "passed": False,
                    "error": "fixture missing: invoice.pdf", "trace_file": None, "wall_time_s": 0.0,
                },
            ],
        }
    ]
    rows = report_formatting.build_table(data)
    h = rows[0]
    assert len(h) == 22 and h[-1] == "Failure Reason" and len(rows) == 3
    assert rows[1][0] == "T010" and rows[1][h.index("Trial ID")] == ""
    assert rows[1][h.index("Overall")] == "ERROR"
    assert rows[1][h.index("Failure Reason")] == "agent failed: gateway timeout"
    assert rows[2][0] == "" and rows[2][h.index("Overall")] == ""
    assert rows[2][h.index("Failure Reason")] == "fixture missing: invoice.pdf"


def test_build_table_surfaces_partial_trial_error_preserving_passing_trial(
    report_formatting: Any,
) -> None:
    data = [
        {
            "task_id": "T020", "task_name": "Mixed task", "difficulty": "easy",
            "avg_score": 0.9, "pass_at_1": 0.5, "pass_hat_k": 0.25, "avg_passed": True,
            "error": None,
            "trials": [
                {
                    "trial": 1, "trace_file": "traces/T020_abcd1234.jsonl",
                    "task_score": 0.9, "passed": True, "error": None,
                },
                {
                    "trial": 2, "trace_file": None, "task_score": 0.0,
                    "passed": False, "error": "agent failed: session_file_missing",
                },
            ],
        }
    ]
    rows = report_formatting.build_table(data)
    h = rows[0]
    assert h[-1] == "Failure Reason"
    assert rows[1][h.index("Trial ID")] == "abcd1234" and rows[1][h.index("Passed")] == "Y"
    assert rows[1][h.index("Overall")] == "Y" and rows[1][h.index("Failure Reason")] == "N/A"
    assert rows[2][h.index("Trial ID")] == "" and rows[2][h.index("Passed")] == "N"
    assert rows[2][h.index("Failure Reason")] == "agent failed: session_file_missing"

    rows_rep = report_formatting.build_table(data, {"T020_abcd1234.jsonl": {"status": "succ"}})
    assert rows_rep[1][h.index("Failure Reason")] == "-"
    assert rows_rep[2][h.index("Failure Reason")] == "agent failed: session_file_missing"

    # A truthy non-dict cache entry must not suppress task-level error fallback.
    corrupt_task = [
        {
            "task_id": "T021", "error": "task boom", "avg_passed": False,
            "trials": [{"trace": "T021_abcd.jsonl", "passed": False}],
        }
    ]
    rows_bad = report_formatting.build_table(corrupt_task, {"T021_abcd.jsonl": "not-a-dict"})
    assert rows_bad[1][rows_bad[0].index("Failure Reason")] == "task boom"


def test_build_table_clean_passing_batch_keeps_21_columns(report_formatting: Any) -> None:
    data = [
        {
            "task_id": "T030", "task_name": "Clean", "difficulty": "easy",
            "avg_score": 1.0, "avg_passed": True, "error": None,
            "trials": [{"trace": "traces/T030_deadbeef.jsonl", "task_score": 1.0, "passed": True}],
        }
    ]
    rows = report_formatting.build_table(data)
    assert len(rows[0]) == 21 and "Failure Reason" not in rows[0]
    assert rows[1][rows[0].index("Trial ID")] == "deadbeef"
    assert rows[1][rows[0].index("Overall")] == "Y"


def test_extract_failure_info_handles_null_classification_and_reasons(
    report_formatting: Any,
) -> None:
    assert (
        report_formatting.extract_failure_info(
            {"status": "fail", "failure_classification": None, "failure_reason": None}
        )
        == "unknown"
    )
    assert (
        report_formatting.extract_failure_info(
            {
                "status": "fail", "failure_classification": None,
                "failure_reason": [{"reasoning": None, "message": "fallback detail"}],
            }
        )
        == "fallback detail"
    )
    assert report_formatting.extract_failure_info({"status": "succ"}) == "-"
    assert report_formatting.extract_failure_info(None) == "N/A"


def test_process_one_trace_and_llm_classify_handle_null_rubric_and_prompt(
    trial_reports: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tasks_dir = tmp_path / "tasks"
    task_dir = tasks_dir / "T200"
    task_dir.mkdir(parents=True)
    task_doc = {
        "task_id": "T200", "task_name": "空评分标准任务",
        "prompt": "Plain string prompt for task T200",
        "judge_rubric": None, "reference_solution": None,
        "primary_dimensions": None, "scoring_components": None,
    }
    (task_dir / "task.yaml").write_text(
        yaml.safe_dump(task_doc, allow_unicode=True), encoding="utf-8"
    )
    trace = tmp_path / "T200_1234abcd.jsonl"
    grading = {
        "type": "grading_result", "passed": False, "task_score": 0.2,
        "scores": {"completion": 0.2},
        "judge_calls": [
            {"score": 0.1, "rubric_preview": None, "reasoning": None},
            {"score": None, "rubric_preview": "ignored"},
        ],
    }
    trace.write_text(
        json.dumps(grading)
        + "\n"
        + json.dumps({"type": "trace_end", "wall_time_s": None, "total_turns": None})
        + "\n",
        encoding="utf-8",
    )

    captured: list[str] = []
    answer = json.dumps({"category": "tool_error", "key_reason_zh": "工具调用失败"}, ensure_ascii=False)
    monkeypatch.setattr(
        trial_reports, "get_llm_client", lambda *a: _fake_llm_client([answer, answer], captured)
    )
    settings = {
        "tasks_dir": str(tasks_dir), "judge_api_key": "offline-key",
        "judge_base_url": "", "judge_model_id": "offline-judge",
    }
    filename, report = trial_reports.process_one_trace(str(trace), settings)
    assert filename == "T200_1234abcd.jsonl" and report["status"] == "fail"
    assert report["task_judge_rubric"] == "" and report["task_primary_dimensions"] == []
    assert report["task_scoring_components"] == []
    assert report["failure_classification"] == {"category": "tool_error", "key_reason_zh": "工具调用失败"}
    assert captured and "Plain string prompt for task T200" in captured[0]

    raw_info = {
        "task_id": "T200", "task_name": None, "prompt": None,
        "judge_rubric": None, "primary_dimensions": None, "scoring_components": None,
    }
    _, injected = trial_reports.process_one_trace(
        str(trace), settings, task_info_by_id={"T200": raw_info}
    )
    assert injected["task_name"] == "" and injected["task_judge_rubric"] == ""


def test_llm_classify_failure_non_string_fields_and_non_dict_llm_response(
    trial_reports: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _fake_llm_client(['{"category": "other", "key_reason_zh": "原因"}', "null"])
    monkeypatch.setattr(trial_reports, "get_llm_client", lambda *a: client)
    task_info = {
        "task_id": "T201", "task_name": None, "category": None,
        "prompt": {"text": "dict prompt text"}, "judge_rubric": 42,
        "primary_dimensions": ["completion", None],
    }
    grading = {
        "task_score": 0.0, "scores": {"completion": 0.0},
        "judge_calls": [{"score": 0.0, "rubric_preview": 99, "reasoning": None}],
    }
    ok = trial_reports.llm_classify_failure(
        task_info, grading, {"wall_time_s": None, "total_turns": None}, "k", "", "m"
    )
    assert ok == {"category": "other", "key_reason_zh": "原因"}
    bad = trial_reports.llm_classify_failure(task_info, grading, None, "k", "", "m")
    assert bad["category"] == "other" and bad["key_reason_zh"].startswith("LLM error:")


def test_load_config_utf8_and_null_sections(trial_reports: Any, tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text("# 中文注释\njudge: null\ndefaults: null\n", encoding="utf-8")
    args = types.SimpleNamespace(
        trace_dir=None, tasks_dir=None, output_dir=None,
        judge_model=None, judge_base_url=None, judge_api_key=None,
    )
    settings = trial_reports.load_config(str(cfg_path), args)
    assert settings["judge_api_key"] == "" and settings["judge_model_id"] == ""
    assert settings["trace_dir"] == str(tmp_path / "traces")
    assert settings["tasks_dir"] == str(tmp_path / "tasks")
    assert settings["output_dir"] == str(tmp_path / "reports")

    cfg_path.write_text(
        "judge:\n  api_key: 12345\n  base_url: true\n  model_id: null\n", encoding="utf-8"
    )
    bad_cfg = trial_reports.load_config(str(cfg_path), args)
    assert bad_cfg["judge_api_key"] == "" and bad_cfg["judge_base_url"] == ""
    assert bad_cfg["judge_model_id"] == ""


def test_main_writes_utf8_reports_and_truncates_valid_rubric(
    trial_reports: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    tasks_dir, traces_dir, output_dir = tmp_path / "tasks", tmp_path / "traces", tmp_path / "out"
    traces_dir.mkdir()
    long_rubric = "评分标准" * 200
    t_dir = tasks_dir / "T202"
    t_dir.mkdir(parents=True)
    task_doc = {
        "task_id": "T202", "task_name": "完整报告测试", "prompt": "中文提示",
        "judge_rubric": long_rubric, "primary_dimensions": ["completion"],
    }
    (t_dir / "task.yaml").write_text(
        yaml.safe_dump(task_doc, allow_unicode=True), encoding="utf-8"
    )
    (traces_dir / "T202_aaaa1111.jsonl").write_text(
        json.dumps(
            {
                "type": "grading_result", "passed": False, "task_score": 0.1,
                "scores": {"completion": 0.1}, "judge_calls": [],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (traces_dir / "T202_bbbb2222.jsonl").write_text(
        json.dumps(
            {
                "type": "grading_result", "passed": True,
                "task_score": 1.0, "scores": {"completion": 1.0},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    ans = json.dumps(
        {"category": "incorrect_execution", "key_reason_zh": "结果不完整"}, ensure_ascii=False
    )
    monkeypatch.setattr(trial_reports, "get_llm_client", lambda *a: _fake_llm_client([ans]))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "generate_trial_reports.py", "--trace-dir", str(traces_dir),
            "--tasks-dir", str(tasks_dir), "--output-dir", str(output_dir),
            "--judge-model", "offline-judge", "--judge-api-key", "offline-key",
        ],
    )
    trial_reports.main()
    stdout = capsys.readouterr().out
    assert "Done: 1 succ, 1 fail, 0 error" in stdout
    assert "LLM classification: 1 ok, 0 errors" in stdout
    failed = json.loads((output_dir / "T202_aaaa1111.json").read_text(encoding="utf-8"))
    passed = json.loads((output_dir / "T202_bbbb2222.json").read_text(encoding="utf-8"))
    assert failed["task_name"] == "完整报告测试" and failed["task_judge_rubric"] == long_rubric[:500]
    assert failed["failure_classification"]["key_reason_zh"] == "结果不完整"
    assert passed["status"] == "succ" and "failure_classification" not in passed
