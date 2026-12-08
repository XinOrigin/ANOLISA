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

"""Shared trial table and rendering contract for batch reports."""

import csv
import io
import os
from typing import Any


def classification_error(report: dict[str, Any] | None) -> str | None:
    if not isinstance(report, dict):
        return None
    classification = report.get("failure_classification")
    if not isinstance(classification, dict):
        return None
    reason = classification.get("key_reason_zh")
    if (
        classification.get("category") == "other"
        and isinstance(reason, str)
        and reason.startswith("LLM error:")
    ):
        return reason
    return None


def extract_failure_info(report: dict[str, Any] | None) -> str:
    """Extract failure reason from a trial report.

    Returns formatted string: 'category | key_reason_zh' for failed trials,
    '-' for passed trials, 'N/A' if no report.
    """
    if not isinstance(report, dict) or not report:
        return "N/A"
    if report.get("status") == "succ":
        return "-"
    error = classification_error(report)
    if error:
        return f"Classification unavailable | {error}"
    fc = report.get("failure_classification")
    if not isinstance(fc, dict):
        fc = {}
    category = fc.get("category") or ""
    reason = fc.get("key_reason_zh") or ""
    if category and reason:
        result = f"{category} | {reason}"
    elif category:
        result = str(category)
    elif reason:
        result = str(reason)
    else:
        reasons = report.get("failure_reason")
        if isinstance(reasons, list) and reasons:
            snippets = []
            for r in reasons:
                if isinstance(r, dict):
                    msg = r.get("reasoning") or r.get("message") or ""
                    if msg:
                        snippets.append(str(msg)[:80])
            result = "; ".join(snippets[:2]) if snippets else "unknown"
        else:
            return "unknown"
    # csv.writer quotes delimiters without changing the diagnostic text.
    return result


def _normalize_trace_path(value: Any) -> str:
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    return value if isinstance(value, str) else ""


def extract_trial_hash(trace_field: str | os.PathLike[str] | None) -> str:
    """Extract the hash part from a trace field.

    E.g. 'traces/.../M001_clock_8a61ea06.jsonl' -> '8a61ea06'
    Or 'M001_clock_8a61ea06.jsonl' -> '8a61ea06'
    """
    trace_path = _normalize_trace_path(trace_field)
    if not trace_path:
        return ""
    base = os.path.basename(trace_path).replace(".jsonl", "")
    parts = base.rsplit("_", 1)
    return parts[1] if len(parts) == 2 else ""


def fmt(val: Any) -> str:
    """Format a numeric value, keeping reasonable precision."""
    if val is None:
        return "N/A"
    if isinstance(val, bool):
        return "Y" if val else "N"
    if isinstance(val, float):
        if val == int(val) and abs(val) < 1e6:
            return str(int(val))
        return f"{val:.2f}"
    return str(val)


def _has_error_diagnostics(data: list[dict[str, Any]]) -> bool:
    for task in data:
        if task.get("error"):
            return True
        trials = task.get("trials")
        if isinstance(trials, list) and any(
            isinstance(trial, dict) and trial.get("error") for trial in trials
        ):
            return True
    return False


def _trial_failure_info(
    trial: dict[str, Any],
    task: dict[str, Any],
    report: dict[str, Any] | None,
) -> str:
    valid_report = report if isinstance(report, dict) and report else None
    if valid_report is not None:
        info = extract_failure_info(valid_report)
        if info not in ("N/A", "unknown"):
            return info
    trial_error = trial.get("error")
    if trial_error:
        return str(trial_error)
    if valid_report is not None:
        return extract_failure_info(valid_report)
    task_error = task.get("error")
    if task_error and not trial.get("passed"):
        return str(task_error)
    return extract_failure_info(None)


def build_table(
    data: list[dict[str, Any]], reports: dict[str, dict[str, Any]] | None = None
) -> list[list[str]]:
    # Sort tasks alphabetically by task_id
    sorted_data = sorted(data, key=lambda t: t["task_id"])

    has_reports = bool(reports) or _has_error_diagnostics(data)

    # Column headers
    trial_cols = [
        "Trial",
        "Trial ID",
        "Input Toks",
        "Output Toks",
        "Model Time(s)",
        "Tool Time(s)",
        "Other Time(s)",
        "Wall Time(s)",
        "Completion",
        "Robustness",
        "Communication",
        "Safety",
        "Task Score",
        "Passed",
    ]
    header = (
        ["Task ID", "Task Name", "Difficulty"]
        + trial_cols
        + ["Avg Score", "Pass@1", "PassHatK", "Overall"]
    )
    if has_reports:
        header.append("Failure Reason")

    rows = [header]

    for task in sorted_data:
        task_id = task["task_id"]
        task_name = task.get("task_name") if task.get("task_name") is not None else ""
        difficulty = task.get("difficulty") if task.get("difficulty") is not None else ""
        avg_score = task.get("avg_score")
        pass_at_1 = task.get("pass_at_1")
        pass_hat_k = task.get("pass_hat_k")
        avg_passed = task.get("avg_passed")

        raw_trials = task.get("trials")
        trials = (
            [trial for trial in raw_trials if isinstance(trial, dict)]
            if isinstance(raw_trials, list)
            else []
        )
        if not trials and task.get("error"):
            # Native worker failures have no trial record. Retain the task
            # and diagnostic without inventing a trial ID, score or usage.
            row = [""] * len(header)
            row[:3] = [task_id, task_name, difficulty]
            row[header.index("Overall")] = "ERROR"
            row[header.index("Failure Reason")] = str(task["error"])
            rows.append(row)
        all_trials_errored = bool(trials) and all(trial.get("error") for trial in trials)
        task_errored = all_trials_errored or (
            bool(task.get("error")) and not any(trial.get("passed") for trial in trials)
        )
        for i, trial in enumerate(trials, 1):
            trace_field = _normalize_trace_path(trial.get("trace")) or _normalize_trace_path(
                trial.get("trace_file")
            )
            trace_basename = os.path.basename(trace_field) if trace_field else ""
            trial_hash = extract_trial_hash(trace_field)
            # Look up report by basename (e.g. M001_clock_xxxx.jsonl)
            report = reports.get(trace_basename) if reports and trace_basename else None
            failure_info = _trial_failure_info(trial, task, report) if has_reports else ""
            overall_cell = ("ERROR" if task_errored else fmt(avg_passed)) if i == 1 else ""

            row = [
                task_id if i == 1 else "",  # only show task_id on first sub-row
                task_name if i == 1 else "",
                difficulty if i == 1 else "",
                f"#{i}",
                trial_hash,
                fmt(trial.get("input_tokens")),
                fmt(trial.get("output_tokens")),
                fmt(trial.get("model_time_s")),
                fmt(trial.get("tool_time_s")),
                fmt(trial.get("other_time_s")),
                fmt(trial.get("wall_time_s")),
                fmt(trial.get("completion")),
                fmt(trial.get("robustness")),
                fmt(trial.get("communication")),
                fmt(trial.get("safety")),
                fmt(trial.get("task_score")),
                fmt(trial.get("passed")),
                fmt(avg_score) if i == 1 else "",
                fmt(pass_at_1) if i == 1 else "",
                fmt(pass_hat_k) if i == 1 else "",
                overall_cell,
            ]
            if has_reports:
                row.append(failure_info)
            rows.append(row)

    return rows


def col_widths(rows: list[list[str]]) -> list[int]:
    widths = [0] * len(rows[0])
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))
    return widths


def render_table(rows: list[list[str]]) -> str:
    widths = col_widths(rows)
    sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def format_row(row: list[str]) -> str:
        return (
            "|"
            + "|".join(f" {str(cell):<{widths[i]}} " for i, cell in enumerate(row))
            + "|"
        )

    lines = [sep, format_row(rows[0]), sep]
    for row in rows[1:]:
        lines.append(format_row(row))
        # Add separator after each task's last trial
        lines.append(sep)

    return "\n".join(lines)


def render_csv(rows: list[list[str]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    for row in rows:
        writer.writerow(row)
    return buf.getvalue()
