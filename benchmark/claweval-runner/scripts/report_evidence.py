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

"""Common task and trace evidence for the standalone reporting scripts."""

import json
from pathlib import Path
from typing import Any

import yaml


def load_task_info(task_id: str, tasks_dir: str, *, selected: dict | None = None) -> dict[str, Any]:
    """Project task metadata while retaining the reports' fallback and limits."""
    if selected is not None:
        return selected.get(task_id, {"task_id": task_id, "error": "task.yaml not found"})
    yaml_path = Path(tasks_dir) / task_id / "task.yaml"
    if not yaml_path.is_file():
        return {"task_id": task_id, "error": "task.yaml not found"}
    with yaml_path.open(encoding="utf-8") as file:
        data = yaml.safe_load(file)
    return project_task(task_id, data)


def index_report_tasks(tasks_dir: str, task_ids: set[str]) -> dict:
    """Index selected task definitions by the same declared ID used by the runner."""
    selected = {}
    for path in sorted(Path(tasks_dir).glob("*/task.yaml")):
        try:
            with path.open(encoding="utf-8") as stream:
                data = yaml.safe_load(stream)
        except yaml.YAMLError:
            if path.parent.name in task_ids:
                raise
            continue
        if not isinstance(data, dict):
            continue
        raw_task_id = data.get("task_id")
        task_id = path.parent.name if raw_task_id in (None, "") else raw_task_id
        if isinstance(task_id, str) and task_id in task_ids:
            if task_id in selected:
                raise ValueError(f"Multiple task definitions declare {task_id!r}")
            selected[task_id] = project_task(task_id, data)
    return selected


def as_text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def extract_prompt_text(prompt: Any) -> str:
    if isinstance(prompt, str):
        return prompt
    if isinstance(prompt, dict):
        return as_text(prompt.get("text"))
    return ""


def project_task(task_id: str, data: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(data, dict):
        data = {}
    declared_id = data.get("task_id")
    scoring_components = data.get("scoring_components")
    primary_dimensions = data.get("primary_dimensions")
    return {
        "task_id": declared_id if isinstance(declared_id, str) and declared_id else task_id,
        "task_name": as_text(data.get("task_name")),
        "category": as_text(data.get("category")),
        "difficulty": as_text(data.get("difficulty")),
        "prompt": extract_prompt_text(data.get("prompt"))[:300],
        "scoring_components": scoring_components if isinstance(scoring_components, list) else [],
        "judge_rubric": as_text(data.get("judge_rubric")),
        "reference_solution": as_text(data.get("reference_solution"))[:300],
        "primary_dimensions": primary_dimensions if isinstance(primary_dimensions, list) else [],
    }


def load_grading_result(
    trace_path: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Read the last grading and trace-end events independently from JSONL."""
    grading = None
    trace_end = None
    with open(trace_path, encoding="utf-8") as file:
        for line in file:
            event = json.loads(line)
            if not isinstance(event, dict):
                continue
            if event.get("type") == "grading_result":
                grading = event
            if event.get("type") == "trace_end":
                trace_end = event
    return grading, trace_end
