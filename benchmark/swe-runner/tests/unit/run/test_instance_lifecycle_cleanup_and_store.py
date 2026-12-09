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

"""Regression tests for lifecycle error logging resilience and output_store forwarding."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from swe_runner.agents import AgentAdapter, PreparedAgentRun
from swe_runner.common.models import AgentResult, InstanceResult, Settings, SWEInstance
from swe_runner.run.execution.complete import complete_instance_run
from swe_runner.run.execution.finalization import finalize_instance_result
from swe_runner.run.execution.instance_lifecycle import InstanceRunLifecycle
from swe_runner.run.io.output_store import RunOutputStore

SAMPLE_DIFF = "diff --git a/foo.py b/foo.py\n@@ -1 +1 @@\n-old\n+new\n"


def _instance(instance_id: str = "inst-1") -> SWEInstance:
    return SWEInstance(
        instance_id=instance_id,
        repo="example/repo",
        version="1.0",
        base_commit="abc123",
        problem_statement="Fix it",
        patch="",
        test_patch="",
    )


def _prepared(
    instance: SWEInstance | None = None,
    *,
    callbacks: list[Callable[[], None]] | None = None,
) -> PreparedAgentRun:
    return PreparedAgentRun(
        instance=instance or _instance(),
        settings=Settings(),
        work_dir=Path("/tmp/work"),
        prompt="Fix it",
        timeout=1200,
        max_turns=0,
        base_revision="base-rev",
        metadata={"session_id": "sess-1"},
        cleanup_callbacks=list(callbacks) if callbacks is not None else [],
    )


class _RecordingOutputStore(RunOutputStore):
    def __init__(self, output_dir: Path) -> None:
        super().__init__(output_dir)
        self.saved: list[InstanceResult] = []

    def __len__(self) -> int:
        return len(self.saved)

    def save_instance_result(self, result: InstanceResult) -> None:
        self.saved.append(result)


class _FakeAdapter(AgentAdapter):
    def __init__(
        self,
        *,
        prepared: PreparedAgentRun | None = None,
        prepare_error: Exception | None = None,
        run_error: Exception | None = None,
    ) -> None:
        self.prepared = prepared
        self.prepare_error = prepare_error
        self.run_error = run_error
        self.run_calls = 0

    @property
    def name(self) -> str:
        return "fake"

    def prepare(self, instance: SWEInstance, settings: Settings) -> PreparedAgentRun:
        del settings
        if self.prepare_error is not None:
            raise self.prepare_error
        if self.prepared is not None:
            return self.prepared
        return _prepared(instance)

    def run(self, prepared: PreparedAgentRun) -> AgentResult:
        del prepared
        self.run_calls += 1
        if self.run_error is not None:
            raise self.run_error
        return AgentResult(raw_output="ok", patch=None, success=True, duration_seconds=1.0)


def test_cleanup_drains_remaining_callbacks_when_error_logging_fails() -> None:
    calls: list[str] = []

    def first() -> None:
        calls.append("first")

    def second() -> None:
        calls.append("second")
        raise RuntimeError("container cleanup failed")

    prepared = _prepared(callbacks=[first, second])

    with patch("swe_runner.agents.lifecycle.logger.exception", side_effect=OSError("broken pipe")):
        prepared.cleanup()

    assert calls == ["second", "first"]
    assert prepared.cleanup_callbacks == []


def test_cleanup_still_propagates_base_exception_from_callback_or_logging() -> None:
    def interrupt_callback() -> None:
        raise KeyboardInterrupt("callback interrupted")

    prepared = _prepared(callbacks=[interrupt_callback])
    with pytest.raises(KeyboardInterrupt, match="callback interrupted"):
        prepared.cleanup()

    def failing_callback() -> None:
        raise RuntimeError("cleanup boom")

    prepared_log_interrupt = _prepared(callbacks=[failing_callback])
    with (
        patch("swe_runner.agents.lifecycle.logger.exception", side_effect=KeyboardInterrupt("log interrupted")),
        pytest.raises(KeyboardInterrupt, match="log interrupted"),
    ):
        prepared_log_interrupt.cleanup()


def test_cleanup_after_abort_drains_remaining_callbacks_when_cleanup_logging_interrupted() -> None:
    calls: list[str] = []

    def first() -> None:
        calls.append("first")

    def second() -> None:
        calls.append("second")
        raise RuntimeError("cleanup boom")

    prepared = _prepared(callbacks=[first, second])

    with patch("swe_runner.agents.lifecycle.logger.exception", side_effect=KeyboardInterrupt("log interrupted")):
        prepared.cleanup_after_abort()

    assert calls == ["second", "first"]
    assert prepared.cleanup_callbacks == []


def test_finalize_returns_failure_result_and_cleans_up_when_error_logging_fails() -> None:
    cleanup = Mock()
    prepared = _prepared(callbacks=[cleanup])
    agent_result = AgentResult(
        raw_output="agent output",
        patch=None,
        success=True,
        duration_seconds=1.5,
        metadata={"session_id": "sess-1"},
    )

    with (
        patch("swe_runner.run.execution.finalization.patches.extract_patch", side_effect=RuntimeError("git failed")),
        patch("swe_runner.run.execution.finalization.logger.exception", side_effect=OSError("disk full")),
    ):
        result = finalize_instance_result(agent_name="fake", prepared=prepared, agent_result=agent_result)

    assert result.success is False
    assert result.prediction is None
    assert result.agent_result.raw_output == "agent output"
    assert result.agent_result.duration_seconds == 1.5
    assert result.agent_result.error == "Post-processing error: git failed"
    assert result.agent_result.metadata == {"session_id": "sess-1"}
    cleanup.assert_called_once_with()
    assert prepared.cleanup_callbacks == []


def test_finalize_preserves_success_result_when_cleanup_and_logging_fail() -> None:
    calls: list[str] = []

    def first() -> None:
        calls.append("first")

    def second() -> None:
        calls.append("second")
        raise RuntimeError("container rm failed")

    prepared = _prepared(callbacks=[first, second])
    agent_result = AgentResult(raw_output="ok", patch=None, success=True, duration_seconds=1.0)

    with (
        patch("swe_runner.run.execution.finalization.patches.extract_patch", return_value=SAMPLE_DIFF),
        patch("swe_runner.agents.lifecycle.logger.exception", side_effect=OSError("broken pipe")),
    ):
        result = finalize_instance_result(agent_name="fake", prepared=prepared, agent_result=agent_result)

    assert result.success is True
    assert result.prediction is not None
    assert result.prediction.model_patch == SAMPLE_DIFF
    assert calls == ["second", "first"]
    assert prepared.cleanup_callbacks == []


def test_prepare_error_logging_failure_still_persists_prepare_error(tmp_path: Path) -> None:
    store = _RecordingOutputStore(tmp_path / "injected-store")
    adapter = _FakeAdapter(prepare_error=RuntimeError("docker unavailable"))

    with patch("swe_runner.run.execution.instance_lifecycle.logger.exception", side_effect=OSError("closed stream")):
        result = InstanceRunLifecycle(adapter, Settings(), tmp_path / "default-out", output_store=store).run(
            _instance()
        )

    assert result.success is False
    assert result.agent_result.error == "Prepare error: docker unavailable"
    assert adapter.run_calls == 0
    assert store.saved == [result]
    assert not (tmp_path / "default-out").exists()


def test_manifest_error_logging_failure_cleans_up_and_persists_manifest_error(tmp_path: Path) -> None:
    calls: list[str] = []

    def first() -> None:
        calls.append("first")

    def second() -> None:
        calls.append("second")
        raise RuntimeError("cleanup boom")

    instance = _instance()
    prepared = _prepared(instance, callbacks=[first, second])
    adapter = _FakeAdapter(prepared=prepared)
    store = _RecordingOutputStore(tmp_path / "injected-store")

    with (
        patch(
            "swe_runner.run.execution.instance_lifecycle.write_input_manifest",
            side_effect=RuntimeError("manifest boom"),
        ),
        patch("swe_runner.run.execution.instance_lifecycle.logger.exception", side_effect=OSError("broken pipe")),
        patch("swe_runner.agents.lifecycle.logger.exception", side_effect=OSError("broken pipe")),
    ):
        result = InstanceRunLifecycle(adapter, Settings(), tmp_path / "default-out", output_store=store).run(instance)

    assert result.success is False
    assert result.agent_result.error == "Input manifest error: manifest boom"
    assert adapter.run_calls == 0
    assert calls == ["second", "first"]
    assert prepared.cleanup_callbacks == []
    assert store.saved == [result]
    assert not (tmp_path / "default-out").exists()


def test_agent_error_logging_failure_finalizes_and_saves_via_injected_store(tmp_path: Path) -> None:
    cleanup = Mock()
    instance = _instance()
    prepared = _prepared(instance, callbacks=[cleanup])
    adapter = _FakeAdapter(prepared=prepared, run_error=RuntimeError("agent boom"))
    store = _RecordingOutputStore(tmp_path / "injected-store")

    with (
        patch(
            "swe_runner.run.execution.instance_lifecycle.write_input_manifest",
            return_value=tmp_path / "manifest.json",
        ),
        patch("swe_runner.run.execution.instance_lifecycle.logger.exception", side_effect=OSError("broken pipe")),
        patch("swe_runner.run.execution.finalization.patches.extract_patch", return_value=SAMPLE_DIFF),
    ):
        result = InstanceRunLifecycle(adapter, Settings(), tmp_path / "default-out", output_store=store).run(instance)

    assert result.success is False
    assert result.prediction is None
    assert result.agent_result.error == "agent boom"
    assert result.agent_result.patch == SAMPLE_DIFF
    assert result.agent_result.metadata == {
        "session_id": "sess-1",
        "input_manifest_path": str(tmp_path / "manifest.json"),
    }
    cleanup.assert_called_once_with()
    assert store.saved == [result]
    assert not (tmp_path / "default-out").exists()


def test_complete_instance_run_uses_injected_output_store_without_default_instantiation(tmp_path: Path) -> None:
    cleanup = Mock()
    prepared = _prepared(callbacks=[cleanup])
    agent_result = AgentResult(raw_output="ok", patch=None, success=True, duration_seconds=1.0)
    store = _RecordingOutputStore(tmp_path / "injected-store")

    with (
        patch("swe_runner.run.execution.finalization.patches.extract_patch", return_value=SAMPLE_DIFF),
        patch(
            "swe_runner.run.execution.complete.RunOutputStore",
            side_effect=AssertionError("should not instantiate default RunOutputStore"),
        ),
    ):
        result = complete_instance_run(
            agent_name="fake",
            prepared=prepared,
            agent_result=agent_result,
            output_dir=tmp_path / "default-out",
            output_store=store,
        )

    assert result.success is True
    assert result.prediction is not None
    assert result.prediction.model_patch == SAMPLE_DIFF
    assert store.saved == [result]
    cleanup.assert_called_once_with()
    assert not (tmp_path / "default-out").exists()


def test_complete_instance_run_defaults_to_run_output_store_when_omitted(tmp_path: Path) -> None:
    cleanup = Mock()
    prepared = _prepared(callbacks=[cleanup])
    agent_result = AgentResult(raw_output="ok", patch=None, success=True, duration_seconds=1.0)

    with patch("swe_runner.run.execution.finalization.patches.extract_patch", return_value=SAMPLE_DIFF):
        result = complete_instance_run(
            agent_name="fake",
            prepared=prepared,
            agent_result=agent_result,
            output_dir=tmp_path,
        )

    assert result.success is True
    assert (tmp_path / "results" / "inst-1.json").is_file()
    assert (tmp_path / "preds.json").is_file()
    cleanup.assert_called_once_with()


def test_lifecycle_normal_completion_forwards_injected_output_store(tmp_path: Path) -> None:
    cleanup = Mock()
    instance = _instance()
    prepared = _prepared(instance, callbacks=[cleanup])
    adapter = _FakeAdapter(prepared=prepared)
    store = _RecordingOutputStore(tmp_path / "injected-store")
    default_out = tmp_path / "default-out"

    with (
        patch(
            "swe_runner.run.execution.instance_lifecycle.write_input_manifest",
            return_value=tmp_path / "manifest.json",
        ),
        patch("swe_runner.run.execution.finalization.patches.extract_patch", return_value=SAMPLE_DIFF),
    ):
        result = InstanceRunLifecycle(adapter, Settings(), default_out, output_store=store).run(instance)

    assert result.success is True
    assert result.prediction is not None
    assert result.prediction.model_patch == SAMPLE_DIFF
    assert store.saved == [result]
    assert not (default_out / "results").exists()
    assert not (default_out / "preds.json").exists()
    cleanup.assert_called_once_with()


def test_lifecycle_post_processing_and_logging_failure_saves_via_injected_store(tmp_path: Path) -> None:
    cleanup = Mock()
    instance = _instance()
    prepared = _prepared(instance, callbacks=[cleanup])
    adapter = _FakeAdapter(prepared=prepared)
    store = _RecordingOutputStore(tmp_path / "injected-store")
    default_out = tmp_path / "default-out"

    with (
        patch(
            "swe_runner.run.execution.instance_lifecycle.write_input_manifest",
            return_value=tmp_path / "manifest.json",
        ),
        patch("swe_runner.run.execution.finalization.patches.extract_patch", side_effect=RuntimeError("git failed")),
        patch("swe_runner.run.execution.finalization.logger.exception", side_effect=OSError("disk full")),
    ):
        result = InstanceRunLifecycle(adapter, Settings(), default_out, output_store=store).run(instance)

    assert result.success is False
    assert result.prediction is None
    assert result.agent_result.error == "Post-processing error: git failed"
    assert store.saved == [result]
    assert not (default_out / "results").exists()
    cleanup.assert_called_once_with()
