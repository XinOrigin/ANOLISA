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

"""Offline unit tests for CLI selector validation and Rich error escaping."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from swe_runner import cli_commands
from swe_runner.agents import AgentEnvironmentError
from swe_runner.cli import app
from swe_runner.cli_commands import CommandUsageError, build_run_settings
from swe_runner.common.models import DatasetConfig, Settings, SWEInstance
from swe_runner.run.dataset import filter_instances


def _make_instances(count: int = 4) -> list[SWEInstance]:
    return [
        SWEInstance(
            instance_id=f"case-{idx}",
            repo="demo/repo",
            version="1.0",
            base_commit=f"commit-{idx}",
            problem_statement=f"Issue {idx}",
            patch="",
            test_patch="",
        )
        for idx in range(count)
    ]


def _build_settings(
    tmp_path: Path,
    *,
    instance_id: str | None = None,
    timeout: int = 120,
    step_limit: int = 0,
    workers: int = 1,
    temperature: float | None = None,
) -> Settings:
    return build_run_settings(
        agent="cosh",
        subset="lite",
        split="test",
        output=tmp_path,
        timeout=timeout,
        step_limit=step_limit,
        slice_range=None,
        filter_regex=None,
        instance_id=instance_id,
        workers=workers,
        docker_pull_registry=None,
        use_skill=False,
        tokenless=False,
        per_case_prompt=False,
        temperature=temperature,
    )


def test_filter_instances_respects_explicit_empty_instance_ids() -> None:
    instances = _make_instances(4)
    assert filter_instances(instances, DatasetConfig(instance_ids=[])) == []
    assert [item.instance_id for item in filter_instances(instances, DatasetConfig(instance_ids=None))] == [
        "case-0",
        "case-1",
        "case-2",
        "case-3",
    ]


@pytest.mark.parametrize("raw", ["", "   ", " , , "])
def test_build_run_settings_rejects_empty_instance_id_list(tmp_path: Path, raw: str) -> None:
    with pytest.raises(CommandUsageError, match=r"^--instance-id contains no instance IDs$"):
        _build_settings(tmp_path, instance_id=raw)


def test_build_run_settings_normalizes_and_deduplicates_instance_ids(tmp_path: Path) -> None:
    settings = _build_settings(tmp_path, instance_id="case-2, , case-1, case-2,")
    assert settings.dataset.instance_ids == ["case-2", "case-1"]


def test_build_run_settings_wraps_validation_errors_as_command_usage_error(tmp_path: Path) -> None:
    with pytest.raises(CommandUsageError, match="workers:"):
        _build_settings(tmp_path, workers=0)

    with pytest.raises(CommandUsageError, match="temperature:"):
        _build_settings(tmp_path, temperature=3.0)

    with pytest.raises(CommandUsageError, match="timeout:"):
        _build_settings(tmp_path, timeout=0)

    with pytest.raises(CommandUsageError, match="step_limit:"):
        _build_settings(tmp_path, step_limit=-1)


@pytest.mark.parametrize(
    ("extra_args", "expected_snippet"),
    [
        (["--instance-id", ""], "--instance-id contains no instance IDs"),
        (["--instance-id", " , "], "--instance-id contains no instance IDs"),
        (["--workers", "0"], "workers"),
        (["--temperature", "3.0"], "temperature"),
        (["--timeout", "0"], "timeout"),
        (["--step-limit=-1"], "step_limit"),
    ],
)
def test_cli_run_rejects_invalid_selectors_and_settings_before_side_effects(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    extra_args: list[str],
    expected_snippet: str,
) -> None:
    def _fail_setup_logging(*args: object, **kwargs: object) -> None:
        raise AssertionError("setup_logging must not be called on invalid CLI settings")

    def _fail_run_session(*args: object, **kwargs: object) -> object:
        raise AssertionError("RunSession must not be instantiated on invalid CLI settings")

    monkeypatch.setattr(cli_commands, "setup_logging", _fail_setup_logging)
    monkeypatch.setattr(cli_commands, "RunSession", _fail_run_session)

    out = tmp_path / "out"
    result = CliRunner().invoke(
        app,
        ["run", "--agent", "cosh", "--output", str(out), *extra_args],
        catch_exceptions=False,
    )

    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "Error:" in result.output
    assert expected_snippet in result.output
    assert not out.exists()


@pytest.mark.parametrize("bad_agent", ["[/]bad", "[bold]bad"])
def test_cli_run_escapes_rich_markup_in_usage_error_messages(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_agent: str,
) -> None:
    def _fail_setup_logging(*args: object, **kwargs: object) -> None:
        raise AssertionError("setup_logging must not be called on invalid CLI settings")

    def _fail_run_session(*args: object, **kwargs: object) -> object:
        raise AssertionError("RunSession must not be instantiated on invalid CLI settings")

    monkeypatch.setattr(cli_commands, "setup_logging", _fail_setup_logging)
    monkeypatch.setattr(cli_commands, "RunSession", _fail_run_session)

    out = tmp_path / "out"
    result = CliRunner().invoke(
        app,
        ["run", "--agent", bad_agent, "--tokenless", "--output", str(out)],
        catch_exceptions=False,
    )

    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "Error:" in result.output
    assert bad_agent in result.output
    assert not out.exists()


@pytest.mark.parametrize(
    ("exc_cls", "detail", "expected_prefix"),
    [
        (AgentEnvironmentError, "[/]docker", "Environment check failed:"),
        (AgentEnvironmentError, "[bold]docker", "Environment check failed:"),
        (KeyError, "[/]agent", "Error:"),
        (KeyError, "[bold]agent", "Error:"),
    ],
)
def test_cli_run_escapes_rich_markup_in_environment_and_key_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc_cls: type[Exception],
    detail: str,
    expected_prefix: str,
) -> None:
    class _FailingSession:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def execute(self) -> object:
            raise exc_cls(detail)

    def _noop_setup_logging(*args: object, **kwargs: object) -> None:
        pass

    monkeypatch.setattr(cli_commands, "setup_logging", _noop_setup_logging)
    monkeypatch.setattr(cli_commands, "RunSession", _FailingSession)

    result = CliRunner().invoke(
        app,
        ["run", "--agent", "cosh", "--output", str(tmp_path / "out")],
        catch_exceptions=False,
    )

    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert expected_prefix in result.output
    assert detail in result.output


@pytest.mark.parametrize("bad_name", ["[/]missing.json", "[bold]missing.json"])
def test_cli_evaluate_escapes_rich_markup_in_error_messages(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_name: str,
) -> None:
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        app,
        ["evaluate", "--predictions", bad_name],
        catch_exceptions=False,
    )

    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "Error:" in result.output
    assert str(Path(bad_name)) in result.output


@pytest.mark.parametrize("bad_name", ["[/]missing.json", "[bold]missing.json"])
def test_cli_analyze_traces_escapes_rich_markup_in_error_messages(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_name: str,
) -> None:
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        app,
        ["analyze-traces", "--dry-run", "--run-metadata", bad_name],
        catch_exceptions=False,
    )

    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "Error:" in result.output
    assert str(Path(bad_name)) in result.output


@pytest.mark.parametrize("bad_dir", ["[/]missing", "[bold]missing"])
def test_cli_token_report_escapes_rich_markup_in_error_messages(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_dir: str,
) -> None:
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "report.json"
    result = CliRunner().invoke(
        app,
        ["token-report", "--profiles-dir", bad_dir, "--arm", "a-baseline", "--output", str(out)],
        catch_exceptions=False,
    )

    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "Error:" in result.output
    assert str(Path(bad_dir)) in result.output
    assert not out.exists()
