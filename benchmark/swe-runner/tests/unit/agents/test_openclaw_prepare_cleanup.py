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

"""Rollback and atomicity guarantees for OpenClaw preparation, profiles, and sandboxes."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from swe_runner.agents import AgentEnvironmentError
from swe_runner.agents.openclaw.adapter import OpenClawAdapter
from swe_runner.agents.openclaw.profile import OpenClawCaseProfile, OpenClawCaseProfileManager, _profile_name
from swe_runner.agents.openclaw.sandbox import OpenClawSandboxManager
from swe_runner.common.commands import CommandResult
from swe_runner.common.models import AgentConfig, OutputConfig, Settings, SWEInstance

_ADAPTER_MOD = "swe_runner.agents.openclaw.adapter"
_PROFILE_MOD = "swe_runner.agents.openclaw.profile"
_SANDBOX_MOD = "swe_runner.agents.openclaw.sandbox"


@dataclass
class _PrepareHarness:
    adapter: OpenClawAdapter
    instance: SWEInstance
    settings: Settings
    workspace_root: Path
    link_root: Path
    sandbox_manager: MagicMock
    cleanup_order: list[str]
    created_profiles: list[OpenClawCaseProfile]


@contextlib.contextmanager
def _openclaw_prepare_harness(
    tmp_path: Path,
    *,
    fail_boundary: str | None = None,
    error: BaseException | None = None,
    rollback_error: BaseException | None = None,
    logger_fails: bool = False,
) -> Iterator[_PrepareHarness]:
    base_config = tmp_path / "base-openclaw.json"
    base_config.write_text('{"agents": {"list": [{"id": "main"}]}}', encoding="utf-8")
    workspace_root = tmp_path / "workspace"
    repo_dir = workspace_root / "repo"
    link_root = tmp_path / "home"
    link_root.mkdir()
    instance = SWEInstance(
        instance_id="django__django-13448", repo="django/django", version="1", base_commit="abc123",
        problem_statement="Fix the issue", patch="", test_patch="",
    )
    settings = Settings(
        agent=AgentConfig(name="openclaw", timeout=1800, step_limit=200, workers=1, base_config=base_config),
        output=OutputConfig(output_dir=tmp_path / "run"),
    )
    cleanup_order: list[str] = []
    created_profiles: list[OpenClawCaseProfile] = []
    orig_rmtree = shutil.rmtree
    orig_prepare = OpenClawCaseProfileManager.prepare
    orig_cleanup_link = OpenClawCaseProfileManager.cleanup_link

    def fake_prepare_workspace(*args: object, **kwargs: object) -> Path:
        repo_dir.mkdir(parents=True, exist_ok=True)
        (repo_dir / "partial.txt").write_text("partial checkout", encoding="utf-8")
        if fail_boundary == "prepare_workspace_from_image" and error is not None:
            raise error
        return repo_dir

    def spy_rmtree(path: Path, ignore_errors: bool = False) -> None:
        if path == workspace_root:
            cleanup_order.append("workspace")
        orig_rmtree(path, ignore_errors=ignore_errors)

    def spy_prepare(self_mgr: OpenClawCaseProfileManager, instance_id: str) -> OpenClawCaseProfile:
        if fail_boundary == "profile_manager.prepare" and error is not None:
            raise error
        profile = orig_prepare(self_mgr, instance_id)
        created_profiles.append(profile)
        return profile

    def spy_cleanup_link(self_mgr: OpenClawCaseProfileManager, profile: OpenClawCaseProfile) -> None:
        cleanup_order.append("profile_link")
        orig_cleanup_link(self_mgr, profile)

    sandbox_manager = MagicMock()
    if fail_boundary == "sandbox_manager.configure" and error is not None:
        sandbox_manager.configure.side_effect = error

    def remove_sandbox(agent_id: str) -> None:
        assert agent_id == instance.instance_id
        cleanup_order.append("sandbox")
        if rollback_error is not None:
            raise rollback_error

    sandbox_manager.remove_agent_containers.side_effect = remove_sandbox
    adapter = OpenClawAdapter(base_config_path=base_config, profile_link_root=link_root)

    with contextlib.ExitStack() as stack:
        stack.enter_context(patch(f"{_ADAPTER_MOD}.default_workspace_root", return_value=workspace_root))
        stack.enter_context(patch(f"{_ADAPTER_MOD}.prepare_workspace_from_image", side_effect=fake_prepare_workspace))
        rev_err = error if fail_boundary == "get_git_revision" else None
        stack.enter_context(patch(f"{_ADAPTER_MOD}.get_git_revision", side_effect=rev_err, return_value="base-rev"))
        stack.enter_context(patch(f"{_ADAPTER_MOD}.build_openclaw_prompt", return_value="fix bug"))
        stack.enter_context(patch(f"{_ADAPTER_MOD}.shutil.rmtree", side_effect=spy_rmtree))
        stack.enter_context(patch.object(OpenClawCaseProfileManager, "prepare", autospec=True, side_effect=spy_prepare))
        stack.enter_context(
            patch.object(OpenClawCaseProfileManager, "cleanup_link", autospec=True, side_effect=spy_cleanup_link)
        )
        stack.enter_context(patch(f"{_ADAPTER_MOD}.OpenClawSandboxManager", return_value=sandbox_manager))
        if fail_boundary == "PreparedAgentRun":
            stack.enter_context(patch(f"{_ADAPTER_MOD}.PreparedAgentRun", side_effect=error))
        if logger_fails:
            stack.enter_context(patch(f"{_ADAPTER_MOD}.logger.exception", side_effect=KeyboardInterrupt("log failed")))
        yield _PrepareHarness(
            adapter, instance, settings, workspace_root, link_root, sandbox_manager, cleanup_order, created_profiles
        )


def _setup_existing_profile(
    tmp_path: Path, *, keep_link: bool = False
) -> tuple[OpenClawCaseProfileManager, Path, OpenClawCaseProfile, Path]:
    base_config = tmp_path / "base-openclaw.json"
    base_config.write_bytes(b'{"provider":"original"}')
    link_root = tmp_path / "links"
    link_root.mkdir()
    manager = OpenClawCaseProfileManager(
        output_dir=tmp_path / "runs", base_config_path=base_config, profile_link_root=link_root
    )
    original = manager.prepare("case-1")
    session = original.directory / "agents" / "main" / "sessions" / "history.jsonl"
    session.parent.mkdir(parents=True)
    session.write_bytes(b'{"role":"assistant","content":"original result"}\n')
    if not keep_link:
        manager.cleanup_link(original)
    return manager, base_config, original, session


def _patch_profile_rename(
    monkeypatch: pytest.MonkeyPatch,
    profile_dir: Path,
    *,
    staged_error: BaseException,
    restore_error: BaseException | None = None,
) -> None:
    orig_rename = Path.rename

    def fail_rename(self_path: Path, target: str | os.PathLike[str]) -> Path:
        if Path(target) == profile_dir:
            if self_path.name == "new":
                raise staged_error
            if self_path.name == "previous" and restore_error is not None:
                raise restore_error
        return orig_rename(self_path, target)

    monkeypatch.setattr(Path, "rename", fail_rename)


def _make_recreate_error(kind: str) -> BaseException:
    if kind == "called_process_error":
        return subprocess.CalledProcessError(returncode=1, cmd=["openclaw"])
    if kind == "timeout":
        return subprocess.TimeoutExpired(cmd=["openclaw"], timeout=120)
    return KeyboardInterrupt("recreate interrupted")


def _make_stale_error(kind: str) -> BaseException:
    return RuntimeError("docker daemon unreachable") if kind == "runtime_error" else KeyboardInterrupt("interrupted")


def _make_prior_config_manager(tmp_path: Path) -> tuple[Path, str, OpenClawSandboxManager]:
    config_path = tmp_path / "openclaw.json"
    prior_text = json.dumps({"agents": {"list": [{"id": "prior"}]}}, indent=2)
    config_path.write_text(prior_text, encoding="utf-8")
    return config_path, prior_text, OpenClawSandboxManager(config_path=config_path, profile="profile-1")


@pytest.mark.parametrize(
    "boundary",
    [
        "prepare_workspace_from_image", "get_git_revision", "profile_manager.prepare",
        "sandbox_manager.configure", "PreparedAgentRun",
    ],
)
@pytest.mark.parametrize("error_type", [RuntimeError, KeyboardInterrupt])
def test_prepare_rolls_back_each_failure_boundary(
    tmp_path: Path, boundary: str, error_type: type[BaseException]
) -> None:
    error = error_type(f"controlled failure at {boundary}")
    with (
        _openclaw_prepare_harness(tmp_path, fail_boundary=boundary, error=error) as harness,
        pytest.raises(error_type) as caught,
    ):
        harness.adapter.prepare(harness.instance, harness.settings)

    assert caught.value is error
    assert not harness.workspace_root.exists()
    if boundary in {"prepare_workspace_from_image", "get_git_revision", "profile_manager.prepare"}:
        assert harness.cleanup_order == ["workspace"]
        harness.sandbox_manager.remove_agent_containers.assert_not_called()
        assert list(harness.link_root.iterdir()) == []
    elif boundary == "sandbox_manager.configure":
        assert harness.cleanup_order == ["profile_link", "workspace"]
        harness.sandbox_manager.remove_agent_containers.assert_not_called()
        assert not harness.created_profiles[0].link_path.is_symlink()
    else:
        assert harness.cleanup_order == ["sandbox", "profile_link", "workspace"]
        harness.sandbox_manager.remove_agent_containers.assert_called_once_with(harness.instance.instance_id)
        assert not harness.created_profiles[0].link_path.is_symlink()


@pytest.mark.parametrize("primary_type", [RuntimeError, KeyboardInterrupt])
@pytest.mark.parametrize("rollback_error_type", [RuntimeError, KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize("logger_fails", [False, True])
def test_prepare_rollback_and_logger_failures_never_replace_primary_error(
    tmp_path: Path,
    primary_type: type[BaseException],
    rollback_error_type: type[BaseException],
    logger_fails: bool,
) -> None:
    primary = primary_type("primary prepare failure")
    rb_err = rollback_error_type("sandbox rollback failure")
    with (
        _openclaw_prepare_harness(
            tmp_path, fail_boundary="PreparedAgentRun", error=primary, rollback_error=rb_err, logger_fails=logger_fails
        ) as harness,
        pytest.raises(primary_type) as caught,
    ):
        harness.adapter.prepare(harness.instance, harness.settings)

    assert caught.value is primary
    assert harness.cleanup_order == ["sandbox", "profile_link", "workspace"]
    assert not harness.workspace_root.exists()
    assert not harness.created_profiles[0].link_path.is_symlink()


def test_prepare_success_hands_off_cleanup_callbacks_in_lifo_order_once(tmp_path: Path) -> None:
    with _openclaw_prepare_harness(tmp_path) as harness:
        prepared = harness.adapter.prepare(harness.instance, harness.settings)
        assert harness.cleanup_order == []
        assert harness.workspace_root.exists()
        assert harness.created_profiles[0].link_path.is_symlink()
        harness.sandbox_manager.remove_agent_containers.assert_not_called()

        prepared.cleanup()
        prepared.cleanup()

    assert harness.cleanup_order == ["sandbox", "profile_link", "workspace"]
    harness.sandbox_manager.remove_agent_containers.assert_called_once_with(harness.instance.instance_id)
    assert not harness.workspace_root.exists()
    assert not harness.created_profiles[0].link_path.is_symlink()


@pytest.mark.parametrize("keep_link", [False, True], ids=["new-link", "preexisting-link"])
def test_profile_install_keyboard_interrupt_restores_previous_and_respects_link_ownership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keep_link: bool
) -> None:
    manager, base_config, original, session = _setup_existing_profile(tmp_path, keep_link=keep_link)
    base_config.write_bytes(b'{"provider":"replacement"}')
    before = session.read_bytes()
    error = KeyboardInterrupt("interrupted during profile rename")
    _patch_profile_rename(monkeypatch, original.directory, staged_error=error)

    with pytest.raises(KeyboardInterrupt) as caught:
        manager.prepare("case-1")

    assert caught.value is error
    assert session.read_bytes() == before
    assert original.config_path.read_bytes() == b'{"provider":"original"}'
    if keep_link:
        assert original.link_path.is_symlink()
        assert original.link_path.resolve() == original.directory.resolve()
    else:
        assert not original.link_path.is_symlink()
    assert list((tmp_path / "runs").glob(".profile-*")) == []


@pytest.mark.parametrize("primary_type", [OSError, KeyboardInterrupt])
@pytest.mark.parametrize("secondary_type", [OSError, KeyboardInterrupt])
@pytest.mark.parametrize("logger_fails", [False, True])
def test_profile_install_secondary_rollback_failure_preserves_primary_unlinks_link_and_retains_backup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    primary_type: type[BaseException],
    secondary_type: type[BaseException],
    logger_fails: bool,
) -> None:
    manager, base_config, original, session = _setup_existing_profile(tmp_path, keep_link=False)
    base_config.write_bytes(b'{"provider":"replacement"}')
    before = session.read_bytes()
    primary = primary_type("primary staged rename failure")
    secondary = secondary_type("secondary restore rename failure")
    _patch_profile_rename(monkeypatch, original.directory, staged_error=primary, restore_error=secondary)

    log_exc = KeyboardInterrupt("logger.exception failed") if logger_fails else None
    log_err = KeyboardInterrupt("logger.error failed") if logger_fails else None
    with (
        patch(f"{_PROFILE_MOD}.logger.exception", side_effect=log_exc),
        patch(f"{_PROFILE_MOD}.logger.error", side_effect=log_err),
        pytest.raises(primary_type) as caught,
    ):
        manager.prepare("case-1")

    assert caught.value is primary
    assert not original.link_path.is_symlink()
    assert not os.path.lexists(original.directory)
    backups = list((tmp_path / "runs").glob(".profile-*"))
    assert len(backups) == 1
    backup_previous = backups[0] / "previous"
    assert (backup_previous / "openclaw.json").read_bytes() == b'{"provider":"original"}'
    assert (backup_previous / "agents" / "main" / "sessions" / "history.jsonl").read_bytes() == before


def test_profile_install_replaces_dangling_symlink_at_profile_dir(tmp_path: Path) -> None:
    base_config = tmp_path / "base-openclaw.json"
    base_config.write_bytes(b'{"provider":"fresh"}')
    link_root = tmp_path / "links"
    link_root.mkdir()
    output_dir = tmp_path / "runs"
    profile_dir = output_dir / "openclaw-profiles" / "case-1"
    profile_dir.parent.mkdir(parents=True)
    profile_dir.symlink_to(tmp_path / "missing-target", target_is_directory=True)
    assert os.path.lexists(profile_dir)
    assert not profile_dir.exists()

    manager = OpenClawCaseProfileManager(
        output_dir=output_dir, base_config_path=base_config, profile_link_root=link_root
    )
    installed = manager.prepare("case-1")

    assert installed.directory == profile_dir.resolve()
    assert installed.directory.is_dir()
    assert not installed.directory.is_symlink()
    assert installed.config_path.read_bytes() == b'{"provider":"fresh"}'
    assert installed.link_path.is_symlink()
    assert installed.link_path.resolve() == installed.directory.resolve()
    assert list(output_dir.glob(".profile-*")) == []

    redone = manager.prepare("case-1")
    assert redone == installed
    assert redone.name == installed.name
    assert redone.link_path == installed.link_path
    assert list(link_root.iterdir()) == [installed.link_path]


def test_profile_install_replaces_self_loop_symlink_at_profile_dir(tmp_path: Path) -> None:
    base_config = tmp_path / "base-openclaw.json"
    base_config.write_bytes(b'{"provider":"fresh"}')
    link_root = tmp_path / "links"
    link_root.mkdir()
    output_dir = tmp_path / "runs"
    profile_dir = output_dir / "openclaw-profiles" / "case-1"
    profile_dir.parent.mkdir(parents=True)
    profile_dir.symlink_to(profile_dir, target_is_directory=True)
    assert os.path.lexists(profile_dir)

    manager = OpenClawCaseProfileManager(
        output_dir=output_dir, base_config_path=base_config, profile_link_root=link_root
    )
    installed = manager.prepare("case-1")

    assert installed.directory == profile_dir.resolve()
    assert installed.directory.is_dir()
    assert not installed.directory.is_symlink()
    assert installed.config_path.read_bytes() == b'{"provider":"fresh"}'
    assert installed.link_path.is_symlink()
    assert installed.link_path.resolve() == installed.directory.resolve()
    assert list(output_dir.glob(".profile-*")) == []


def test_profile_install_rejects_foreign_link_targeting_same_dead_path_as_dangling_profile(tmp_path: Path) -> None:
    base_config = tmp_path / "base-openclaw.json"
    base_config.write_bytes(b'{"provider":"fresh"}')
    link_root = tmp_path / "links"
    link_root.mkdir()
    output_dir = tmp_path / "runs"
    profile_dir = output_dir / "openclaw-profiles" / "case-1"
    profile_dir.parent.mkdir(parents=True)
    dead_target = tmp_path / "shared-dead-target"
    profile_dir.symlink_to(dead_target, target_is_directory=True)

    foreign_link = link_root / f".openclaw-{_profile_name('case-1', profile_dir)}"
    foreign_link.symlink_to(dead_target, target_is_directory=True)

    manager = OpenClawCaseProfileManager(
        output_dir=output_dir, base_config_path=base_config, profile_link_root=link_root
    )
    with pytest.raises(AgentEnvironmentError, match="already exists for another target"):
        manager.prepare("case-1")

    assert os.readlink(foreign_link) == str(dead_target)
    assert os.readlink(profile_dir) == str(dead_target)
    assert list(output_dir.glob(".profile-*")) == []


def test_profile_install_link_unlink_and_scratch_cleanup_failures_never_mask_primary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager, base_config, original, session = _setup_existing_profile(tmp_path, keep_link=False)
    base_config.write_bytes(b'{"provider":"replacement"}')
    before = session.read_bytes()
    orig_unlink = Path.unlink
    primary = KeyboardInterrupt("primary install interrupt")
    _patch_profile_rename(monkeypatch, original.directory, staged_error=primary)

    def fail_link_unlink(self_path: Path, missing_ok: bool = False) -> None:
        if self_path == original.link_path:
            raise PermissionError("link unlink denied")
        orig_unlink(self_path, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", fail_link_unlink)
    with (
        patch(f"{_PROFILE_MOD}.shutil.rmtree", side_effect=KeyboardInterrupt("rmtree failed")),
        patch(f"{_PROFILE_MOD}.logger.exception", side_effect=OSError("log failed")),
        patch(f"{_PROFILE_MOD}.logger.warning", side_effect=OSError("warn failed")),
        pytest.raises(KeyboardInterrupt) as caught,
    ):
        manager.prepare("case-1")

    assert caught.value is primary
    assert session.read_bytes() == before
    assert original.config_path.read_bytes() == b'{"provider":"original"}'


@pytest.mark.parametrize("recreate_kind", ["called_process_error", "timeout", "keyboard_interrupt"])
def test_remove_agent_containers_cleans_stale_containers_when_recreate_fails(
    tmp_path: Path, recreate_kind: str
) -> None:
    recreate_error = _make_recreate_error(recreate_kind)
    manager = OpenClawSandboxManager(config_path=tmp_path / "openclaw.json", profile="profile-1", cli_path="openclaw")
    commands: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> CommandResult:
        commands.append(cmd)
        if cmd[3:5] == ["sandbox", "recreate"]:
            raise recreate_error
        stdout = "stale-1\nstale-2\n" if cmd[:2] == ["docker", "ps"] else ""
        return CommandResult(args=tuple(cmd), returncode=0, stdout=stdout, stderr="")

    with (
        patch(f"{_SANDBOX_MOD}.run_command", side_effect=fake_run),
        pytest.raises(type(recreate_error)) as caught,
    ):
        manager.remove_agent_containers("case-1")

    assert caught.value is recreate_error
    assert ["docker", "ps", "-aq", "--filter", "label=openclaw.sessionKey=agent:case-1:main"] in commands
    assert ["docker", "rm", "-f", "stale-1", "stale-2"] in commands


@pytest.mark.parametrize("recreate_kind", ["called_process_error", "timeout", "keyboard_interrupt"])
@pytest.mark.parametrize("stale_kind", ["runtime_error", "keyboard_interrupt"])
@pytest.mark.parametrize("logger_fails", [False, True])
def test_remove_agent_containers_preserves_primary_error_when_stale_cleanup_also_fails(
    tmp_path: Path, recreate_kind: str, stale_kind: str, logger_fails: bool
) -> None:
    recreate_error = _make_recreate_error(recreate_kind)
    stale_error = _make_stale_error(stale_kind)
    manager = OpenClawSandboxManager(config_path=tmp_path / "openclaw.json", profile="profile-1", cli_path="openclaw")
    log_err = KeyboardInterrupt("logger failed") if logger_fails else None
    with (
        patch(f"{_SANDBOX_MOD}.run_command", side_effect=recreate_error),
        patch.object(manager, "remove_stale_agent_containers", side_effect=stale_error) as mock_stale,
        patch(f"{_SANDBOX_MOD}.logger.exception", side_effect=log_err),
        pytest.raises(type(recreate_error)) as caught,
    ):
        manager.remove_agent_containers("case-1")

    assert caught.value is recreate_error
    mock_stale.assert_called_once_with("case-1")


def test_remove_agent_containers_runs_stale_cleanup_once_on_recreate_success(tmp_path: Path) -> None:
    manager = OpenClawSandboxManager(config_path=tmp_path / "openclaw.json", profile="profile-1", cli_path="openclaw")
    ok = CommandResult(args=("openclaw",), returncode=0, stdout="", stderr="")
    with (
        patch(f"{_SANDBOX_MOD}.run_command", return_value=ok),
        patch.object(manager, "remove_stale_agent_containers") as mock_stale,
    ):
        manager.remove_agent_containers("case-1")

    mock_stale.assert_called_once_with("case-1")


@pytest.mark.parametrize("error_type", [OSError, KeyboardInterrupt])
def test_write_config_cleans_temp_file_and_preserves_prior_config_on_replace_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error_type: type[BaseException]
) -> None:
    config_path, prior_text, manager = _make_prior_config_manager(tmp_path)
    error = error_type("atomic replace failed")
    orig_replace = Path.replace
    seen_temp_names: list[str] = []

    def fail_replace(self_path: Path, target: str | os.PathLike[str]) -> Path:
        if self_path.parent == config_path.parent and self_path.suffix == ".tmp":
            seen_temp_names.append(self_path.name)
            raise error
        return orig_replace(self_path, target)

    monkeypatch.setattr(Path, "replace", fail_replace)
    with pytest.raises(error_type) as caught:
        manager._write_config({"agents": {"list": [{"id": "next"}]}})

    assert caught.value is error
    assert len(seen_temp_names) == 1
    assert seen_temp_names[0].startswith(f".{config_path.name}.")
    assert config_path.read_text(encoding="utf-8") == prior_text
    assert [path.name for path in config_path.parent.iterdir()] == ["openclaw.json"]


def test_write_config_serializes_before_touching_disk(tmp_path: Path) -> None:
    config_path = tmp_path / "not-created" / "openclaw.json"
    manager = OpenClawSandboxManager(config_path=config_path, profile="profile-1")

    with pytest.raises(TypeError):
        manager._write_config({"bad": object()})

    assert not config_path.parent.exists()


@pytest.mark.parametrize("unlink_error_type", [PermissionError, KeyboardInterrupt])
def test_write_config_unlink_failure_does_not_mask_primary_replace_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, unlink_error_type: type[BaseException]
) -> None:
    config_path, prior_text, manager = _make_prior_config_manager(tmp_path)
    primary = KeyboardInterrupt("replace interrupted")
    orig_replace = Path.replace
    orig_unlink = Path.unlink
    unlink_attempted = False

    def fail_replace(self_path: Path, target: str | os.PathLike[str]) -> Path:
        if self_path.suffix == ".tmp" and self_path.parent == config_path.parent:
            raise primary
        return orig_replace(self_path, target)

    def fail_unlink(self_path: Path, missing_ok: bool = False) -> None:
        nonlocal unlink_attempted
        if self_path.suffix == ".tmp" and self_path.parent == config_path.parent:
            unlink_attempted = True
            raise unlink_error_type("cannot unlink temp file")
        orig_unlink(self_path, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "replace", fail_replace)
    monkeypatch.setattr(Path, "unlink", fail_unlink)
    with pytest.raises(KeyboardInterrupt) as caught:
        manager._write_config({"agents": {"list": [{"id": "next"}]}})

    assert caught.value is primary
    assert unlink_attempted
    assert config_path.read_text(encoding="utf-8") == prior_text


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_write_config_preserves_existing_file_mode_and_uses_private_mode_for_new_file(tmp_path: Path) -> None:
    config_path, _, manager = _make_prior_config_manager(tmp_path)
    config_path.chmod(0o640)

    manager._write_config({"agents": {"list": [{"id": "next"}]}})

    assert stat.S_IMODE(config_path.stat().st_mode) == 0o640
    assert [path.name for path in config_path.parent.iterdir()] == ["openclaw.json"]

    new_config_path = tmp_path / "fresh" / "openclaw.json"
    OpenClawSandboxManager(config_path=new_config_path, profile="profile-1")._write_config({"agents": {}})

    assert stat.S_IMODE(new_config_path.stat().st_mode) == 0o600
    assert [path.name for path in new_config_path.parent.iterdir()] == ["openclaw.json"]


def test_write_config_atomically_replaces_config_with_no_leftover_tmp_files(tmp_path: Path) -> None:
    config_path, _, manager = _make_prior_config_manager(tmp_path)
    expected: dict[str, object] = {"agents": {"list": [{"id": "next"}]}}

    manager._write_config(expected)

    assert json.loads(config_path.read_text(encoding="utf-8")) == expected
    assert [path.name for path in config_path.parent.iterdir()] == ["openclaw.json"]
