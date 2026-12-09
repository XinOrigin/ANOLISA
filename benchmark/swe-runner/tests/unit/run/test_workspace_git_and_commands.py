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

"""Unit tests for workspace commands, git env isolation, patch extraction, and excludes."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from swe_runner.common.commands import CommandResult, run_command
from swe_runner.run.workspace.git import (
    GitCommandError,
    cached_diff,
    get_git_revision,
    get_git_status_porcelain,
    run_git,
)
from swe_runner.run.workspace.patches import extract_patch
from swe_runner.run.workspace.repo_excludes import REPO_EXCLUDE_RULES, install_repo_exclude_rules


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True)


def _init_repo(repo: Path, *, filename: str = "foo.py", content: str = "print('old')\n") -> str:
    repo.mkdir(parents=True, exist_ok=True)
    for cmd in (("init",), ("config", "user.email", "t@e.com"), ("config", "user.name", "T")):
        _git(repo, *cmd)
    (repo / filename).write_text(content, encoding="utf-8")
    _git(repo, "add", filename)
    _git(repo, "commit", "-m", "initial")
    rev = get_git_revision(repo)
    assert rev is not None
    return rev


def test_run_command_preserve_newlines_handles_none_streams_and_cwd() -> None:
    with patch("swe_runner.common.commands.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(stdout=b"a\r\nb\r", stderr=None, returncode=0)
        result = run_command(["git", "diff"], cwd=Path("/tmp/work"), preserve_newlines=True)
    assert result.stdout == "a\r\nb\r" and result.stderr == ""
    mock_run.assert_called_once_with(["git", "diff"], cwd="/tmp/work", capture_output=True, timeout=None, check=False)


@pytest.mark.parametrize("preserve_newlines", [False, True])
def test_run_command_forwards_env_only_when_provided(preserve_newlines: bool) -> None:
    custom_env = {"CUSTOM_VAR": "value"}
    with patch("swe_runner.common.commands.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(stdout=b"ok" if preserve_newlines else "ok", stderr=None, returncode=0)
        run_command(["echo", "hi"], preserve_newlines=preserve_newlines, env=custom_env)
        assert mock_run.call_args.kwargs["env"] == {"CUSTOM_VAR": "value"}
        assert mock_run.call_args.kwargs["env"] is not custom_env
        mock_run.reset_mock()
        run_command(["echo", "hi"], preserve_newlines=preserve_newlines)
        assert "env" not in mock_run.call_args.kwargs


@pytest.mark.parametrize("bad_timeout", [-0.1, float("nan"), float("inf"), True])
def test_run_command_rejects_invalid_timeout(bad_timeout: float) -> None:
    with patch("swe_runner.common.commands.subprocess.run") as mock_run, pytest.raises(ValueError, match="timeout"):
        run_command(["echo", "hi"], timeout=bad_timeout)
    mock_run.assert_not_called()


def test_run_git_isolates_work_dir_and_omits_env_when_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    git_vars = (
        "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_SUPER_PREFIX", "GIT_DIFF_OPTS",
        "GIT_EXTERNAL_DIFF", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
    )
    for var in git_vars:
        monkeypatch.delenv(var, raising=False)
    with patch("swe_runner.run.workspace.git.run_command") as mock_run:
        mock_run.return_value = CommandResult(args=(), returncode=0, stdout="", stderr="")
        run_git(["status"], work_dir=Path("/tmp/repo"))
    assert "env" not in mock_run.call_args.kwargs

    for var, val in (("GIT_DIR", "/other/.git"), ("GIT_WORK_TREE", "/other"), ("GIT_DIFF_OPTS", "--no-prefix")):
        monkeypatch.setenv(var, val)
    monkeypatch.setenv("KEEP_ME", "ok")
    with patch("swe_runner.run.workspace.git.run_command") as mock_run:
        mock_run.return_value = CommandResult(args=(), returncode=0, stdout="", stderr="")
        run_git(["status"], work_dir=Path("/tmp/repo"))
    passed = mock_run.call_args.kwargs["env"]
    assert passed["KEEP_ME"] == "ok" and not ({"GIT_DIR", "GIT_WORK_TREE", "GIT_DIFF_OPTS"} & passed.keys())

    explicit = {"PATH": "/usr/bin", "GIT_DIR": "/bad", "EXTRA": "1"}
    with patch("swe_runner.run.workspace.git.run_command") as mock_run:
        mock_run.return_value = CommandResult(args=(), returncode=0, stdout="", stderr="")
        run_git(["status"], work_dir=Path("/tmp/repo"), env=explicit)
    assert mock_run.call_args.kwargs["env"] == {"PATH": "/usr/bin", "EXTRA": "1"}
    assert explicit["GIT_DIR"] == "/bad"


def test_get_git_status_porcelain_preserves_leading_xy_columns() -> None:
    with patch("swe_runner.run.workspace.git.run_command") as mock_run:
        mock_run.return_value = CommandResult(args=(), returncode=0, stdout=" M foo.py\n?? bar.py\n", stderr="")
        assert get_git_status_porcelain(Path("/tmp/repo")) == " M foo.py\n?? bar.py"
        mock_run.return_value = CommandResult(args=(), returncode=0, stdout="\n", stderr="")
        assert get_git_status_porcelain(Path("/tmp/repo")) == ""


def test_cached_diff_and_extract_patch_resist_prefix_configs_and_git_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = tmp_path / "other"
    _init_repo(other, filename="unrelated.py", content="X = 1\n")
    repo = tmp_path / "target"
    base_rev = _init_repo(repo)
    for key in ("diff.noprefix", "diff.mnemonicPrefix", "diff.relative"):
        _git(repo, "config", key, "true")
    (repo / "foo.py").write_text("print('fixed')\n", encoding="utf-8")
    (repo / "test_fix.py").write_text("print('scratch')\n", encoding="utf-8")

    with monkeypatch.context() as mp:
        mp.setenv("GIT_DIR", str(other / ".git"))
        mp.setenv("GIT_WORK_TREE", str(other))
        mp.setenv("GIT_DIFF_OPTS", "--no-prefix")
        patch_text = extract_patch(work_dir=repo, base_revision=f"  {base_rev}\n")

    assert patch_text is not None and "diff --git a/foo.py b/foo.py" in patch_text and "+print('fixed')" in patch_text
    assert "test_fix.py" not in patch_text and "unrelated.py" not in patch_text

    clean = tmp_path / "clean"
    subprocess.run(["git", "clone", str(repo), str(clean)], capture_output=True, text=True, check=True)
    _git(clean, "checkout", base_rev)
    patch_file = tmp_path / "out.patch"
    patch_file.write_text(patch_text, encoding="utf-8", newline="\n")
    _git(clean, "apply", str(patch_file))
    assert (clean / "foo.py").read_text(encoding="utf-8") == "print('fixed')\n"


def test_cached_diff_and_extract_patch_handle_blank_and_option_revisions() -> None:
    with patch("swe_runner.run.workspace.git.run_git") as mock_run_git:
        mock_run_git.return_value = CommandResult(args=(), returncode=0, stdout="diff", stderr="")
        assert cached_diff(Path("/tmp/repo"), base_revision="   ") == "diff"
    expected_args = ["diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv", "--", "."]
    assert mock_run_git.call_args.args[0] == expected_args
    cfg = set(mock_run_git.call_args.kwargs["config"])
    assert {("diff.noprefix", "false"), ("diff.mnemonicPrefix", "false")} <= cfg

    with pytest.raises(GitCommandError, match="invalid git revision"):
        cached_diff(Path("/tmp/repo"), base_revision="--output=/tmp/pwn")
    with patch("swe_runner.run.workspace.patches.stage_all") as mock_stage:
        assert extract_patch(Path("/tmp/repo"), base_revision="-R") is None
    mock_stage.assert_not_called()


def test_extract_patch_enforces_shared_timeout_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    for bad in (0, -1, float("nan"), True):
        with pytest.raises(ValueError, match="timeout"):
            extract_patch(Path("/tmp/repo"), timeout=bad)

    ticks = iter([100.0, 106.0])
    monkeypatch.setattr("swe_runner.run.workspace.patches.time.monotonic", lambda: next(ticks))
    with (
        patch("swe_runner.run.workspace.patches.stage_all") as mock_stage,
        patch("swe_runner.run.workspace.patches.cached_diff") as mock_diff,
    ):
        assert extract_patch(Path("/tmp/repo"), timeout=5.0) is None
    mock_stage.assert_called_once_with(Path("/tmp/repo"), timeout=5.0)
    mock_diff.assert_not_called()

    ticks_ok = iter([200.0, 201.5])
    monkeypatch.setattr("swe_runner.run.workspace.patches.time.monotonic", lambda: next(ticks_ok))
    with (
        patch("swe_runner.run.workspace.patches.stage_all"),
        patch("swe_runner.run.workspace.patches.cached_diff", return_value="") as mock_diff_ok,
    ):
        assert extract_patch(Path("/tmp/repo"), timeout=10.0) is None
    assert mock_diff_ok.call_args.kwargs["timeout"] == pytest.approx(8.5)


def test_install_repo_exclude_rules_preserves_non_utf8_and_handles_negations(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git" / "info").mkdir(parents=True)
    exclude_path = repo / ".git" / "info" / "exclude"
    original = b"# latin-1 caf\xe9\n  build/\n*.pyc\n!*.pyc"
    exclude_path.write_bytes(original)

    install_repo_exclude_rules(repo, instance_id="inst-1")
    first = exclude_path.read_bytes()
    install_repo_exclude_rules(repo, instance_id="inst-1")
    assert first == exclude_path.read_bytes() and first.startswith(original + b"\n")
    added = first[len(original) + 1 :].decode("utf-8").splitlines()
    for rule in REPO_EXCLUDE_RULES:
        assert rule in added


def test_install_repo_exclude_rules_skips_symlinks_and_non_file_targets(tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("keep\n", encoding="utf-8")
    sym_exclude = tmp_path / "sym-exclude"
    (sym_exclude / ".git" / "info").mkdir(parents=True)
    (sym_exclude / ".git" / "info" / "exclude").symlink_to(outside)
    install_repo_exclude_rules(sym_exclude, instance_id="inst-sym-exclude")
    assert outside.read_text(encoding="utf-8") == "keep\n"

    sym_git, real_git = tmp_path / "sym-git", tmp_path / "real-git"
    sym_git.mkdir()
    (real_git / "info").mkdir(parents=True)
    (sym_git / ".git").symlink_to(real_git)
    install_repo_exclude_rules(sym_git, instance_id="inst-sym-git")
    assert not (real_git / "info" / "exclude").exists()

    dir_exclude = tmp_path / "dir-exclude"
    (dir_exclude / ".git" / "info" / "exclude").mkdir(parents=True)
    install_repo_exclude_rules(dir_exclude, instance_id="inst-dir-exclude")
    assert (dir_exclude / ".git" / "info" / "exclude").is_dir()
