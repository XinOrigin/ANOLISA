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

"""Per-repository exclude rules for runner-generated patch extraction."""

from __future__ import annotations

import contextlib
import logging
import os
import stat
import tempfile
from pathlib import Path

from swe_runner.run.workspace.patch_policy import REPO_EXCLUDE_RULES

logger = logging.getLogger(__name__)

__all__ = ["REPO_EXCLUDE_RULES", "install_repo_exclude_rules"]


def _normalize_exclude_line(line: str) -> str:
    """Normalize unescaped trailing spaces while preserving significant leading spaces."""
    trimmed = line.rstrip(" ")
    if len(trimmed) == len(line):
        return line
    backslashes = len(trimmed) - len(trimmed.rstrip("\\"))
    return f"{trimmed} " if backslashes % 2 == 1 else trimmed


def _active_exclude_lines(text: str) -> set[str]:
    """Return exclude entries remaining active in order (respecting ``!`` negations)."""
    active: set[str] = set()
    for raw_line in text.split("\n"):
        line = _normalize_exclude_line(raw_line.removesuffix("\r"))
        if not line:
            continue
        if line.startswith("!"):
            negated = line[1:]
            active.discard(negated)
            if negated.startswith("/"):
                active.discard(negated[1:])
        else:
            active.add(line)
    return active


def _write_exclude_bytes_atomic(exclude_path: Path, data: bytes, *, mode: int) -> None:
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=str(exclude_path.parent), prefix=".exclude.", suffix=".tmp", delete=False
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, exclude_path)
    except Exception:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink()
        raise


def install_repo_exclude_rules(repo_dir: Path, *, instance_id: str) -> None:
    """Append runner patch-exclusion rules into ``.git/info/exclude``.

    SWE-bench evaluation applies the final patch with the plain ``patch``
    command, which cannot handle generated binary diffs, duplicated build
    trees, or agent/tooling side effects. Storing these rules in
    ``.git/info/exclude`` keeps patch extraction clean without modifying the
    upstream repository's tracked ``.gitignore``.
    """
    # ``.git`` is a directory in a normal checkout and a file in a linked
    # worktree or a submodule. Only the directory form has ``info/exclude``;
    # treating the file form as a checkout raised FileExistsError out of
    # prepare and failed the instance.
    git_dir = repo_dir / ".git"
    if git_dir.is_symlink() or not git_dir.is_dir():
        logger.debug(
            "REPO_EXCLUDE_SKIP_NON_REPO instance=%s work_dir=%s",
            instance_id,
            repo_dir,
        )
        return

    info_dir = git_dir / "info"
    if info_dir.is_symlink() or (info_dir.exists() and not info_dir.is_dir()):
        logger.warning("REPO_EXCLUDE_SKIP_INVALID_INFO_DIR instance=%s path=%s", instance_id, info_dir)
        return
    info_dir.mkdir(parents=True, exist_ok=True)

    exclude_path = info_dir / "exclude"
    if exclude_path.is_symlink() or (exclude_path.exists() and not exclude_path.is_file()):
        logger.warning("REPO_EXCLUDE_SKIP_INVALID_EXCLUDE_PATH instance=%s path=%s", instance_id, exclude_path)
        return

    if exclude_path.exists():
        target_mode = stat.S_IMODE(exclude_path.stat().st_mode)
        existing_bytes = exclude_path.read_bytes()
    else:
        target_mode = 0o644
        existing_bytes = b""

    active_lines = _active_exclude_lines(existing_bytes.decode("utf-8", errors="surrogateescape"))
    missing = [line for line in REPO_EXCLUDE_RULES if line not in active_lines]
    if not missing:
        return

    prefix = b"" if not existing_bytes or existing_bytes.endswith(b"\n") else b"\n"
    addition = ("\n".join(missing) + "\n").encode("utf-8")
    _write_exclude_bytes_atomic(exclude_path, existing_bytes + prefix + addition, mode=target_mode)
    logger.info(
        "REPO_EXCLUDE_INSTALLED instance=%s path=%s added=%d",
        instance_id,
        exclude_path,
        len(missing),
    )
