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

"""Shared command execution helpers."""

from __future__ import annotations

import math
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CommandResult:
    """Normalized result from an external command."""

    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str

    @property
    def output(self) -> str:
        """Combined stdout and stderr."""
        return self.stdout + self.stderr


def _validate_timeout(timeout: float | None) -> float | None:
    if timeout is None:
        return None
    if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout < 0:
        raise ValueError(f"timeout must be a non-negative finite number, got {timeout!r}")
    return timeout


def _decode_stream(data: bytes | None, *, encoding: str, errors: str) -> str:
    return "" if data is None else data.decode(encoding, errors)


def _run_subprocess_bytes(
    args: list[str], *, cwd: str | None, timeout: float | None, check: bool, env: Mapping[str, str] | None
) -> subprocess.CompletedProcess[bytes]:
    if env is not None:
        return subprocess.run(args, cwd=cwd, capture_output=True, timeout=timeout, check=check, env=dict(env))
    return subprocess.run(args, cwd=cwd, capture_output=True, timeout=timeout, check=check)


def _run_subprocess_text(
    args: list[str], *, cwd: str | None, timeout: float | None, check: bool,
    encoding: str, errors: str, env: Mapping[str, str] | None,
) -> subprocess.CompletedProcess[str]:
    if env is not None:
        return subprocess.run(
            args, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=check,
            encoding=encoding, errors=errors, env=dict(env),
        )
    return subprocess.run(
        args, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=check, encoding=encoding, errors=errors
    )


def run_command(
    args: Sequence[str],
    *,
    cwd: str | Path | None = None,
    timeout: float | None = None,
    check: bool = False,
    encoding: str = "utf-8",
    errors: str = "replace",
    preserve_newlines: bool = False,
    env: Mapping[str, str] | None = None,
) -> CommandResult:
    """Run a text command and return a normalized result.

    ``subprocess`` exceptions are intentionally preserved so callers can map
    them to their own domain errors.
    """
    validated_timeout = _validate_timeout(timeout)
    normalized_args = tuple(args)
    normalized_cwd = str(cwd) if cwd is not None else None
    if preserve_newlines:
        # Text mode translates CRLF and bare CR even on Linux. For data
        # such as a diff, those bytes can be part of a hunk's context.
        raw = _run_subprocess_bytes(
            list(normalized_args), cwd=normalized_cwd, timeout=validated_timeout, check=check, env=env
        )
        return CommandResult(
            args=normalized_args,
            returncode=raw.returncode,
            stdout=_decode_stream(raw.stdout, encoding=encoding, errors=errors),
            stderr=_decode_stream(raw.stderr, encoding=encoding, errors=errors),
        )
    completed = _run_subprocess_text(
        list(normalized_args),
        cwd=normalized_cwd, timeout=validated_timeout, check=check,
        encoding=encoding, errors=errors, env=env,
    )
    return CommandResult(
        args=normalized_args,
        returncode=completed.returncode,
        stdout=completed.stdout or "",
        stderr=completed.stderr or "",
    )
