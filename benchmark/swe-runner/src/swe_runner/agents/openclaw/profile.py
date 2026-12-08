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

"""Per-instance OpenClaw profile preparation for local runs."""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from swe_runner.agents import AgentEnvironmentError
from swe_runner.agents.openclaw.config import resolve_openclaw_config_path

logger = logging.getLogger(__name__)

_PROFILE_ROOT_DIRNAME = "openclaw-profiles"


@dataclass(frozen=True)
class OpenClawCaseProfile:
    """OpenClaw profile state for one SWE-bench instance."""

    name: str
    directory: Path
    config_path: Path
    link_path: Path


def _safe_profile_component(value: str) -> str:
    chars = [char if char.isalnum() or char in "._-" else "-" for char in value]
    safe = "".join(chars).strip("-._")
    return safe or "instance"


def _canonical_slot_path(path: Path) -> Path:
    return path.parent.resolve(strict=False) / path.name


def _symlink_matches_slot(link_path: Path, profile_dir: Path) -> bool:
    if not link_path.is_symlink():
        return False
    raw_target = Path(os.readlink(link_path))
    target = raw_target if raw_target.is_absolute() else link_path.parent.resolve(strict=False) / raw_target
    normalized = Path(os.path.normpath(os.fspath(target)))
    return _canonical_slot_path(normalized) == _canonical_slot_path(profile_dir)


def _profile_name(instance_id: str, profile_dir: Path) -> str:
    safe_instance = _safe_profile_component(instance_id)
    digest = hashlib.sha256(str(_canonical_slot_path(profile_dir)).encode("utf-8")).hexdigest()[:8]
    return f"swebench-{safe_instance[:48]}-{digest}"


class OpenClawCaseProfileManager:
    """Create a run-local OpenClaw profile and expose it via OpenClaw's profile path."""

    def __init__(
        self,
        *,
        output_dir: Path,
        base_config_path: Path | None = None,
        profile_link_root: Path | None = None,
    ) -> None:
        self._output_dir = output_dir.expanduser().resolve()
        self._base_config_path = base_config_path
        self._profile_link_root = profile_link_root or Path.home()

    def prepare(self, instance_id: str) -> OpenClawCaseProfile:
        profile_dir = self._output_dir / _PROFILE_ROOT_DIRNAME / _safe_profile_component(instance_id)
        profile_name = _profile_name(instance_id, profile_dir)
        link_path = self._profile_link_root / f".openclaw-{profile_name}"
        config_path = profile_dir / "openclaw.json"

        self._install_profile(profile_dir, link_path)

        logger.info(
            "OPENCLAW_PROFILE_READY instance=%s profile=%s dir=%s link=%s",
            instance_id,
            profile_name,
            profile_dir,
            link_path,
        )
        return OpenClawCaseProfile(
            name=profile_name,
            directory=profile_dir,
            config_path=config_path,
            link_path=link_path,
        )

    def cleanup_link(self, profile: OpenClawCaseProfile) -> None:
        link_path = profile.link_path
        if not _symlink_matches_slot(link_path, profile.directory):
            return
        link_path.unlink()
        logger.info("OPENCLAW_PROFILE_LINK_REMOVED profile=%s link=%s", profile.name, link_path)

    def _install_profile(self, profile_dir: Path, link_path: Path) -> None:
        profile_dir.parent.mkdir(parents=True, exist_ok=True)
        # Keep transients outside openclaw-profiles, which is enumerated by
        # trace and usage readers. All renames stay on the output filesystem.
        scratch = Path(tempfile.mkdtemp(prefix=".profile-", dir=profile_dir.parent.parent))
        staged = scratch / "new"
        previous = scratch / "previous"
        created_link = False
        keep_backup = False
        try:
            staged.mkdir()
            self._copy_base_config(staged / "openclaw.json")
            created_link = self._ensure_profile_link(link_path, profile_dir)
            if os.path.lexists(profile_dir):
                profile_dir.rename(previous)
            staged.rename(profile_dir)
        except BaseException:
            if os.path.lexists(previous):
                # Retain the only good transcript if rollback itself fails.
                keep_backup = True
                try:
                    previous.rename(profile_dir)
                except BaseException:
                    with contextlib.suppress(BaseException):
                        logger.exception(
                            "OPENCLAW_PROFILE_ROLLBACK_FAILED profile_dir=%s backup=%s",
                            profile_dir,
                            previous,
                        )
                else:
                    keep_backup = False
            if created_link:
                try:
                    if _symlink_matches_slot(link_path, profile_dir):
                        link_path.unlink()
                except BaseException:
                    with contextlib.suppress(BaseException):
                        logger.exception(
                            "OPENCLAW_PROFILE_LINK_ROLLBACK_FAILED link=%s profile_dir=%s",
                            link_path,
                            profile_dir,
                        )
            raise
        finally:
            if keep_backup:
                with contextlib.suppress(BaseException):
                    logger.error("Could not restore previous OpenClaw profile; recover it from %s", previous)
            else:
                try:
                    shutil.rmtree(scratch)
                except BaseException:
                    with contextlib.suppress(BaseException):
                        logger.warning("Could not remove OpenClaw staging directory %s", scratch, exc_info=True)

    def _copy_base_config(self, target_config_path: Path) -> None:
        source_config_path = resolve_openclaw_config_path(self._base_config_path)
        if source_config_path.exists():
            shutil.copy2(source_config_path, target_config_path)
            return

        # An explicitly requested base config carries the run's provider and plugin
        # wiring, so falling back to an empty config would silently measure a
        # different setup than the caller asked for.
        if self._base_config_path is not None:
            raise AgentEnvironmentError(f"OpenClaw base config not found: {source_config_path}")

        target_config_path.write_text(json.dumps({}, indent=2), encoding="utf-8")
        logger.warning("OPENCLAW_BASE_CONFIG_MISSING path=%s using_empty_config=true", source_config_path)

    def _ensure_profile_link(self, link_path: Path, profile_dir: Path) -> bool:
        if link_path.is_symlink():
            if _symlink_matches_slot(link_path, profile_dir):
                return False
            raise AgentEnvironmentError(f"OpenClaw profile link already exists for another target: {link_path}")
        if link_path.exists():
            raise AgentEnvironmentError(f"OpenClaw profile path already exists and is not a symlink: {link_path}")
        link_path.symlink_to(profile_dir, target_is_directory=True)
        return True
