#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regression tests for anolisa-guide setup_env.py lifecycle hardening."""

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

# Must precede the local import so no .pyc lands inside the packaged skill tree.
sys.dont_write_bytecode = True

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "others" / "anolisa-guide" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import setup_env


class TestSetupEnvHardening(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.root = Path(self.tmpdir.name)
        self.venv_dir = self.root / ".venv"
        self.cache_dir = self.root / "skills" / "anolisa-guide" / "reference"

    def _run_main(self, argv, *, check_side_effect=None, create_rv=True, install_rv=True):
        if check_side_effect is None:
            check_side_effect = [False, True]
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(setup_env, "VENV_DIR", self.venv_dir),
            mock.patch.object(setup_env, "CACHE_DIR", self.cache_dir),
            mock.patch.object(setup_env, "check_venv", side_effect=check_side_effect),
            mock.patch.object(setup_env, "create_venv", return_value=create_rv) as create_mock,
            mock.patch.object(setup_env, "install_dependencies", return_value=install_rv),
            mock.patch.object(sys, "argv", ["setup_env.py", *argv]),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            with self.assertRaises(SystemExit) as ctx:
                setup_env.main()
        return ctx.exception.code, stdout.getvalue(), stderr.getvalue(), create_mock

    def test_force_removes_regular_file_without_crashing(self):
        self.venv_dir.write_text("stray file", encoding="utf-8")

        code, _, _, create_mock = self._run_main(["--force"])

        self.assertEqual(code, 0)
        self.assertFalse(self.venv_dir.exists())
        create_mock.assert_called_once()

    def test_force_unlinks_live_symlink_without_touching_target(self):
        target = self.root / "external_dir"
        target.mkdir()
        sentinel = target / "keep.txt"
        sentinel.write_text("do not delete", encoding="utf-8")
        os.symlink(target, self.venv_dir)

        code, _, _, create_mock = self._run_main(["--force"])

        self.assertEqual(code, 0)
        self.assertFalse(self.venv_dir.is_symlink())
        self.assertTrue(sentinel.exists())
        create_mock.assert_called_once()

    def test_force_unlinks_dangling_symlink_before_create(self):
        os.symlink(self.root / "missing_target", self.venv_dir)
        saw_symlink_at_create = []

        def fake_create():
            saw_symlink_at_create.append(self.venv_dir.is_symlink())
            return True

        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(setup_env, "VENV_DIR", self.venv_dir),
            mock.patch.object(setup_env, "CACHE_DIR", self.cache_dir),
            mock.patch.object(setup_env, "check_venv", side_effect=[False, True]),
            mock.patch.object(setup_env, "create_venv", side_effect=fake_create),
            mock.patch.object(setup_env, "install_dependencies", return_value=True),
            mock.patch.object(sys, "argv", ["setup_env.py", "--force"]),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            with self.assertRaises(SystemExit) as ctx:
                setup_env.main()

        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(saw_symlink_at_create, [False])

    def test_create_venv_clears_dangling_python_in_existing_venv(self):
        (self.venv_dir / "bin").mkdir(parents=True)
        os.symlink("/nonexistent/python3.11", self.venv_dir / "bin" / "python")
        os.symlink("/nonexistent/python3.11", self.venv_dir / "bin" / "python3")

        with (
            mock.patch.object(setup_env, "VENV_DIR", self.venv_dir),
            mock.patch.object(setup_env, "CACHE_DIR", self.cache_dir),
        ):
            ok = setup_env.create_venv()

        self.assertTrue(ok)
        self.assertTrue((self.venv_dir / "bin" / "python").exists())
        self.assertTrue((self.venv_dir / "bin" / "pip").exists())

    def test_create_venv_rejects_symlinks_and_regular_files(self):
        target = self.root / "victim"
        target.mkdir()
        cases = [
            ("live_symlink", lambda p: os.symlink(target, p)),
            ("dangling_symlink", lambda p: os.symlink(self.root / "nowhere", p)),
            ("regular_file", lambda p: p.write_text("file", encoding="utf-8")),
        ]
        for label, setup_path in cases:
            with self.subTest(case=label):
                venv_path = self.root / f"venv_{label}"
                setup_path(venv_path)
                stderr = io.StringIO()
                with (
                    mock.patch.object(setup_env, "VENV_DIR", venv_path),
                    mock.patch.object(setup_env, "CACHE_DIR", self.cache_dir),
                    mock.patch.object(setup_env.subprocess, "run") as run_mock,
                    contextlib.redirect_stderr(stderr),
                ):
                    self.assertFalse(setup_env.create_venv())
                run_mock.assert_not_called()
                self.assertTrue(stderr.getvalue().strip())
                self.assertEqual(list(target.iterdir()), [])

    def test_create_venv_handles_timeout_oserror_and_stderr(self):
        for exc in (
            subprocess.TimeoutExpired(cmd=["python", "-m", "venv"], timeout=60),
            OSError("spawn failed"),
        ):
            with self.subTest(exc=type(exc).__name__):
                stderr = io.StringIO()
                with (
                    mock.patch.object(setup_env, "VENV_DIR", self.venv_dir),
                    mock.patch.object(setup_env, "CACHE_DIR", self.cache_dir),
                    mock.patch.object(setup_env.subprocess, "run", side_effect=exc),
                    contextlib.redirect_stderr(stderr),
                ):
                    self.assertFalse(setup_env.create_venv())
                self.assertTrue(stderr.getvalue().strip())

        failed = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="venv broken")
        stderr = io.StringIO()
        with (
            mock.patch.object(setup_env, "VENV_DIR", self.venv_dir),
            mock.patch.object(setup_env, "CACHE_DIR", self.cache_dir),
            mock.patch.object(setup_env.subprocess, "run", return_value=failed),
            contextlib.redirect_stderr(stderr),
        ):
            self.assertFalse(setup_env.create_venv())
        self.assertIn("venv broken", stderr.getvalue())

    def test_install_dependencies_handles_timeout_oserror_and_stderr(self):
        pip_path = self.venv_dir / "bin" / "pip"
        pip_path.parent.mkdir(parents=True)
        pip_path.write_text("#!/bin/sh\n", encoding="utf-8")

        for exc in (
            subprocess.TimeoutExpired(cmd=[str(pip_path)], timeout=120),
            FileNotFoundError("bad interpreter"),
        ):
            with self.subTest(exc=type(exc).__name__):
                stderr = io.StringIO()
                with (
                    mock.patch.object(setup_env, "VENV_DIR", self.venv_dir),
                    mock.patch.object(setup_env.subprocess, "run", side_effect=exc),
                    contextlib.redirect_stderr(stderr),
                ):
                    self.assertFalse(setup_env.install_dependencies())
                self.assertTrue(stderr.getvalue().strip())

        failed = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="pip failed")
        stderr = io.StringIO()
        with (
            mock.patch.object(setup_env, "VENV_DIR", self.venv_dir),
            mock.patch.object(setup_env.subprocess, "run", return_value=failed),
            contextlib.redirect_stderr(stderr),
        ):
            self.assertFalse(setup_env.install_dependencies())
        self.assertIn("pip failed", stderr.getvalue())

    def test_force_removes_existing_directory(self):
        self.venv_dir.mkdir(parents=True)
        (self.venv_dir / "stale.txt").write_text("old", encoding="utf-8")

        code, _, _, create_mock = self._run_main(["--force"])

        self.assertEqual(code, 0)
        self.assertFalse(self.venv_dir.exists())
        create_mock.assert_called_once()

    def test_force_exits_nonzero_when_remove_fails(self):
        self.venv_dir.mkdir(parents=True)

        with mock.patch.object(setup_env.shutil, "rmtree", side_effect=PermissionError("denied")):
            code, _, stderr, create_mock = self._run_main(["--force"])

        self.assertEqual(code, 1)
        self.assertIn("denied", stderr)
        create_mock.assert_not_called()

    def test_main_exits_nonzero_when_post_install_check_venv_fails(self):
        code, _, stderr, _ = self._run_main([], check_side_effect=[False, False])

        self.assertEqual(code, 1)
        self.assertTrue(stderr.strip())


if __name__ == "__main__":
    unittest.main()
