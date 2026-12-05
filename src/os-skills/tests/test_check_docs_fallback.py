#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regression tests for anolisa-guide check_docs.py fallback directory validation."""

import contextlib
import io
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

# Must precede the local import so no .pyc lands inside the packaged skill tree.
sys.dont_write_bytecode = True

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "others" / "anolisa-guide" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_docs


def _write_stale_doc(directory: Path, name: str = "agentic-os.md") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    stale = datetime.now() - timedelta(days=30)
    page = directory / name
    page.write_text(
        f"# ANOLISA\n\n> **爬取时间**: {stale:%Y-%m-%d %H:%M:%S}\n\ncontent\n",
        encoding="utf-8",
    )
    return page


class TestCheckDocsFallbackValidation(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.root = Path(self.tmpdir.name)
        self.static_dir = self.root / "static"
        self.cache_dir = self.root / "cache"

    def _run_main(self):
        stdout = io.StringIO()
        with (
            mock.patch.object(check_docs, "STATIC_DIR", self.static_dir),
            mock.patch.object(check_docs, "CACHE_DIR", self.cache_dir),
            mock.patch.object(check_docs, "run_crawl", return_value=False),
            contextlib.redirect_stdout(stdout),
        ):
            code = check_docs.main()
        return code, stdout.getvalue().splitlines()

    def test_rejects_empty_static_dir_as_fallback(self):
        self.static_dir.mkdir()

        code, lines = self._run_main()

        self.assertEqual(code, 1)
        self.assertNotIn(str(self.static_dir), lines)

    def test_rejects_non_directory_static_path_as_fallback(self):
        self.static_dir.write_text("not a directory", encoding="utf-8")

        code, lines = self._run_main()

        self.assertEqual(code, 1)
        self.assertNotIn(str(self.static_dir), lines)

    def test_rejects_static_dir_with_only_unusable_md_entries(self):
        cases = [
            ("subdir_named_md", lambda d: (d / "fake.md").mkdir()),
            ("zero_byte_md", lambda d: (d / "empty.md").write_text("", encoding="utf-8")),
            ("whitespace_only_md", lambda d: (d / "blank.md").write_text("   \n\t\n", encoding="utf-8")),
            ("invalid_utf8_md", lambda d: (d / "binary.md").write_bytes(b"\xff\xfe\x80\x81")),
            ("dangling_md_symlink", lambda d: os.symlink(self.root / "missing.md", d / "broken.md")),
        ]
        for label, populate in cases:
            with self.subTest(case=label):
                self.static_dir = self.root / f"static_{label}"
                self.cache_dir = self.root / f"cache_{label}"
                self.static_dir.mkdir()
                populate(self.static_dir)

                code, lines = self._run_main()

                self.assertEqual(code, 1)
                self.assertNotIn(str(self.static_dir), lines)

    def test_rejects_unreadable_md_file_as_fallback(self):
        if not hasattr(os, "geteuid") or os.geteuid() == 0:
            self.skipTest("chmod 000 permission enforcement requires non-root")
        page = _write_stale_doc(self.static_dir)
        page.chmod(0o000)
        try:
            code, lines = self._run_main()
        finally:
            page.chmod(0o644)

        self.assertEqual(code, 1)
        self.assertNotIn(str(self.static_dir), lines)

    def test_skips_unusable_entry_when_another_readable_md_exists(self):
        self.static_dir.mkdir()
        (self.static_dir / "00-corrupt.md").write_bytes(b"\xff\xfe\x80\x81")
        _write_stale_doc(self.static_dir, name="zz-valid.md")

        code, lines = self._run_main()

        self.assertEqual(code, 0)
        self.assertEqual(lines[-1], str(self.static_dir))

    def test_falls_back_to_stale_cache_when_static_missing_or_empty(self):
        for label, create_empty_static in (("missing_static", False), ("empty_static", True)):
            with self.subTest(case=label):
                self.static_dir = self.root / f"static_{label}"
                self.cache_dir = self.root / f"cache_{label}"
                if create_empty_static:
                    self.static_dir.mkdir()
                _write_stale_doc(self.cache_dir)

                code, lines = self._run_main()

                self.assertEqual(code, 0)
                self.assertEqual(lines[-1], str(self.cache_dir))

    def test_prefers_usable_static_dir_over_stale_cache(self):
        _write_stale_doc(self.static_dir)
        _write_stale_doc(self.cache_dir)

        code, lines = self._run_main()

        self.assertEqual(code, 0)
        self.assertEqual(lines[-1], str(self.static_dir))


if __name__ == "__main__":
    unittest.main()
