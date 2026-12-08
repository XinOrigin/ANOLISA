"""Offline stdlib regression tests for anolisa-guide cache refresh recovery."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

# Must precede local script imports so Python never writes .pyc files into
# tracked skill directories (which would break test_raw_packaging).
sys.dont_write_bytecode = True

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "others" / "anolisa-guide" / "scripts"
PAGE_COUNT = 13
patch_obj = mock.patch.object


def _build_crawl_stubs() -> dict[str, types.ModuleType]:
    stubs: dict[str, types.ModuleType] = {}
    for name, attrs in (("requests", {"get": None, "HTTPError": Exception}), ("bs4", {"BeautifulSoup": None}), ("markdownify", {"markdownify": None})):
        if name not in sys.modules:
            try:
                __import__(name)
            except ImportError:
                mod = types.ModuleType(name)
                mod.__dict__.update(attrs)
                stubs[name] = mod
    return stubs


def _load_script(script_name: str, module_name: str, with_crawl_stubs: bool = False):
    with (mock.patch.dict(sys.modules, _build_crawl_stubs()) if with_crawl_stubs else contextlib.nullcontext()):
        spec = importlib.util.spec_from_file_location(module_name, SCRIPTS_DIR / script_name)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module


def _write_docs(directory: Path, stamp: datetime) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for index in range(PAGE_COUNT):
        (directory / f"doc_{index}.md").write_text(f"# Doc {index}\n\n> **爬取时间**: {stamp:%Y-%m-%d %H:%M:%S}\n", encoding="utf-8")


def _is_non_root_posix() -> bool:
    return os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0


def _symlink(link: Path, target: Path) -> Path:
    link.symlink_to(target)
    return link


def _mk_chmod(stack: contextlib.ExitStack, path: Path, mode: int, child: str | None = None) -> Path:
    (path / child if child else path).mkdir(parents=True)
    path.chmod(mode)
    stack.callback(path.chmod, 0o755)
    return path


def _run_patched(fn, *patches):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.ExitStack() as stack:
        for patcher in patches:
            if patcher is not None:
                stack.enter_context(patcher)
        stack.enter_context(contextlib.redirect_stdout(out))
        stack.enter_context(contextlib.redirect_stderr(err))
        return fn(), out.getvalue(), err.getvalue()


class CheckDocsRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.check_docs = _load_script("check_docs.py", "anolisa_check_docs_recovery_test")
        cls.setup_env = _load_script("setup_env.py", "anolisa_setup_env_budget_test")

    def _run_main(self, static_dir: Path, cache_dir: Path, crawl_return: bool = False, extra_ctx=None):
        crawl_mock = mock.MagicMock(return_value=crawl_return)
        rc, out, _ = _run_patched(self.check_docs.main, patch_obj(self.check_docs, "STATIC_DIR", static_dir), patch_obj(self.check_docs, "CACHE_DIR", cache_dir), patch_obj(self.check_docs, "run_crawl", crawl_mock), extra_ctx)
        return rc, out, crawl_mock

    def test_venv_timeout_covers_setup_env_timeouts(self) -> None:
        self.assertGreater(self.check_docs.VENV_TIMEOUT, self.setup_env.VENV_CREATE_TIMEOUT + self.setup_env.PIP_INSTALL_TIMEOUT)

    def test_stale_cache_crawls_once_and_falls_back_to_static(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, stale = Path(tmp), datetime.now() - timedelta(days=30)
            static_dir, cache_dir = root / "static", root / "cache"
            _write_docs(static_dir, stale)
            _write_docs(cache_dir, stale)
            rc, out, crawl_mock = self._run_main(static_dir, cache_dir, crawl_return=False)
            self.assertEqual((rc, crawl_mock.call_count, out.splitlines()[-1]), (0, 1, str(static_dir)))
            self.assertIn("[缓存过期]", out)
            self.assertNotIn("[创建缓存]", out)
            rc_ok, out_ok, crawl_ok = self._run_main(static_dir, cache_dir, crawl_return=True)
            self.assertEqual((rc_ok, crawl_ok.call_count, out_ok.splitlines()[-1]), (0, 1, str(cache_dir)))

    def test_non_dir_and_dangling_symlink_cache_fall_back_without_crawling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, static_dir = Path(tmp), Path(tmp) / "static"
            _write_docs(static_dir, datetime.now() - timedelta(days=30))
            regular_cache = root / "cache_file"
            regular_cache.write_text("not a dir", encoding="utf-8")
            cases: list[tuple[str, Path]] = [("regular_file", regular_cache)]
            if os.name == "posix":
                cases.extend([("dangling_symlink", _symlink(root / "dangling_cache", root / "missing_target")), ("symlink_to_file", _symlink(root / "symlink_to_file", regular_cache))])
            for label, cache_path in cases:
                with self.subTest(case=label):
                    rc, out, crawl_mock = self._run_main(static_dir, cache_path)
                    self.assertEqual((rc, out.splitlines()[-1]), (0, str(static_dir)))
                    crawl_mock.assert_not_called()
                    self.assertIn("[错误]", out)

    def test_blocked_ancestor_and_unwritable_cache_fall_back_to_static(self) -> None:
        with contextlib.ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            static_dir, blocker = root / "static", root / "blocker"
            _write_docs(static_dir, datetime.now() - timedelta(days=30))
            blocker.write_text("blocking file", encoding="utf-8")
            cases: list[tuple[str, Path, object | None]] = [
                ("file_blocker_ancestor", blocker / "skills" / "anolisa-guide" / "reference", None),
                ("mocked_permission_error", root / "denied" / "reference", patch_obj(Path, "mkdir", side_effect=PermissionError("denied"))),
            ]
            if _is_non_root_posix():
                cases.append(("posix_readonly_ancestor", _mk_chmod(stack, root / "ro_parent", 0o555) / "skills" / "anolisa-guide" / "reference", None))
            for label, cache_path, extra_ctx in cases:
                with self.subTest(case=label):
                    rc, out, crawl_mock = self._run_main(static_dir, cache_path, extra_ctx=extra_ctx)
                    self.assertEqual((rc, out.splitlines()[-1]), (0, str(static_dir)))
                    crawl_mock.assert_not_called()
                    self.assertIn("缓存目录不可用", out)

    def test_non_dir_static_dir_is_not_used_as_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            static_file, cache_file = Path(tmp) / "static_file", Path(tmp) / "cache_file"
            static_file.write_text("not a dir", encoding="utf-8")
            cache_file.write_text("not a dir", encoding="utf-8")
            rc, out, crawl_mock = self._run_main(static_file, cache_file)
            self.assertEqual(rc, 1)
            crawl_mock.assert_not_called()
            self.assertIn("无法获取文档", out)
            self.assertNotEqual(out.splitlines()[-1], str(static_file))

    def test_ensure_venv_and_run_crawl_emit_non_blank_diagnostics(self) -> None:
        for label, completed, expected in (
            ("stdout_only", subprocess.CompletedProcess([], 1, stdout="[失败] pip err\n", stderr=""), "[失败] pip err"),
            ("blank_stderr", subprocess.CompletedProcess([], 1, stdout="", stderr=" \n"), "虚拟环境不可用"),
            ("zero_exit_not_ready", subprocess.CompletedProcess([], 0, stdout="", stderr=""), "虚拟环境不可用"),
        ):
            with self.subTest(ensure_venv=label):
                run_mock = mock.MagicMock(return_value=completed)
                res, out, _ = _run_patched(self.check_docs.ensure_venv, patch_obj(self.check_docs, "check_venv", return_value=False), patch_obj(self.check_docs.subprocess, "run", run_mock))
                self.assertEqual((res, run_mock.call_args.kwargs["timeout"]), (None, self.check_docs.VENV_TIMEOUT))
                self.assertIn(expected, out)
        with tempfile.TemporaryDirectory() as tmp:
            for label, completed, expected in (
                ("stdout_detail", subprocess.CompletedProcess([], 1, stdout="crawl stdout\n", stderr=" "), "crawl stdout"),
                ("exit_code", subprocess.CompletedProcess([], 2, stdout="", stderr=""), "crawl_docs.py 退出码 2"),
            ):
                with self.subTest(run_crawl=label):
                    res, out, _ = _run_patched(lambda: self.check_docs.run_crawl(Path(tmp)), patch_obj(self.check_docs, "ensure_venv", return_value=Path(sys.executable)), patch_obj(self.check_docs.subprocess, "run", return_value=completed))
                    self.assertFalse(res)
                    self.assertIn(expected, out)


class SetupEnvRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.setup_env = _load_script("setup_env.py", "anolisa_setup_env_recovery_test")

    def _run_venv(self, fn, venv_dir: Path, *patches):
        return _run_patched(fn, patch_obj(self.setup_env, "VENV_DIR", venv_dir), *patches)

    def test_create_venv_creates_venv_parent_not_cache_dir_and_handles_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            venv_dir, cache_dir = root / "venv_area" / "nested" / ".venv", root / "unused_cache" / "reference"
            run_mock = mock.MagicMock(return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""))
            ok, _, _ = self._run_venv(self.setup_env.create_venv, venv_dir, patch_obj(self.setup_env, "CACHE_DIR", cache_dir), patch_obj(self.setup_env.subprocess, "run", run_mock))
            args, kwargs = run_mock.call_args
            self.assertEqual((ok, venv_dir.parent.is_dir(), cache_dir.exists()), (True, True, False))
            self.assertEqual((args[0], kwargs["timeout"]), ([sys.executable, "-m", "venv", str(venv_dir)], self.setup_env.VENV_CREATE_TIMEOUT))
            self.assertTrue(kwargs["capture_output"] and kwargs["text"])
            for label, side_effect, expected in (("timeout", subprocess.TimeoutExpired(cmd="venv", timeout=60), "超时"), ("oserror", OSError("exec fail"), "exec fail")):
                with self.subTest(case=label):
                    ok, _, err = self._run_venv(self.setup_env.create_venv, venv_dir, patch_obj(self.setup_env.subprocess, "run", side_effect=side_effect))
                    self.assertFalse(ok)
                    self.assertIn(expected, err)
            blocker, blocked_run = root / "file_blocker", mock.MagicMock()
            blocker.write_text("not a dir", encoding="utf-8")
            ok, _, err = self._run_venv(self.setup_env.create_venv, blocker / ".venv", patch_obj(self.setup_env.subprocess, "run", blocked_run))
            self.assertEqual((ok, bool(err.strip())), (False, True))
            blocked_run.assert_not_called()

    def test_install_dependencies_uses_python_m_pip_and_handles_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            venv_dir = Path(tmp) / ".venv"
            venv_python, missing_run = venv_dir / "bin" / "python", mock.MagicMock()
            ok, _, err = self._run_venv(self.setup_env.install_dependencies, venv_dir, patch_obj(self.setup_env.subprocess, "run", missing_run))
            self.assertEqual((ok, bool(err.strip())), (False, True))
            missing_run.assert_not_called()
            venv_python.parent.mkdir(parents=True)
            venv_python.write_text("#!/bin/sh\n", encoding="utf-8")
            ok_run = mock.MagicMock(return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""))
            ok, _, _ = self._run_venv(self.setup_env.install_dependencies, venv_dir, patch_obj(self.setup_env.subprocess, "run", ok_run))
            args, kwargs = ok_run.call_args
            expected_cmd = [str(venv_python), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", *self.setup_env.DEPENDENCIES]
            self.assertEqual((ok, args[0], kwargs["timeout"]), (True, expected_cmd, self.setup_env.PIP_INSTALL_TIMEOUT))
            self.assertTrue(kwargs["capture_output"] and kwargs["text"])
            for label, patch_kw, expected in (
                ("timeout", {"side_effect": subprocess.TimeoutExpired(cmd="pip", timeout=120)}, "超时"),
                ("oserror", {"side_effect": OSError("bad interp")}, "bad interp"),
                ("nonzero", {"return_value": subprocess.CompletedProcess([], 1, stdout="", stderr="index down")}, "index down"),
            ):
                with self.subTest(case=label):
                    ok, _, err = self._run_venv(self.setup_env.install_dependencies, venv_dir, patch_obj(self.setup_env.subprocess, "run", **patch_kw))
                    self.assertFalse(ok)
                    self.assertIn(expected, err)

    def test_force_removes_symlinks_and_regular_file_without_touching_target(self) -> None:
        def _run_force(venv_path: Path) -> tuple[int, list[bool]]:
            seen: list[bool] = []
            rc, _, _ = self._run_venv(lambda: self.setup_env.main(["--force"]), venv_path, patch_obj(self.setup_env, "check_venv", return_value=False), patch_obj(self.setup_env, "create_venv", side_effect=lambda p=venv_path, s=seen: (s.append(p.is_symlink() or p.exists()), True)[1]), patch_obj(self.setup_env, "install_dependencies", return_value=True))
            return rc, seen

        with contextlib.ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            reg, target_dir = root / "reg_venv", root / "real_target"
            reg.write_text("old marker", encoding="utf-8")
            sentinel = target_dir / "keep.txt"
            cases: list[tuple[str, Path]] = [("regular_file", reg)]
            if os.name == "posix":
                target_dir.mkdir()
                sentinel.write_text("precious", encoding="utf-8")
                cases.extend([("symlink_to_dir", _symlink(root / "link_to_dir_venv", target_dir)), ("dangling_symlink", _symlink(root / "dangling_venv", root / "nonexistent_target"))])
            if _is_non_root_posix():
                cases.append(("symlink_into_chmod_000_dir", _symlink(root / "sealed_venv_link", _mk_chmod(stack, root / "sealed_parent", 0o000, "inner") / "inner")))
            for label, venv_path in cases:
                with self.subTest(case=label):
                    self.assertEqual((_run_force(venv_path), venv_path.is_symlink()), ((0, [False]), False))
            if os.name == "posix":
                self.assertEqual((target_dir.is_dir(), sentinel.read_text(encoding="utf-8")), (True, "precious"))
                with self.subTest(case="symlink_unlinked_without_stat_on_target"):
                    no_stat_link = _symlink(root / "no_stat_venv", target_dir / "nested")
                    with patch_obj(Path, "exists", side_effect=PermissionError("no stat")):
                        self.assertTrue(self.setup_env._remove_venv_path(no_stat_link))
                    self.assertFalse(no_stat_link.is_symlink())
            undeletable, create_mock = root / "undeletable_venv", mock.MagicMock()
            undeletable.mkdir()
            rc, _, err = self._run_venv(lambda: self.setup_env.main(["--force"]), undeletable, patch_obj(self.setup_env.shutil, "rmtree", side_effect=PermissionError("locked")), patch_obj(self.setup_env, "create_venv", create_mock))
            self.assertEqual(rc, 1)
            create_mock.assert_not_called()
            self.assertIn("locked", err)

    def test_failed_fresh_install_removes_partial_venv_and_writes_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for label, create_ok, install_ok in (("create_fails", False, True), ("install_fails", True, False)):
                with self.subTest(case=label):
                    venv_dir = Path(tmp) / label / ".venv"

                    def make_partial(path: Path = venv_dir, ret: bool = create_ok) -> bool:
                        (path / "bin").mkdir(parents=True)
                        (path / "bin" / "python").write_text("", encoding="utf-8")
                        return ret

                    rc, _, err = self._run_venv(lambda: self.setup_env.main([]), venv_dir, patch_obj(self.setup_env, "create_venv", side_effect=make_partial), patch_obj(self.setup_env, "install_dependencies", return_value=install_ok))
                    self.assertEqual((rc, venv_dir.exists()), (1, False))
                    self.assertIn("[失败]", err)

    def test_non_force_preserves_existing_file_or_symlink_and_check_mode_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            venv_file, target_dir = root / ".venv", root / "preserve_target"
            venv_file.write_text("sentinel", encoding="utf-8")
            cases: list[tuple[str, Path]] = [("regular_file", venv_file)]
            if os.name == "posix":
                target_dir.mkdir()
                (target_dir / "keep.txt").write_text("keep", encoding="utf-8")
                cases.extend([("dangling_symlink", _symlink(root / "dangling_venv", root / "missing")), ("symlink_to_dir", _symlink(root / "link_dir_venv", target_dir))])
            for label, path in cases:
                with self.subTest(non_force=label):
                    run_mock = mock.MagicMock()
                    rc, _, err = self._run_venv(lambda: self.setup_env.main([]), path, patch_obj(self.setup_env.subprocess, "run", run_mock))
                    self.assertEqual(rc, 1)
                    run_mock.assert_not_called()
                    self.assertIn("[失败]", err)
            self.assertEqual(venv_file.read_text(encoding="utf-8"), "sentinel")
            if os.name == "posix":
                self.assertTrue((root / "dangling_venv").is_symlink() and (root / "link_dir_venv").is_symlink())
                self.assertEqual((target_dir / "keep.txt").read_text(encoding="utf-8"), "keep")
            venv_dir = root / "check_venv"
            for ready, expected_rc, expected_out in ((True, 0, str(venv_dir / "bin" / "python")), (False, 1, "NOT_READY")):
                with self.subTest(check_ready=ready):
                    rc, out, _ = self._run_venv(lambda: self.setup_env.main(["--check"]), venv_dir, patch_obj(self.setup_env, "check_venv", return_value=ready))
                    self.assertEqual((rc, out.strip()), (expected_rc, expected_out))


class CrawlDocsRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.crawl_docs = _load_script("crawl_docs.py", "anolisa_crawl_docs_recovery_test", with_crawl_stubs=True)

    @unittest.skipUnless(os.name == "posix", "Requires POSIX permissions and symlinks")
    def test_write_text_atomic_replaces_symlink_with_0644_not_target_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret, regular = root / "secret.txt", root / "regular.md"
            secret.write_text("top-secret", encoding="utf-8")
            secret.chmod(0o600)
            link_out = _symlink(root / "faq.md", secret)
            self.crawl_docs._write_text_atomic(link_out, "fresh markdown")
            self.assertEqual((link_out.is_symlink(), link_out.read_text(encoding="utf-8"), stat.S_IMODE(link_out.lstat().st_mode)), (False, "fresh markdown", 0o644))
            self.assertEqual((secret.read_text(encoding="utf-8"), stat.S_IMODE(secret.stat().st_mode)), ("top-secret", 0o600))
            regular.write_text("old", encoding="utf-8")
            regular.chmod(0o640)
            self.crawl_docs._write_text_atomic(regular, "updated")
            self.assertEqual(stat.S_IMODE(regular.lstat().st_mode), 0o640)

    def test_write_text_atomic_closes_fd_and_unlinks_tmp_on_fdopen_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, created_fds, closed_fds = Path(tmp), [], []
            real_mkstemp, real_close = self.crawl_docs.tempfile.mkstemp, self.crawl_docs.os.close

            def tracking_mkstemp(*args, **kwargs):
                fd, name = real_mkstemp(*args, **kwargs)
                created_fds.append(fd)
                return fd, name

            def tracking_close(fd: int) -> None:
                closed_fds.append(fd)
                real_close(fd)

            try:
                with self.assertRaisesRegex(OSError, "fdopen boom"):
                    _run_patched(lambda: self.crawl_docs._write_text_atomic(root / "faq.md", "hello"), patch_obj(self.crawl_docs.tempfile, "mkstemp", side_effect=tracking_mkstemp), patch_obj(self.crawl_docs.os, "fdopen", side_effect=OSError("fdopen boom")), patch_obj(self.crawl_docs.os, "close", side_effect=tracking_close))
                self.assertEqual((len(created_fds), created_fds[0] in closed_fds, list(root.glob("*.tmp"))), (1, True, []))
            finally:
                for fd in created_fds:
                    if fd not in closed_fds:
                        real_close(fd)

    def test_main_rejects_invalid_or_unwritable_output_dir_before_network(self) -> None:
        with contextlib.ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            file_path, writable_dir = root / "file_out", root / "mock_readonly"
            file_path.write_text("not a dir", encoding="utf-8")
            writable_dir.mkdir()
            cases: list[tuple[str, Path, bool]] = [("regular_file", file_path, False), ("blocked_ancestor", file_path / "nested", False), ("mocked_not_writable", writable_dir, True)]
            if os.name == "posix":
                cases.append(("dangling_symlink", _symlink(root / "dangling_out", root / "missing"), False))
            if _is_non_root_posix():
                cases.extend([(label, _mk_chmod(stack, root / label, perm), False) for label, perm in (("posix_readonly_dir", 0o555), ("posix_non_searchable_dir", 0o666))])
            for label, target, mock_ro in cases:
                with self.subTest(case=label):
                    get_mock = mock.MagicMock()
                    rc, _, err = _run_patched(lambda t=target: self.crawl_docs.main(["--output-dir", str(t)]), patch_obj(self.crawl_docs.os, "access", return_value=False) if mock_ro else None, patch_obj(self.crawl_docs.requests, "get", get_mock))
                    self.assertEqual((rc, bool(err.strip())), (1, True))
                    get_mock.assert_not_called()

    def test_crawl_all_docs_isolates_per_doc_save_error_and_summary_error(self) -> None:
        def _run_crawl(out_dir: Path, doc_urls: list[tuple[str, str]]) -> tuple[int, str]:
            rc, _, err = _run_patched(
                lambda: self.crawl_docs.main(["--output-dir", str(out_dir)]),
                patch_obj(self.crawl_docs, "DOC_URLS", doc_urls),
                patch_obj(self.crawl_docs, "get_page_content", return_value="<html/>"),
                patch_obj(self.crawl_docs, "extract_markdown", side_effect=lambda _h, u: {"url": u, "full_url": f"{self.crawl_docs.BASE_URL}{u}", "title": "FAQ", "last_modified": "", "content": "ANOLISA guide cached content."}),
                patch_obj(self.crawl_docs.time, "sleep"),
            )
            return rc, err

        with tempfile.TemporaryDirectory() as tmp:
            ref_dir, bad_summary_dir = Path(tmp) / "docs", Path(tmp) / "summary_blocked"
            (ref_dir / "blocked.md").mkdir(parents=True)
            rc, err = _run_crawl(ref_dir, [("blocked", "/zh/alinux/blocked"), ("good", "/zh/alinux/good")])
            self.assertEqual((rc, list(ref_dir.glob("*.tmp"))), (1, []))
            self.assertIn("blocked.md", err)
            self.assertIn("ANOLISA guide cached content.", (ref_dir / "good.md").read_text(encoding="utf-8"))
            summary = json.loads((ref_dir / "crawl_summary.json").read_text(encoding="utf-8"))
            self.assertEqual((summary["total_docs"], summary["success_count"], summary["failed_count"]), (2, 1, 1))
            self.assertEqual({e["filename"]: e["status"] for e in summary["results"]}, {"blocked": "failed", "good": "success"})
            (bad_summary_dir / "crawl_summary.json").mkdir(parents=True)
            rc2, err2 = _run_crawl(bad_summary_dir, [("good", "/zh/alinux/good")])
            self.assertEqual((rc2, bool(err2.strip()), list(bad_summary_dir.glob("*.tmp"))), (1, True, []))


if __name__ == "__main__":
    unittest.main()
