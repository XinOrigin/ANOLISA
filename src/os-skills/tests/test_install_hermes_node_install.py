#!/usr/bin/env python3
"""Regression tests for install-hermes/scripts/install.sh install_node().

Covers:
1. A failing `tar` extraction under `set -e` must not abort the whole Hermes
   installer or leak the temporary extraction directory; it must warn, clean
   up `tmp_dir`, set `HAS_NODE=false`, and return 0.
2. On hosts without `xz` on PATH, `install_node()` must fall back to the
   `.tar.gz` Node.js archive instead of selecting `.tar.xz`, while fetching
   the Node.js index page only once.
3. An extracted `node-v*` directory lacking an executable `bin/node` must fail
   closed before replacing any existing `$HERMES_HOME/node` installation.
4. Control paths: `.tar.gz`-only index (single fetch) and `.tar.xz` selection
   when `xz` is present on PATH.
"""

import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "ai"
    / "install-hermes"
    / "scripts"
    / "install.sh"
)

REAL_TOOLS = ("bash", "grep", "head", "ls", "mkdir", "mktemp", "mv", "rm", "ln", "tar", "gzip", "uname", "cat", "cp")


def _make_node_tarball(
    dest: Path,
    root_name: str,
    include_node_bin: bool = True,
    node_body: bytes = b"#!/bin/sh\necho v22.14.0\n",
) -> None:
    """Create a minimal real `.tar.gz` Node.js archive for extraction tests."""
    with tarfile.open(dest, "w:gz") as tf:
        dir_info = tarfile.TarInfo(name=root_name)
        dir_info.type = tarfile.DIRTYPE
        dir_info.mode = 0o755
        tf.addfile(dir_info)

        if include_node_bin:
            bin_dir = tarfile.TarInfo(name=f"{root_name}/bin")
            bin_dir.type = tarfile.DIRTYPE
            bin_dir.mode = 0o755
            tf.addfile(bin_dir)

            for tool, body in (
                ("node", node_body),
                ("npm", b"#!/bin/sh\necho 10.9.0\n"),
                ("npx", b"#!/bin/sh\necho 10.9.0\n"),
            ):
                info = tarfile.TarInfo(name=f"{root_name}/bin/{tool}")
                info.size = len(body)
                info.mode = 0o755
                tf.addfile(info, io.BytesIO(body))


@unittest.skipUnless(os.name == "posix", "POSIX bash is required")
class HermesInstallNodeTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not SCRIPT.is_file():
            raise unittest.SkipTest(f"missing script: {SCRIPT}")
        missing = [t for t in REAL_TOOLS if not shutil.which(t)]
        if missing:
            raise unittest.SkipTest(f"missing host tools: {', '.join(missing)}")

    def _build_harness(self, root: Path, epilogue: str) -> Path:
        """Copy install.sh without its trailing `main` and append test driver."""
        body = SCRIPT.read_text(encoding="utf-8").rstrip()
        self.assertTrue(
            body.endswith("main"),
            "install.sh must end with a bare `main` invocation",
        )
        harness = root / "harness.sh"
        harness.write_text(body[: -len("main")] + "\n" + epilogue + "\n", encoding="utf-8")
        harness.chmod(0o755)
        return harness

    def _make_hermetic_bin(self, root: Path, *, include_xz: bool = False) -> Path:
        bindir = root / "bin"
        bindir.mkdir()
        for tool in REAL_TOOLS:
            real = shutil.which(tool)
            if real:
                os.symlink(real, bindir / tool)
        if include_xz:
            xz_stub = bindir / "xz"
            xz_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            xz_stub.chmod(0o755)
        return bindir

    def _run_harness(
        self,
        root: Path,
        bindir: Path,
        harness: Path,
        tmpdir: Path,
        home: Path,
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "HOME": str(home),
            "HERMES_HOME": str(home / ".hermes"),
            "PATH": str(bindir),
            "TMPDIR": str(tmpdir),
            "LC_ALL": "C",
        }
        return subprocess.run(
            [str(bindir / "bash"), str(harness)],
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_extraction_failure_degrades_gracefully_and_cleans_temp_dir(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir()
            tmpdir = root / "tmp"
            tmpdir.mkdir()
            bindir = self._make_hermetic_bin(root, include_xz=True)

            # Pre-existing node install must not be touched when extraction fails.
            existing_node = home / ".hermes" / "node" / "bin" / "node"
            existing_node.parent.mkdir(parents=True)
            existing_node.write_text("#!/bin/sh\necho existing\n", encoding="utf-8")
            existing_node.chmod(0o755)

            # Stub curl to serve index + dummy archive; stub tar to fail with exit 2.
            (bindir / "curl").write_text(
                "#!/bin/sh\n"
                'if [ "$2" = "-o" ] || [ "$3" = "-o" ]; then\n'
                '  out=""\n'
                '  while [ $# -gt 0 ]; do\n'
                '    if [ "$1" = "-o" ]; then out="$2"; shift 2; continue; fi\n'
                "    shift\n"
                "  done\n"
                '  printf "corrupt" > "$out"\n'
                "  exit 0\n"
                "fi\n"
                'echo "node-v22.14.0-linux-x64.tar.xz"\n'
                'echo "node-v22.14.0-linux-x64.tar.gz"\n',
                encoding="utf-8",
            )
            (bindir / "curl").chmod(0o755)

            os.unlink(bindir / "tar")
            (bindir / "tar").write_text(
                "#!/bin/sh\necho 'tar: simulated corrupt archive' >&2\nexit 2\n",
                encoding="utf-8",
            )
            (bindir / "tar").chmod(0o755)

            os.unlink(bindir / "uname")
            (bindir / "uname").write_text("#!/bin/sh\necho x86_64\n", encoding="utf-8")
            (bindir / "uname").chmod(0o755)

            harness = self._build_harness(
                root,
                'OS="linux"\nDISTRO="ubuntu"\nHAS_NODE=unset\ninstall_node\n'
                'echo "AFTER_INSTALL_NODE HAS_NODE=$HAS_NODE"\n',
            )
            res = self._run_harness(root, bindir, harness, tmpdir, home)

            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            self.assertIn("AFTER_INSTALL_NODE HAS_NODE=false", res.stdout)
            self.assertIn("Extraction failed", res.stdout)
            self.assertEqual(
                list(tmpdir.iterdir()),
                [],
                f"tmp_dir leaked after extraction failure: {list(tmpdir.iterdir())}",
            )
            self.assertIn("existing", existing_node.read_text(encoding="utf-8"))

    def test_missing_xz_falls_back_to_tar_gz_and_fetches_index_once(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir()
            tmpdir = root / "tmp"
            tmpdir.mkdir()
            bindir = self._make_hermetic_bin(root, include_xz=False)

            tarball_src = root / "node-v22.14.0-linux-x64.tar.gz"
            _make_node_tarball(tarball_src, "node-v22.14.0-linux-x64", include_node_bin=True)
            curl_log = root / "curl.log"

            (bindir / "curl").write_text(
                "#!/bin/sh\n"
                'url=""\n'
                'out=""\n'
                'while [ $# -gt 0 ]; do\n'
                '  case "$1" in\n'
                '    -o) out="$2"; shift 2 ;;\n'
                '    -*) shift ;;\n'
                '    *) url="$1"; shift ;;\n'
                "  esac\n"
                "done\n"
                f'printf "%s\\n" "$url" >> "{curl_log}"\n'
                'if [ -n "$out" ]; then\n'
                f'  cp "{tarball_src}" "$out"\n'
                "  exit 0\n"
                "fi\n"
                'echo \'<a href="node-v22.14.0-linux-x64.tar.xz">xz</a>\'\n'
                'echo \'<a href="node-v22.14.0-linux-x64.tar.gz">gz</a>\'\n',
                encoding="utf-8",
            )
            (bindir / "curl").chmod(0o755)

            os.unlink(bindir / "uname")
            (bindir / "uname").write_text("#!/bin/sh\necho x86_64\n", encoding="utf-8")
            (bindir / "uname").chmod(0o755)

            harness = self._build_harness(
                root,
                'OS="linux"\nDISTRO="alinux"\nHAS_NODE=unset\ninstall_node\n'
                'echo "AFTER_INSTALL_NODE HAS_NODE=$HAS_NODE"\n',
            )
            res = self._run_harness(root, bindir, harness, tmpdir, home)

            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            self.assertIn("AFTER_INSTALL_NODE HAS_NODE=true", res.stdout)
            urls = curl_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                urls,
                [
                    "https://nodejs.org/dist/latest-v22.x/",
                    "https://nodejs.org/dist/latest-v22.x/node-v22.14.0-linux-x64.tar.gz",
                ],
                f"expected single index fetch + .tar.gz download, got {urls}",
            )
            self.assertTrue((home / ".hermes" / "node" / "bin" / "node").is_file())
            self.assertTrue((home / ".local" / "bin" / "node").is_symlink())
            self.assertEqual(list(tmpdir.iterdir()), [])

    def test_incomplete_extraction_without_bin_node_preserves_existing_install(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir()
            tmpdir = root / "tmp"
            tmpdir.mkdir()
            bindir = self._make_hermetic_bin(root, include_xz=False)

            existing_node = home / ".hermes" / "node" / "bin" / "node"
            existing_node.parent.mkdir(parents=True)
            existing_node.write_text("#!/bin/sh\necho existing-good\n", encoding="utf-8")
            existing_node.chmod(0o755)

            bad_tarball = root / "incomplete.tar.gz"
            _make_node_tarball(bad_tarball, "node-v22.14.0-linux-x64", include_node_bin=False)

            (bindir / "curl").write_text(
                "#!/bin/sh\n"
                'out=""\n'
                'while [ $# -gt 0 ]; do\n'
                '  case "$1" in\n'
                '    -o) out="$2"; shift 2 ;;\n'
                '    *) shift ;;\n'
                "  esac\n"
                "done\n"
                'if [ -n "$out" ]; then\n'
                f'  cp "{bad_tarball}" "$out"\n'
                "  exit 0\n"
                "fi\n"
                'echo "node-v22.14.0-linux-x64.tar.gz"\n',
                encoding="utf-8",
            )
            (bindir / "curl").chmod(0o755)

            os.unlink(bindir / "uname")
            (bindir / "uname").write_text("#!/bin/sh\necho x86_64\n", encoding="utf-8")
            (bindir / "uname").chmod(0o755)

            harness = self._build_harness(
                root,
                'OS="linux"\nDISTRO="ubuntu"\nHAS_NODE=unset\ninstall_node\n'
                'echo "AFTER_INSTALL_NODE HAS_NODE=$HAS_NODE"\n',
            )
            res = self._run_harness(root, bindir, harness, tmpdir, home)

            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            self.assertIn("AFTER_INSTALL_NODE HAS_NODE=false", res.stdout)
            self.assertIn("Extraction failed", res.stdout)
            self.assertEqual(list(tmpdir.iterdir()), [])
            self.assertTrue(existing_node.is_file())
            self.assertIn("existing-good", existing_node.read_text(encoding="utf-8"))

    def test_xz_present_prefers_tar_xz_and_gz_only_index_fetches_once(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir()
            tmpdir = root / "tmp"
            tmpdir.mkdir()
            bindir = self._make_hermetic_bin(root, include_xz=True)

            tarball_src = root / "node-v22.14.0-linux-x64.tar.gz"
            _make_node_tarball(tarball_src, "node-v22.14.0-linux-x64", include_node_bin=True)
            curl_log = root / "curl_gz_only.log"

            # Subtest 1: index only lists .tar.gz even with xz present -> single index fetch
            (bindir / "curl").write_text(
                "#!/bin/sh\n"
                'url=""\n'
                'out=""\n'
                'while [ $# -gt 0 ]; do\n'
                '  case "$1" in\n'
                '    -o) out="$2"; shift 2 ;;\n'
                '    -*) shift ;;\n'
                '    *) url="$1"; shift ;;\n'
                "  esac\n"
                "done\n"
                f'printf "%s\\n" "$url" >> "{curl_log}"\n'
                'if [ -n "$out" ]; then\n'
                f'  cp "{tarball_src}" "$out"\n'
                "  exit 0\n"
                "fi\n"
                'echo "node-v22.14.0-linux-x64.tar.gz"\n',
                encoding="utf-8",
            )
            (bindir / "curl").chmod(0o755)

            os.unlink(bindir / "uname")
            (bindir / "uname").write_text("#!/bin/sh\necho x86_64\n", encoding="utf-8")
            (bindir / "uname").chmod(0o755)

            harness = self._build_harness(
                root,
                'OS="linux"\nDISTRO="ubuntu"\nHAS_NODE=unset\ninstall_node\n'
                'echo "AFTER_INSTALL_NODE HAS_NODE=$HAS_NODE"\n',
            )
            res = self._run_harness(root, bindir, harness, tmpdir, home)
            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            self.assertIn("AFTER_INSTALL_NODE HAS_NODE=true", res.stdout)
            urls = curl_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                urls,
                [
                    "https://nodejs.org/dist/latest-v22.x/",
                    "https://nodejs.org/dist/latest-v22.x/node-v22.14.0-linux-x64.tar.gz",
                ],
            )

            # Subtest 2: xz present and index lists both -> picks .tar.xz
            curl_xz_log = root / "curl_xz.log"
            (bindir / "curl").write_text(
                "#!/bin/sh\n"
                'url=""\n'
                'out=""\n'
                'while [ $# -gt 0 ]; do\n'
                '  case "$1" in\n'
                '    -o) out="$2"; shift 2 ;;\n'
                '    -*) shift ;;\n'
                '    *) url="$1"; shift ;;\n'
                "  esac\n"
                "done\n"
                f'printf "%s\\n" "$url" >> "{curl_xz_log}"\n'
                'if [ -n "$out" ]; then\n'
                '  exit 1\n'
                "fi\n"
                'echo "node-v22.14.0-linux-x64.tar.xz"\n'
                'echo "node-v22.14.0-linux-x64.tar.gz"\n',
                encoding="utf-8",
            )
            (bindir / "curl").chmod(0o755)
            res2 = self._run_harness(root, bindir, harness, tmpdir, home)
            self.assertEqual(res2.returncode, 0, msg=res2.stdout + res2.stderr)
            self.assertIn("AFTER_INSTALL_NODE HAS_NODE=false", res2.stdout)
            urls2 = curl_xz_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                urls2,
                [
                    "https://nodejs.org/dist/latest-v22.x/",
                    "https://nodejs.org/dist/latest-v22.x/node-v22.14.0-linux-x64.tar.xz",
                ],
            )

    def test_unrunnable_node_binary_preserves_existing_install_and_cleans_tmp(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir()
            tmpdir = root / "tmp"
            tmpdir.mkdir()
            bindir = self._make_hermetic_bin(root, include_xz=False)

            existing_node = home / ".hermes" / "node" / "bin" / "node"
            existing_node.parent.mkdir(parents=True)
            existing_node.write_text("#!/bin/sh\necho existing-abi-ok\n", encoding="utf-8")
            existing_node.chmod(0o755)

            bad_abi_tarball = root / "bad_abi.tar.gz"
            _make_node_tarball(
                bad_abi_tarball,
                "node-v22.14.0-linux-x64",
                include_node_bin=True,
                node_body=b"#!/bin/sh\nexit 127\n",
            )

            (bindir / "curl").write_text(
                "#!/bin/sh\n"
                'out=""\n'
                'while [ $# -gt 0 ]; do\n'
                '  case "$1" in\n'
                '    -o) out="$2"; shift 2 ;;\n'
                '    *) shift ;;\n'
                "  esac\n"
                "done\n"
                'if [ -n "$out" ]; then\n'
                f'  cp "{bad_abi_tarball}" "$out"\n'
                "  exit 0\n"
                "fi\n"
                'echo "node-v22.14.0-linux-x64.tar.gz"\n',
                encoding="utf-8",
            )
            (bindir / "curl").chmod(0o755)
            os.unlink(bindir / "uname")
            (bindir / "uname").write_text("#!/bin/sh\necho x86_64\n", encoding="utf-8")
            (bindir / "uname").chmod(0o755)

            harness = self._build_harness(
                root,
                'OS="linux"\nDISTRO="ubuntu"\nHAS_NODE=unset\ninstall_node\n'
                'echo "AFTER_INSTALL_NODE HAS_NODE=$HAS_NODE"\n',
            )
            res = self._run_harness(root, bindir, harness, tmpdir, home)

            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            self.assertIn("AFTER_INSTALL_NODE HAS_NODE=false", res.stdout)
            self.assertEqual(list(tmpdir.iterdir()), [])
            self.assertIn("existing-abi-ok", existing_node.read_text(encoding="utf-8"))

    def test_staging_mv_failure_preserves_existing_install_and_cleans_tmp(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir()
            tmpdir = root / "tmp"
            tmpdir.mkdir()
            bindir = self._make_hermetic_bin(root, include_xz=False)

            existing_node = home / ".hermes" / "node" / "bin" / "node"
            existing_node.parent.mkdir(parents=True)
            existing_node.write_text("#!/bin/sh\necho existing-before-mv\n", encoding="utf-8")
            existing_node.chmod(0o755)

            tarball_src = root / "node-v22.14.0-linux-x64.tar.gz"
            _make_node_tarball(tarball_src, "node-v22.14.0-linux-x64", include_node_bin=True)

            (bindir / "curl").write_text(
                "#!/bin/sh\n"
                'out=""\n'
                'while [ $# -gt 0 ]; do\n'
                '  case "$1" in\n'
                '    -o) out="$2"; shift 2 ;;\n'
                '    *) shift ;;\n'
                "  esac\n"
                "done\n"
                'if [ -n "$out" ]; then\n'
                f'  cp "{tarball_src}" "$out"\n'
                "  exit 0\n"
                "fi\n"
                'echo "node-v22.14.0-linux-x64.tar.gz"\n',
                encoding="utf-8",
            )
            (bindir / "curl").chmod(0o755)
            os.unlink(bindir / "uname")
            (bindir / "uname").write_text("#!/bin/sh\necho x86_64\n", encoding="utf-8")
            (bindir / "uname").chmod(0o755)

            # Force staging mv to fail (e.g. target filesystem full / cross-device error).
            os.unlink(bindir / "mv")
            (bindir / "mv").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            (bindir / "mv").chmod(0o755)

            harness = self._build_harness(
                root,
                'OS="linux"\nDISTRO="ubuntu"\nHAS_NODE=unset\ninstall_node\n'
                'echo "AFTER_INSTALL_NODE HAS_NODE=$HAS_NODE"\n',
            )
            res = self._run_harness(root, bindir, harness, tmpdir, home)

            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            self.assertIn("AFTER_INSTALL_NODE HAS_NODE=false", res.stdout)
            self.assertEqual(list(tmpdir.iterdir()), [])
            self.assertTrue(existing_node.is_file())
            self.assertIn("existing-before-mv", existing_node.read_text(encoding="utf-8"))

    def test_termux_node_version_probe_failure_does_not_abort(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir()
            tmpdir = root / "tmp"
            tmpdir.mkdir()
            bindir = self._make_hermetic_bin(root, include_xz=False)

            (bindir / "pkg").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (bindir / "pkg").chmod(0o755)
            (bindir / "node").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            (bindir / "node").chmod(0o755)

            harness = self._build_harness(
                root,
                'OS="android"\nDISTRO="termux"\nHAS_NODE=unset\ninstall_node\n'
                'echo "AFTER_INSTALL_NODE HAS_NODE=$HAS_NODE"\n',
            )
            res = self._run_harness(root, bindir, harness, tmpdir, home)

            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            self.assertIn("AFTER_INSTALL_NODE HAS_NODE=true", res.stdout)


if __name__ == "__main__":
    unittest.main()
