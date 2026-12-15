#!/usr/bin/env python3
"""Regression tests for UTF-8 BOM handling in install-claude-code.sh."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import unittest
from codecs import BOM_UTF8
from pathlib import Path

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "ai"
    / "install-claude-code"
    / "scripts"
    / "install-claude-code.sh"
)


class TestClaudeCodeUtf8Bom(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="claude-bom-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.stubs = self.root / "bin"
        self.stubs.mkdir()
        curl_stub = (
            '#!/bin/sh\n'
            'mkdir -p "$HOME/.local/bin"\n'
            'printf \'#!/bin/sh\\necho "fake-claude 0.0.0"\\n\' > "$HOME/.local/bin/claude"\n'
            'chmod +x "$HOME/.local/bin/claude"\n'
        )
        for name, body in (("curl", curl_stub), ("rpm", "#!/bin/sh\nexit 0\n")):
            stub = self.stubs / name
            stub.write_text(body, encoding="utf-8")
            stub.chmod(0o755)
        self.settings = self.home / ".claude" / "settings.json"
        self.settings.parent.mkdir(parents=True, exist_ok=True)

    def _run_config(self, api_key: str = "test-dashscope-token") -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["HOME"] = str(self.home)
        env["CLAUDE_API_KEY"] = api_key
        env["PATH"] = f"{self.stubs}:{self.home / '.local' / 'bin'}:{env.get('PATH', '')}"
        return subprocess.run(
            ["bash", str(SCRIPT), "--config", "--skip-tokenless"],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )

    def _backups(self) -> list[Path]:
        return sorted(self.settings.parent.glob("settings.json.bak*"))

    def test_utf8_bom_settings_preserved_and_backup_keeps_raw_bytes(self) -> None:
        payload = {
            "permissions": {"allow": ["Bash(ls:*)"]},
            "env": {"KEEP_ME": "yes"},
            "note": "alpha\ufeff测试",
        }
        raw = BOM_UTF8 + (json.dumps(payload, ensure_ascii=False) + "\r\n").encode("utf-8")
        self.settings.write_bytes(raw)
        self.settings.chmod(0o640)

        result = self._run_config()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        merged = json.loads(self.settings.read_text(encoding="utf-8"))
        self.assertEqual(merged["permissions"], payload["permissions"])
        self.assertEqual(merged["note"], payload["note"])
        self.assertEqual(merged["env"]["KEEP_ME"], "yes")
        self.assertEqual(merged["env"]["ANTHROPIC_AUTH_TOKEN"], "test-dashscope-token")
        self.assertEqual(stat.S_IMODE(self.settings.stat().st_mode), 0o640)

        backups = self._backups()
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), raw)
        self.assertEqual(stat.S_IMODE(backups[0].stat().st_mode), 0o600)

    def test_invalid_bom_inputs_leave_settings_untouched(self) -> None:
        cases = (
            BOM_UTF8 + b"{",
            BOM_UTF8 + BOM_UTF8 + b"{}",
            BOM_UTF8 + b'{"note":"\xff"}',
            "{}".encode("utf-16"),
        )
        for raw in cases:
            with self.subTest(raw=raw):
                for old in self._backups():
                    old.unlink()
                self.settings.write_bytes(raw)
                result = self._run_config()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("untouched", result.stdout)
                self.assertIn("cannot read", result.stderr)
                self.assertEqual(self.settings.read_bytes(), raw)
                self.assertEqual(self._backups(), [])

    def test_plain_utf8_control_remains_compatible(self) -> None:
        self.settings.write_text(json.dumps({"env": {"KEEP_ME": "1"}}), encoding="utf-8")
        result = self._run_config()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        merged = json.loads(self.settings.read_text(encoding="utf-8"))
        self.assertEqual(merged["env"]["KEEP_ME"], "1")
        self.assertEqual(merged["env"]["ANTHROPIC_AUTH_TOKEN"], "test-dashscope-token")


if __name__ == "__main__":
    unittest.main()
