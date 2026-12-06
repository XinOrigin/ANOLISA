"""Regression and security-invariant tests for the systemd-admin operational skill."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / "system-admin" / "systemd-admin"
SKILL_MD = SKILL_DIR / "SKILL.md"
REF_QUICKREF = SKILL_DIR / "references" / "diagnostics-quickref.md"
REF_CHECKLIST = SKILL_DIR / "references" / "unit-safety-checklist.md"
WRAPPER_SH = SKILL_DIR / "scripts" / "systemd-inspect.sh"
DIAGNOSE_PY = SKILL_DIR / "scripts" / "systemd_diagnose.py"
PACKAGE_PY = ROOT / "packaging" / "raw" / "package.py"


def _load_diagnose_module():
    spec = importlib.util.spec_from_file_location("systemd_diagnose", str(DIAGNOSE_PY))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write_fake_python_script(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    path.chmod(0o755)
    return path


class SystemdAdminMetadataTests(unittest.TestCase):
    def test_skill_files_frontmatter_and_umask_safe_modes(self) -> None:
        for req in (SKILL_MD, REF_QUICKREF, REF_CHECKLIST, WRAPPER_SH, DIAGNOSE_PY):
            self.assertTrue(req.is_file(), f"missing required file: {req}")

        # Umask 0027 / 0077 safe executable permission check.
        for exe in (WRAPPER_SH, DIAGNOSE_PY):
            mode = stat.S_IMODE(exe.stat().st_mode)
            self.assertEqual(mode & 0o700, 0o700, f"{exe} must be owner-rwx")
            self.assertEqual(mode & 0o022, 0, f"{exe} must not be group/world-writable")

        for doc in (SKILL_MD, REF_QUICKREF, REF_CHECKLIST):
            mode = stat.S_IMODE(doc.stat().st_mode)
            self.assertEqual(mode & 0o111, 0, f"{doc} must not be executable")

        text = SKILL_MD.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("---\n"))
        frontmatter = text.split("---\n", 2)[1]
        for expected in (
            "name: systemd-admin",
            "version: 0.1.0",
            "layer: system",
            "lifecycle: production",
            "category: system-admin",
            "dependencies: []",
            "license: Apache-2.0",
            "maintainers:",
        ):
            self.assertIn(expected, frontmatter)

    def test_manifest_and_bilingual_readme_registrations(self) -> None:
        manifest = (ROOT / "component.toml").read_text(encoding="utf-8")
        self.assertEqual(manifest.count('name = "systemd-admin"'), 2)
        self.assertEqual(manifest.count('source = "{datadir}/skills/systemd-admin/"'), 2)

        readme_en = (ROOT / "README.md").read_text(encoding="utf-8")
        readme_zh = (ROOT / "README_zh.md").read_text(encoding="utf-8")
        self.assertIn("- **systemd-admin** —", readme_en)
        self.assertIn("- **systemd-admin** —", readme_zh)
        self.assertLess(
            readme_en.index("- **storage-resize**"),
            readme_en.index("- **systemd-admin**"),
        )
        self.assertLess(
            readme_zh.index("- **storage-resize**"),
            readme_zh.index("- **systemd-admin**"),
        )

    def test_diagnose_script_preserves_python38_syntax(self) -> None:
        source = DIAGNOSE_PY.read_text(encoding="utf-8")
        ast.parse(source, filename=str(DIAGNOSE_PY), feature_version=(3, 8))


class SystemdDiagnoseHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_diagnose_module()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_path = Path(self.tmp.name)

    def _run_cli(
        self, *args: str, env_extra: dict | None = None, via_wrapper: bool = False
    ) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if env_extra:
            env.update(env_extra)
        cmd = [str(WRAPPER_SH), *args] if via_wrapper else [sys.executable, "-B", str(DIAGNOSE_PY), *args]
        return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=15)

    def test_pre_subcommand_flags_are_not_clobbered(self) -> None:
        parser = self.mod.build_parser()
        ns1 = parser.parse_args(["--json", "--unit", "nginx.service", "--timeout", "15", "status"])
        self.assertTrue(ns1.json)
        self.assertEqual(ns1.unit, "nginx.service")
        self.assertEqual(ns1.timeout, 15)
        self.assertEqual(ns1.command, "status")

        ns2 = parser.parse_args(["--json", "--lines", "12", "--since", "10 min ago", "journal"])
        self.assertTrue(ns2.json)
        self.assertEqual(ns2.lines, 12)
        self.assertEqual(ns2.since, "10 min ago")
        self.assertEqual(ns2.command, "journal")

        ns3 = parser.parse_args(["--offline", "--file", "/tmp/a.service", "unit-check"])
        self.assertTrue(ns3.offline)
        self.assertEqual(ns3.file, "/tmp/a.service")
        self.assertEqual(ns3.command, "unit-check")

        # Post-subcommand flags still work and override defaults.
        ns4 = parser.parse_args(["status", "--json", "--unit", "sshd.service", "--timeout", "7"])
        self.assertTrue(ns4.json)
        self.assertEqual(ns4.unit, "sshd.service")
        self.assertEqual(ns4.timeout, 7)

    def test_argument_injection_and_stdin_dash_rejected(self) -> None:
        bad_invocations = [
            ["status", "--unit=--root=/etc"],
            ["status", "--unit", "nginx\nssh"],
            ["status", "--unit", "nginx\rssh"],
            ["journal", "--since=--help"],
            ["unit-check", "--file=-"],
            ["unit-check", "--file=--verify"],
            ["journal", "--log-file=-"],
            ["status", "--systemctl-bin=-evil"],
            ["journal", "--journalctl-bin=-evil"],
            ["unit-check", "--file", "/tmp/x.service", "--systemd-analyze-bin=-evil"],
        ]
        for argv in bad_invocations:
            with self.subTest(argv=argv):
                res = self._run_cli("--json", *argv)
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                payload = json.loads(res.stdout)
                self.assertFalse(payload["ok"])
                self.assertIn("error", payload)

        with self.assertRaises(self.mod.ValidationError):
            self.mod._validate_arg("foo\x00bar", "--unit")

    def test_subprocess_passes_lc_all_c_and_double_dash_separators(self) -> None:
        argv_log = self.tmp_path / "argv.jsonl"
        fake_bin = _write_fake_python_script(
            self.tmp_path / "fake_tool",
            f"""
import json, os, sys
entry = {{
    "argv": sys.argv[1:],
    "LC_ALL": os.environ.get("LC_ALL"),
    "LANG": os.environ.get("LANG"),
}}
with open({str(argv_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(entry) + "\\n")
args = sys.argv[1:]
if args and args[0] == "is-system-running":
    print("running")
elif args and args[0] == "--version":
    print("systemd 255 (255.4)")
elif args and args[0] == "is-active":
    print("active")
elif args and args[0] == "show":
    print("Id=demo.service")
    print("LoadState=loaded")
    print("ActiveState=active")
    print("SubState=running")
    print("Result=success")
    print("NRestarts=0")
    print("Environment=APP_ENV=prod PASSWORD=topsecretval API_KEY=k_999")
elif args and args[0] == "verify":
    sys.exit(0)
else:
    print("2026-12-06T08:00:00+0000 host demo[1]: started ok")
""",
        )

        unit_file = self.tmp_path / "demo.service"
        unit_file.write_text(
            "[Unit]\nDescription=Demo\n[Service]\nExecStart=/usr/bin/demo\nUser=demo\n",
            encoding="utf-8",
        )

        locale_env = {"LC_ALL": "zh_CN.UTF-8", "LANG": "fr_FR.UTF-8"}

        res_status = self._run_cli(
            "--json",
            "--unit",
            "demo.service",
            "--systemctl-bin",
            str(fake_bin),
            "status",
            env_extra=locale_env,
        )
        self.assertEqual(res_status.returncode, 0, res_status.stdout + res_status.stderr)
        status_data = json.loads(res_status.stdout)
        self.assertTrue(status_data["ok"])
        self.assertNotIn("topsecretval", res_status.stdout)
        self.assertNotIn("k_999", res_status.stdout)
        self.assertIn("PASSWORD=[REDACTED]", status_data["unit"]["environment_redacted"])
        self.assertIn("API_KEY=[REDACTED]", status_data["unit"]["environment_redacted"])

        res_journal = self._run_cli(
            "journal",
            "--json",
            "--unit",
            "demo",
            "--journalctl-bin",
            str(fake_bin),
            env_extra=locale_env,
        )
        self.assertEqual(res_journal.returncode, 0, res_journal.stdout + res_journal.stderr)

        res_check = self._run_cli(
            "unit-check",
            "--json",
            "--file",
            str(unit_file),
            "--systemd-analyze-bin",
            str(fake_bin),
            env_extra=locale_env,
        )
        self.assertEqual(res_check.returncode, 0, res_check.stdout + res_check.stderr)

        records = [json.loads(ln) for ln in argv_log.read_text(encoding="utf-8").splitlines()]
        self.assertGreaterEqual(len(records), 5)
        for rec in records:
            self.assertEqual(rec["LC_ALL"], "C")
            self.assertEqual(rec["LANG"], "C")

        # Verify "--" precedes unit names in systemctl, journalctl, and systemd-analyze verify.
        seen_is_active = [r["argv"] for r in records if r["argv"][:1] == ["is-active"]]
        self.assertTrue(seen_is_active)
        self.assertEqual(seen_is_active[0][-2:], ["--", "demo.service"])

        seen_show = [r["argv"] for r in records if r["argv"][:1] == ["show"]]
        self.assertTrue(seen_show)
        self.assertEqual(seen_show[0][-2:], ["--", "demo.service"])

        seen_journal = [r["argv"] for r in records if "--output=short-iso" in r["argv"]]
        self.assertTrue(seen_journal)
        dash_idx = seen_journal[0].index("--")
        self.assertEqual(
            seen_journal[0][dash_idx + 1 :],
            ["_SYSTEMD_UNIT=demo.service", "+", "UNIT=demo.service"],
        )

        seen_verify = [r["argv"] for r in records if r["argv"][:1] == ["verify"]]
        self.assertTrue(seen_verify)
        self.assertEqual(seen_verify[0], ["verify", "--", str(unit_file)])

    def test_container_non_systemd_degradation_vs_live_inactive_failed_units(self) -> None:
        container_errors = [
            "System has not been booted with systemd as init system (PID 1). Can't operate.",
            "Failed to connect to bus: No such file or directory",
            "Failed to connect to system scope bus via local transport: No such file or directory",
            "Failed to get D-Bus connection: Operation not permitted",
        ]
        for idx, err_msg in enumerate(container_errors):
            with self.subTest(err_msg=err_msg):
                fake_ctl = _write_fake_python_script(
                    self.tmp_path / f"ctl_container_{idx}",
                    f"""
import sys
if sys.argv[1:2] == ["--version"]:
    print("systemd 255")
    sys.exit(0)
sys.stderr.write({err_msg!r} + "\\n")
sys.exit(1)
""",
                )
                res = self._run_cli(
                    "status", "--json", "--unit", "nginx.service", "--systemctl-bin", str(fake_ctl)
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                payload = json.loads(res.stdout)
                self.assertTrue(payload["ok"])
                self.assertFalse(payload["systemd"]["available"])
                self.assertEqual(payload["systemd"]["state"], "unavailable")
                self.assertFalse(payload["unit"]["available"])
                self.assertEqual(payload["unit"]["state"], "unavailable")

        # Contrast: live systemd with inactive or failed unit returns ok=False, exit 1.
        for bad_state in ("inactive", "failed"):
            with self.subTest(live_unit_state=bad_state):
                fake_ctl = _write_fake_python_script(
                    self.tmp_path / f"ctl_live_{bad_state}",
                    f"""
import sys
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "is-system-running":
    print("degraded" if {bad_state!r} == "failed" else "running")
    sys.exit(1 if {bad_state!r} == "failed" else 0)
elif cmd == "--version":
    print("systemd 255")
elif cmd == "is-active":
    print({bad_state!r})
    sys.exit(3)
elif cmd == "show":
    print("Id=nginx.service")
    print("LoadState=loaded")
    print("ActiveState=" + {bad_state!r})
    print("SubState=dead")
    print("Result=exit-code")
    print("ExecMainStatus=1")
    print("NRestarts=4")
""",
                )
                res = self._run_cli(
                    "status", "--json", "--unit", "nginx.service", "--systemctl-bin", str(fake_ctl)
                )
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                payload = json.loads(res.stdout)
                self.assertFalse(payload["ok"])
                self.assertTrue(payload["systemd"]["available"])
                self.assertEqual(payload["unit"]["state"], bad_state)

    def test_linear_time_secret_redaction_and_pre_slice_ordering(self) -> None:
        # Adversarial backslash sequence that causes exponential backtracking in (?:\\.|[^'])*.
        adversarial_single = "password='" + ("\\a" * 30)
        adversarial_double = 'token="' + ("\\a" * 30)
        adversarial_large = "secret='" + ("\\a" * 2000)

        start = time.monotonic()
        r1 = self.mod.redact_secrets(adversarial_single)
        r2 = self.mod.redact_secrets(adversarial_double)
        r3 = self.mod.redact_secrets(adversarial_large)
        elapsed_ms = (time.monotonic() - start) * 1000.0
        self.assertLess(elapsed_ms, 20.0, f"redaction took {elapsed_ms:.2f}ms (expected <20ms)")
        self.assertEqual(r1, "password=[REDACTED]")
        self.assertEqual(r2, "token=[REDACTED]")
        self.assertEqual(r3, "secret=[REDACTED]")

        cases = [
            (
                "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
                "eyJhbGciOiJIUzI1NiJ9",
                "Authorization: Bearer [REDACTED]",
            ),
            (
                'Cookie: session="quoted secret value"; theme=dark',
                "quoted secret value",
                "Cookie: [REDACTED]",
            ),
            (
                'Set-Cookie: sid="s3cr3t-cookie"; HttpOnly; Secure',
                "s3cr3t-cookie",
                "Set-Cookie: [REDACTED]",
            ),
            (
                'Environment="PASSWORD=my secret pass" "SAFE=ok" API_KEY=ak_live_12345',
                "my secret pass",
                'Environment="PASSWORD=[REDACTED]" "SAFE=ok" API_KEY=[REDACTED]',
            ),
            (
                "db_dsn=postgres://app:super_db_pw@10.0.0.5:5432/prod token=tok_xyz99",
                "super_db_pw",
                "db_dsn=[REDACTED] token=[REDACTED]",
            ),
            (
                "connect postgres://app:uri_secret_pw@10.0.0.5:5432/prod ok",
                "uri_secret_pw",
                "connect postgres://app:[REDACTED]@10.0.0.5:5432/prod ok",
            ),
        ]
        for raw, secret, expected in cases:
            with self.subTest(raw=raw):
                redacted = self.mod.redact_secrets(raw)
                self.assertNotIn(secret, redacted)
                self.assertEqual(redacted, expected)
                self.assertEqual(self.mod.redact_secrets(redacted), redacted)

        # Redaction MUST occur on line[:4096] BEFORE [:300] slicing so a secret
        # straddling the 300-char boundary is never partially exposed.
        prefix = "A" * 285
        long_line = f"{prefix} password=SUPER_SECRET_VALUE_9999 tail"
        formatted = self.mod._format_redacted_line(long_line)
        self.assertLessEqual(len(formatted), 300)
        self.assertNotIn("SUPER_SECRET", formatted)
        self.assertIn("password=[RED", formatted)

    def test_offline_journal_strict_newline_splitting_and_bounds(self) -> None:
        log_path = self.tmp_path / "journal.log"
        # Include Unicode/ASCII non-LF line separators (\x0b, \x0c, \u2028) inside one line.
        tricky_line = "2026-12-06T09:00:00Z host app: part1\x0bpart2\x0cpart3\u2028part4 Authorization: Bearer SECRET_BEARER_XYZ"
        lines_payload = [f"2026-12-06T08:00:{i:02d}Z host app: filler line {i:04d} " + ("x" * 90) for i in range(1500)]
        lines_payload.append(tricky_line)
        log_path.write_text("\n".join(lines_payload) + "\n", encoding="utf-8")

        # max_lines <= 0 returns []
        empty_lines, capped_zero = self.mod.read_tail_lines(str(log_path), 0)
        self.assertEqual(empty_lines, [])
        self.assertFalse(capped_zero)
        neg_lines, _ = self.mod.read_tail_lines(str(log_path), -5)
        self.assertEqual(neg_lines, [])

        # Multi-chunk tail (>128 KiB file) keeps strict "\n" splitting (tricky_line stays 1 line).
        tailed, capped = self.mod.read_tail_lines(str(log_path), 5)
        self.assertFalse(capped)
        self.assertEqual(len(tailed), 5)
        self.assertEqual(tailed[-1], tricky_line)

        res = self._run_cli("journal", "--json", "--log-file", str(log_path), "--lines", "3")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["line_count"], 3)
        self.assertNotIn("SECRET_BEARER_XYZ", res.stdout)
        self.assertIn("Authorization: Bearer [REDACTED]", data["lines"][-1])

    def test_offline_unit_check_audits_safety_and_redacts_environment_secrets(self) -> None:
        bad_unit = self.tmp_path / "risky.service"
        bad_unit.write_text(
            "[Unit]\n"
            "Description=Risky service\n"
            "[Service]\n"
            "Restart=always\n"
            'Environment="DB_PASSWORD=plain_unit_secret_42" API_KEY=unit_key_777\n'
            "KillMode=none\n",
            encoding="utf-8",
        )
        res = self._run_cli("unit-check", "--json", "--offline", "--file", str(bad_unit))
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertFalse(data["ok"])
        codes = {f["code"] for f in data["findings"]}
        self.assertIn("MISSING_EXEC_START", codes)
        self.assertIn("UNSAFE_RESTART_NO_DELAY", codes)
        self.assertIn("SECRET_IN_ENVIRONMENT", codes)
        self.assertIn("DEPRECATED_KILL_MODE", codes)
        self.assertNotIn("plain_unit_secret_42", res.stdout)
        self.assertNotIn("unit_key_777", res.stdout)

        # Good unit passes offline audit.
        good_unit = self.tmp_path / "good.service"
        good_unit.write_text(
            "[Unit]\n"
            "Description=Good service\n"
            "[Service]\n"
            "User=appuser\n"
            "ExecStart=/usr/local/bin/app --serve\n"
            "Restart=on-failure\n"
            "RestartSec=5s\n"
            "EnvironmentFile=/etc/app/secrets.env\n",
            encoding="utf-8",
        )
        res_good = self._run_cli("unit-check", "--json", "--offline", "--file", str(good_unit))
        self.assertEqual(res_good.returncode, 0, res_good.stdout + res_good.stderr)
        good_data = json.loads(res_good.stdout)
        self.assertTrue(good_data["ok"])
        self.assertEqual(good_data["error_count"], 0)
        self.assertEqual(good_data["warning_count"], 0)

        # Directory path must fail cleanly (is_file check).
        res_dir = self._run_cli("unit-check", "--json", "--offline", "--file", str(self.tmp_path))
        self.assertEqual(res_dir.returncode, 1)
        self.assertIn("not a regular file", json.loads(res_dir.stdout)["error"])

        # Files exceeding bounded limit fail cleanly without loading all bytes.
        small_file = self.tmp_path / "oversized.service"
        small_file.write_bytes(b"a" * 256)
        with self.assertRaises(self.mod.FileLimitError):
            self.mod.read_bounded_file(str(small_file), max_bytes=128)

    def test_multiline_continuation_with_embedded_comments_detects_secret(self) -> None:
        unit_file = self.tmp_path / "continued.service"
        unit_file.write_text(
            "[Unit]\n"
            "Description=Continued environment\n"
            "[Service]\n"
            "User=appuser\n"
            "ExecStart=/usr/bin/app\n"
            "Environment=FOO=1 \\\n"
            "# embedded hash comment\n"
            "; embedded semicolon comment\n"
            "  PASSWORD=supersecret\n",
            encoding="utf-8",
        )
        res = self._run_cli("unit-check", "--json", "--offline", "--file", str(unit_file))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        codes = {f["code"] for f in data["findings"]}
        self.assertIn("SECRET_IN_ENVIRONMENT", codes)
        self.assertNotIn("supersecret", res.stdout)

    def test_dropin_override_conf_skips_full_unit_checks_and_verify(self) -> None:
        dropin_dir = self.tmp_path / "nginx.service.d"
        dropin_dir.mkdir()
        override = dropin_dir / "override.conf"
        override.write_text("[Service]\nMemoryMax=2G\nRestartSec=5s\n", encoding="utf-8")

        # Fake systemd-analyze that fails loudly if mistakenly invoked on a drop-in.
        boom_analyze = _write_fake_python_script(
            self.tmp_path / "boom_analyze",
            "import sys\nsys.stderr.write('should not run on drop-in\\n')\nsys.exit(9)\n",
        )
        res = self._run_cli(
            "unit-check",
            "--json",
            "--file",
            str(override),
            "--systemd-analyze-bin",
            str(boom_analyze),
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data["ok"])
        self.assertTrue(data["is_dropin"])
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["systemd_analyze_verify"]["state"], "skipped")
        self.assertIn("parent unit", data["systemd_analyze_verify"]["reason"])

        # Unsafe directives inside a drop-in are still audited.
        risky_dropin = dropin_dir / "risky.conf"
        risky_dropin.write_text(
            "[Service]\nRestart=always\nEnvironment=API_KEY=dropin_secret_99\nKillMode=none\n",
            encoding="utf-8",
        )
        res_risky = self._run_cli("unit-check", "--json", "--offline", "--file", str(risky_dropin))
        self.assertEqual(res_risky.returncode, 0, res_risky.stdout + res_risky.stderr)
        risky_codes = {f["code"] for f in json.loads(res_risky.stdout)["findings"]}
        self.assertIn("UNSAFE_RESTART_NO_DELAY", risky_codes)
        self.assertIn("SECRET_IN_ENVIRONMENT", risky_codes)
        self.assertIn("DEPRECATED_KILL_MODE", risky_codes)
        self.assertNotIn("MISSING_EXEC_START", risky_codes)
        self.assertNotIn("IMPLICIT_ROOT_USER", risky_codes)
        self.assertNotIn("dropin_secret_99", res_risky.stdout)

    def test_normalize_unit_name_handles_dotted_service_names(self) -> None:
        cases = [
            ("php8.2-fpm", "php8.2-fpm.service"),
            ("worker@10.0.0.1", "worker@10.0.0.1.service"),
            ("certbot@example.com", "certbot@example.com.service"),
            ("nginx", "nginx.service"),
            ("nginx.service", "nginx.service"),
            ("backup.timer", "backup.timer"),
            ("sshd.socket", "sshd.socket"),
            ("system.slice", "system.slice"),
            ("mnt-data.mount", "mnt-data.mount"),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(self.mod._normalize_unit_name(raw), expected)

    def test_oneshot_rules_restartsec_reset_and_user_verify_flag(self) -> None:
        # Type=oneshot with ExecStop= only is valid (no MISSING_EXEC_START).
        oneshot_ok = self.tmp_path / "cleanup.service"
        oneshot_ok.write_text(
            "[Unit]\nDescription=Stop hook\n[Service]\nType=oneshot\nUser=app\nExecStop=/usr/bin/cleanup\n",
            encoding="utf-8",
        )
        res_ok = self._run_cli("unit-check", "--json", "--offline", "--file", str(oneshot_ok))
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
        self.assertEqual(json.loads(res_ok.stdout)["findings"], [])

        # Type=oneshot with Restart=always or on-success is invalid.
        for bad_restart in ("always", "on-success"):
            with self.subTest(bad_restart=bad_restart):
                bad_oneshot = self.tmp_path / f"bad_{bad_restart}.service"
                bad_oneshot.write_text(
                    f"[Service]\nType=oneshot\nExecStart=/bin/true\nRestart={bad_restart}\nRestartSec=5s\n",
                    encoding="utf-8",
                )
                res_bad = self._run_cli("unit-check", "--json", "--offline", "--file", str(bad_oneshot))
                self.assertEqual(res_bad.returncode, 1)
                codes = {f["code"] for f in json.loads(res_bad.stdout)["findings"]}
                self.assertIn("INVALID_ONESHOT_RESTART", codes)

        # Empty RestartSec= resets prior RestartSec=5s.
        reset_unit = self.tmp_path / "reset.service"
        reset_unit.write_text(
            "[Service]\nUser=app\nExecStart=/usr/bin/app\nRestart=always\nRestartSec=5s\nRestartSec=\n",
            encoding="utf-8",
        )
        res_reset = self._run_cli("unit-check", "--json", "--offline", "--file", str(reset_unit))
        self.assertEqual(res_reset.returncode, 0)
        codes = {f["code"] for f in json.loads(res_reset.stdout)["findings"]}
        self.assertIn("UNSAFE_RESTART_NO_DELAY", codes)

        # --user forwards --user to systemd-analyze verify.
        argv_out = self.tmp_path / "verify_user_argv.json"
        fake_analyze = _write_fake_python_script(
            self.tmp_path / "verify_user",
            f"import json, sys\nopen({str(argv_out)!r}, 'w').write(json.dumps(sys.argv[1:]))\n",
        )
        res_user = self._run_cli(
            "unit-check",
            "--json",
            "--user",
            "--file",
            str(oneshot_ok),
            "--systemd-analyze-bin",
            str(fake_analyze),
        )
        self.assertEqual(res_user.returncode, 0, res_user.stdout + res_user.stderr)
        self.assertEqual(
            json.loads(argv_out.read_text(encoding="utf-8")),
            ["--user", "verify", "--", str(oneshot_ok)],
        )

    def test_status_fast_fails_on_timeout_and_permission_error(self) -> None:
        calls_log = self.tmp_path / "timeout_calls.txt"
        slow_ctl = _write_fake_python_script(
            self.tmp_path / "slow_ctl",
            f"import time\nopen({str(calls_log)!r}, 'a').write('call\\n')\ntime.sleep(5)\n",
        )
        res_to = self._run_cli(
            "status", "--json", "--unit", "nginx.service", "--timeout", "1", "--systemctl-bin", str(slow_ctl)
        )
        self.assertEqual(res_to.returncode, 1)
        data_to = json.loads(res_to.stdout)
        self.assertFalse(data_to["ok"])
        self.assertIn("timed out", data_to["error"])
        self.assertEqual(len(calls_log.read_text(encoding="utf-8").splitlines()), 1)

        noexec_ctl = self.tmp_path / "noexec_ctl"
        noexec_ctl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        noexec_ctl.chmod(0o644)
        res_perm = self._run_cli(
            "status", "--json", "--unit", "nginx.service", "--systemctl-bin", str(noexec_ctl)
        )
        self.assertEqual(res_perm.returncode, 1)
        data_perm = json.loads(res_perm.stdout)
        self.assertFalse(data_perm["ok"])
        self.assertEqual(data_perm["systemd"]["state"], "error")

    def test_auth_escaped_quotes_digest_redaction_and_control_char_rejection(self) -> None:
        # Escaped quotes and full Digest parameter redaction in strict linear time.
        adv_auth = "Authorization: Bearer '" + ("\\a" * 2000)
        start = time.monotonic()
        r_adv = self.mod.redact_secrets(adv_auth)
        elapsed_ms = (time.monotonic() - start) * 1000.0
        self.assertLess(elapsed_ms, 20.0)
        self.assertEqual(r_adv, "Authorization: Bearer [REDACTED]")

        escaped = r'Authorization: Bearer "my \"escaped\" secret_tok" status=200'
        red_escaped = self.mod.redact_secrets(escaped)
        self.assertNotIn("secret_tok", red_escaped)
        self.assertEqual(red_escaped, "Authorization: Bearer [REDACTED] status=200")
        self.assertEqual(self.mod.redact_secrets(red_escaped), red_escaped)

        digest = 'Authorization: Digest username="alice", realm="api", nonce="n1", response="deadbeef1234"'
        red_digest = self.mod.redact_secrets(digest)
        self.assertNotIn("deadbeef1234", red_digest)
        self.assertNotIn("alice", red_digest)
        self.assertEqual(red_digest, "Authorization: Digest [REDACTED]")
        self.assertEqual(self.mod.redact_secrets(red_digest), red_digest)

        # Reject C0 / ESC / DEL control characters in _validate_arg.
        for bad in ("nginx\x1b[31m", "nginx\x07", "nginx\x7f", "nginx\x01"):
            with self.subTest(bad=bad):
                with self.assertRaises(self.mod.ValidationError):
                    self.mod._validate_arg(bad, "--unit")

    def test_journal_user_mode_uses_user_unit_match_fields(self) -> None:
        argv_out = self.tmp_path / "journal_user_argv.json"
        fake_jctl = _write_fake_python_script(
            self.tmp_path / "fake_jctl_user",
            f"""
import json, sys
open({str(argv_out)!r}, "w", encoding="utf-8").write(json.dumps(sys.argv[1:]))
print("2026-12-06T09:00:00Z host app[12]: user unit ready")
""",
        )
        res = self._run_cli(
            "journal", "--json", "--user", "--unit", "php8.2-fpm", "--journalctl-bin", str(fake_jctl)
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        recorded = json.loads(argv_out.read_text(encoding="utf-8"))
        self.assertIn("--user", recorded)
        dash_idx = recorded.index("--")
        self.assertEqual(
            recorded[dash_idx + 1 :],
            ["_SYSTEMD_USER_UNIT=php8.2-fpm.service", "+", "USER_UNIT=php8.2-fpm.service"],
        )

    def test_unit_check_by_unit_rhel7_compat_and_error_handling(self) -> None:
        unit_file = self.tmp_path / "rhel7.service"
        unit_file.write_text(
            "[Unit]\nDescription=RHEL7 compat\n[Service]\nUser=app\nExecStart=/usr/bin/app\n",
            encoding="utf-8",
        )
        argv_out = self.tmp_path / "fp_argv.json"
        fake_ctl = _write_fake_python_script(
            self.tmp_path / "fake_ctl_rhel7",
            f"""
import json, sys
args = sys.argv[1:]
open({str(argv_out)!r}, "w", encoding="utf-8").write(json.dumps(args))
if "--value" in args:
    sys.stderr.write("systemctl: unrecognized option '--value'\\n")
    sys.exit(1)
print("FragmentPath=" + {str(unit_file)!r})
""",
        )
        res_ok = self._run_cli(
            "unit-check", "--json", "--offline", "--unit", "rhel7.service", "--systemctl-bin", str(fake_ctl)
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
        data_ok = json.loads(res_ok.stdout)
        self.assertTrue(data_ok["ok"])
        self.assertEqual(data_ok["file"], str(unit_file))
        recorded = json.loads(argv_out.read_text(encoding="utf-8"))
        self.assertNotIn("--value", recorded)
        self.assertEqual(recorded[-2:], ["--", "rhel7.service"])

        # Non-zero / timeout error must NOT misreport missing FragmentPath.
        err_ctl = _write_fake_python_script(
            self.tmp_path / "fake_ctl_err",
            "import sys\nsys.stderr.write('Access denied\\n')\nsys.exit(1)\n",
        )
        res_err = self._run_cli(
            "unit-check", "--json", "--offline", "--unit", "rhel7.service", "--systemctl-bin", str(err_ctl)
        )
        self.assertEqual(res_err.returncode, 1)
        data_err = json.loads(res_err.stdout)
        self.assertFalse(data_err["ok"])
        self.assertIn("Access denied", data_err["error"])
        self.assertNotIn("has no FragmentPath", data_err["error"])

        slow_ctl = _write_fake_python_script(
            self.tmp_path / "fake_ctl_slow",
            "import time\ntime.sleep(5)\n",
        )
        res_to = self._run_cli(
            "unit-check", "--json", "--offline", "--timeout", "1", "--unit", "rhel7.service", "--systemctl-bin", str(slow_ctl)
        )
        self.assertEqual(res_to.returncode, 1)
        data_to = json.loads(res_to.stdout)
        self.assertFalse(data_to["ok"])
        self.assertIn("timed out", data_to["error"])
        self.assertNotIn("has no FragmentPath", data_to["error"])

    def test_boot_blame_parses_multiword_minute_durations(self) -> None:
        fake_analyze = _write_fake_python_script(
            self.tmp_path / "fake_analyze_minutes",
            """
import sys
args = sys.argv[1:]
if args[:1] == ["time"]:
    print("Startup finished in 2.0s (kernel) + 1min 30.0s (userspace) = 1min 32.0s")
elif args[:1] == ["blame"]:
    print("1min 23.456s foo.service")
    print("2h 4min 5.100s backup.service")
    print("420ms sshd.service")
elif args[:1] == ["critical-chain"]:
    print("multi-user.target @1min 30.0s")
""",
        )
        res = self._run_cli("boot", "--json", "--systemd-analyze-bin", str(fake_analyze))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        blame = json.loads(res.stdout)["blame"]
        self.assertEqual(
            blame,
            [
                {"duration": "1min 23.456s", "unit": "foo.service"},
                {"duration": "2h 4min 5.100s", "unit": "backup.service"},
                {"duration": "420ms", "unit": "sshd.service"},
            ],
        )

    def test_failed_timers_boot_and_summary_human_and_json_output(self) -> None:
        fake_ctl = _write_fake_python_script(
            self.tmp_path / "fake_systemctl",
            """
import sys
args = sys.argv[1:]
if args[:1] == ["is-system-running"]:
    print("degraded")
    sys.exit(1)
elif args[:1] == ["--version"]:
    print("systemd 255 (255.4)")
elif args[:2] == ["list-units", "--failed"]:
    print("worker.service loaded failed failed Background Worker")
elif args[:1] == ["show"]:
    print("Result=oom-kill")
    print("NRestarts=6")
    print("ExecMainStatus=137")
elif args[:2] == ["list-timers", "--all"]:
    print("Mon 2026-12-07 02:00:00 UTC 10h left Sun 2026-12-06 02:00:00 UTC 14h ago backup.timer backup.service")
    print("n/a n/a n/a n/a paused.timer paused.service")
""",
        )
        fake_analyze = _write_fake_python_script(
            self.tmp_path / "fake_analyze",
            """
import sys
args = sys.argv[1:]
if args[:1] == ["time"]:
    print("Startup finished in 1.2s (kernel) + 3.4s (userspace) = 4.6s")
elif args[:1] == ["blame"]:
    print("1.800s cloud-init.service")
    print("0.420s sshd.service")
elif args[:1] == ["critical-chain"]:
    print("multi-user.target @3.4s")
""",
        )

        res_failed = self._run_cli("failed", "--json", "--systemctl-bin", str(fake_ctl))
        self.assertEqual(res_failed.returncode, 1)
        failed_data = json.loads(res_failed.stdout)
        self.assertFalse(failed_data["ok"])
        self.assertEqual(failed_data["failed_count"], 1)
        self.assertTrue(failed_data["units"][0]["oom_killed"])
        self.assertTrue(failed_data["units"][0]["restart_loop"])

        res_timers = self._run_cli("timers", "--json", "--systemctl-bin", str(fake_ctl))
        self.assertEqual(res_timers.returncode, 0)
        timers_data = json.loads(res_timers.stdout)
        self.assertEqual(timers_data["timer_count"], 2)
        self.assertEqual(timers_data["unscheduled_count"], 1)

        res_boot = self._run_cli("boot", "--json", "--systemd-analyze-bin", str(fake_analyze))
        self.assertEqual(res_boot.returncode, 0)
        boot_data = json.loads(res_boot.stdout)
        self.assertEqual(len(boot_data["blame"]), 2)

        # Human mode must NOT dump raw JSON.
        res_human = self._run_cli(
            "summary",
            "--systemctl-bin",
            str(fake_ctl),
            "--systemd-analyze-bin",
            str(fake_analyze),
        )
        self.assertEqual(res_human.returncode, 1)
        self.assertIn("systemd-admin summary: FAIL", res_human.stdout)
        self.assertIn("failed_units: 1", res_human.stdout)
        with self.assertRaises(json.JSONDecodeError):
            json.loads(res_human.stdout)

    def test_wrapper_cdpath_safety_and_symlink_resolution(self) -> None:
        link_dir = self.tmp_path / "links"
        link_dir.mkdir()
        symlink_path = link_dir / "systemd-inspect-link"
        os.symlink(str(WRAPPER_SH), str(symlink_path))

        unit_file = self.tmp_path / "ok.service"
        unit_file.write_text(
            "[Unit]\nDescription=OK\n[Service]\nUser=nobody\nExecStart=/bin/true\n",
            encoding="utf-8",
        )

        # Pollute CDPATH so any unguarded `cd` in the wrapper would echo paths to stdout.
        env = os.environ.copy()
        env["CDPATH"] = f"{self.tmp_path}:/tmp"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        res = subprocess.run(
            [str(symlink_path), "--json", "--offline", "--file", str(unit_file), "unit-check"],
            cwd=str(self.tmp_path),
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["command"], "unit-check")

    def test_raw_packaging_and_cyclonedx_sbom_include_systemd_admin(self) -> None:
        stage = self.tmp_path / "os-skills-stage"
        stage.mkdir()
        shutil.copyfile(ROOT / "component.toml", stage / "component.toml")
        (stage / "packaging").mkdir()
        (stage / "packaging" / "released-skills.txt").write_text(
            "system-admin/systemd-admin\n", encoding="utf-8"
        )
        dest_skill = stage / "system-admin" / "systemd-admin"
        shutil.copytree(SKILL_DIR, dest_skill)

        subprocess.run(["git", "init", "-q", str(stage)], check=True)
        subprocess.run(
            ["git", "-C", str(stage), "add", "component.toml", "packaging", "system-admin"],
            check=True,
        )

        # Extract source version without requiring Python 3.11+ tomllib.
        version = ""
        for line in (stage / "component.toml").read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("version = "):
                version = line.split('"', 2)[1]
                break
        self.assertTrue(version)

        out_dir = self.tmp_path / "dist"
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(PACKAGE_PY),
                "--source-dir",
                str(stage),
                "--output-dir",
                str(out_dir),
                "--version",
                version,
                "--target-arch",
                "x86_64",
                "--epoch",
                "1234567890",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        archive = out_dir / f"os-skills-{version}-linux-x86_64.tar.gz"
        sbom_path = out_dir / f"{archive.name}.cdx.json"
        self.assertTrue(archive.is_file())
        self.assertTrue(sbom_path.is_file())

        expected_modes = {
            "share/anolisa/skills/systemd-admin/SKILL.md": 0o644,
            "share/anolisa/skills/systemd-admin/references/diagnostics-quickref.md": 0o644,
            "share/anolisa/skills/systemd-admin/references/unit-safety-checklist.md": 0o644,
            "share/anolisa/skills/systemd-admin/scripts/systemd-inspect.sh": 0o755,
            "share/anolisa/skills/systemd-admin/scripts/systemd_diagnose.py": 0o755,
        }
        with tarfile.open(archive, "r:gz") as tf:
            members = {
                (m.name[2:] if m.name.startswith("./") else m.name): m
                for m in tf.getmembers()
                if m.isfile()
            }
            for rel, exp_mode in expected_modes.items():
                self.assertIn(rel, members)
                self.assertEqual(members[rel].mode, exp_mode)

        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.assertEqual(sbom["metadata"]["component"]["hashes"][0]["content"], digest)
        sbom_names = {c["name"] for c in sbom["components"]}
        for rel in expected_modes:
            self.assertIn(rel, sbom_names)


if __name__ == "__main__":
    unittest.main()
