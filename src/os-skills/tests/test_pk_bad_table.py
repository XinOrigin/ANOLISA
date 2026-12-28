"""Check raw release identity errors before Git enumeration or archive writes."""

import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT / "packaging"
with patch.object(sys, "path", [str(PACKAGING), *sys.path]):
    from raw import package as raw

CONTRACT = (ROOT / "component.toml").read_text(encoding="utf-8")
VERSION = tomllib.loads(CONTRACT)["component"]["version"]
ARRAY_ERROR = "component.toml: component must be a single table, got an array"
MISMATCH = "component.toml identity does not match the requested release"


class RawComponentTableTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.source = root / "source"
        self.output = root / "out"
        self.manifest = self.source / "component.toml"
        skill = self.source / "devops/kernel-dev"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text("fixture\n", encoding="utf-8")
        catalog = self.source / "packaging/released-skills.txt"
        catalog.parent.mkdir()
        catalog.write_text("devops/kernel-dev\n", encoding="utf-8")

    def assert_rejected(self, text: str, message: str) -> None:
        # These documents parse as TOML. Identity errors must take precedence
        # over the missing install and adapter sections in these small inputs.
        tomllib.loads(text)
        self.manifest.write_text(text, encoding="utf-8")
        with patch.object(raw.subprocess, "run") as inventory:
            with self.assertRaises(ValueError) as failure:
                raw.package(self.source, self.output, VERSION, "x86_64", 0)
        self.assertEqual(str(failure.exception), message)
        inventory.assert_not_called()
        self.assertFalse(self.output.exists())

    def assert_cli_error(self, text: str, message: str) -> None:
        self.manifest.write_text(text, encoding="utf-8")
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                str(PACKAGING / "raw/package.py"),
                "--source-dir",
                str(self.source),
                "--output-dir",
                str(self.output),
                "--version",
                VERSION,
                "--target-arch",
                "x86_64",
                "--epoch",
                "0",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stderr, f"ERROR: {message}\n")
        self.assertFalse(self.output.exists())

    def test_cli_rejects_single_array_entry_with_matching_identity(self) -> None:
        text = CONTRACT.replace("[component]", '[[component]]\nnote = "caf\u00e9"', 1)
        self.assertIsInstance(tomllib.loads(text)["component"], list)
        self.assert_cli_error(text, ARRAY_ERROR)

    def test_missing_component_table(self) -> None:
        self.assert_rejected(
            '[metadata]\nname = "os-skills"\n',
            "component.toml: missing required [component] table",
        )

    def test_arrays_cannot_stand_in_for_a_table(self) -> None:
        for text in (
            "component = []",
            'component = [{ name = "os-skills" }]',
            "[[component]]\n[[component]]",
        ):
            with self.subTest(text=text):
                self.assert_rejected(text, ARRAY_ERROR)

    def test_scalar_component_values(self) -> None:
        for value in ('"os-skills"', "0", "false", "2026-01-01"):
            with self.subTest(value=value):
                self.assert_rejected(
                    f"component = {value}",
                    "component.toml: component must be a single table, got a scalar",
                )

    def test_missing_identity_fields(self) -> None:
        for text, field in (
            ("[component]", "name"),
            (f'[component]\nversion = "{VERSION}"', "name"),
            ('[component]\nname = "os-skills"', "version"),
        ):
            with self.subTest(text=text):
                self.assert_rejected(text, f"component.toml: missing component.{field}")

    def test_identity_fields_must_be_strings(self) -> None:
        for field in ("name", "version"):
            for value in ("3", "true", '["value"]', '{ key = "value" }'):
                with self.subTest(field=field, value=value):
                    fields = {"name": '"os-skills"', "version": f'"{VERSION}"'}
                    fields[field] = value
                    body = "\n".join(f"{k} = {v}" for k, v in fields.items())
                    self.assert_rejected(
                        f"[component]\n{body}",
                        f"component.toml: component.{field} must be a string",
                    )

    def test_invalid_toml_keeps_the_parser_error(self) -> None:
        self.manifest.write_text("[component", encoding="utf-8")
        with self.assertRaises(tomllib.TOMLDecodeError):
            raw.package(self.source, self.output, VERSION, "x86_64", 0)

    def test_cli_reports_field_path_for_non_string_version(self) -> None:
        self.assert_cli_error(
            '[component]\nname = "os-skills"\nversion = 1',
            "component.toml: component.version must be a string",
        )

    def test_string_mismatches_keep_the_release_diagnostic(self) -> None:
        for name, version in (("other", VERSION), ("os-skills", VERSION + "-rc")):
            with self.subTest(name=name, version=version):
                self.assert_cli_error(
                    f'[component]\nname = "{name}"\nversion = "{version}"', MISMATCH
                )

    def test_existing_output_is_untouched(self) -> None:
        self.output.mkdir()
        previous = self.output / f"os-skills-{VERSION}-linux-x86_64.tar.gz"
        previous.write_bytes(b"previous release")
        self.manifest.write_text("component = 1", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "single table"):
            raw.package(self.source, self.output, VERSION, "x86_64", 0)
        self.assertEqual(list(self.output.iterdir()), [previous])
        self.assertEqual(previous.read_bytes(), b"previous release")

    def test_valid_table_reaches_archive_with_identity_intact(self) -> None:
        self.manifest.write_text(CONTRACT, encoding="utf-8")
        tracked = subprocess.CompletedProcess([], 0, b"devops/kernel-dev/SKILL.md\0")
        with patch.object(raw.subprocess, "run", return_value=tracked) as inventory:
            archive = raw.package(self.source, self.output, VERSION, "aarch64", 0)
        inventory.assert_called_once()
        with tarfile.open(archive) as package:
            manifest = package.extractfile("./.anolisa/component.toml")
            component = tomllib.loads(manifest.read().decode("utf-8"))["component"]
        self.assertEqual(component["name"], "os-skills")
        self.assertEqual(component["version"], VERSION)
        self.assertIn("aarch64", component["platform"]["arch"])


if __name__ == "__main__":
    unittest.main()
