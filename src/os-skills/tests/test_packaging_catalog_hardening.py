"""Regression tests for OS Skills packaging catalog and COSH manifest hardening."""

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT / "packaging"
RELEASE_CATALOG = PACKAGING / "release_catalog.py"
COSH_MANIFESTS = PACKAGING / "cosh_manifests.py"
RAW_PACKAGE = PACKAGING / "raw" / "package.py"


def _component_toml(
    order: tuple[str, ...] = ("openclaw", "hermes"), extra_component: str = ""
) -> str:
    blocks = [
        'manifest_version = 2\nanolisa_min_version = "0.1.15"\n\n'
        '[component]\nname = "os-skills"\nversion = "0.9.0"\n'
        'layer = "runtime"\ndomain = "tools"\ndescription = "Fixture OS Skills"\n'
        f'{extra_component}\n[install]\nmodes = ["system"]\n\n'
        '[backends.rpm]\npackage = "os-skills"\n'
    ]
    for fw in order:
        blocks.append(
            f'\n[[adapters]]\nframework = "{fw}"\nname = "os-skills-{fw}"\n'
            f'display_name = "OS Skills for {fw}"\nadapter_type = "skill_bundle"\n'
            'trust = "first-party"\ndest = "{datadir}/skills"\n'
            f'detect = {{ binary = "{fw}" }}\n\n'
            f'[[adapters.{fw}.skills]]\nname = "qwenpaw-usage"\n'
            'source = "{datadir}/skills/qwenpaw-usage/"\n'
        )
    return "".join(blocks)


def _load_module(name: str, path: Path):
    with mock.patch.object(sys, "path", [str(PACKAGING), *sys.path]):
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


def _run_cli(script: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(script), *args], capture_output=True, text=True
    )


def _make_cosh_source(root: Path) -> Path:
    (root / "packaging").mkdir(parents=True)
    (root / "packaging" / "released-skills.txt").write_text("devops/released\n", encoding="utf-8")
    skill = root / "devops" / "released"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: released\n---\n", encoding="utf-8")
    payload = json.dumps({"name": "fixture", "version": "1.0.0", "skills": "."})
    for manifest in (root / "cosh-extension.json", root / "devops" / "cosh-extension.json"):
        manifest.write_text(payload, encoding="utf-8")
    return root


def _make_raw_source(
    root: Path, *, component_toml: str | None = None, component_bytes: bytes | None = None
) -> Path:
    (root / "packaging").mkdir(parents=True)
    (root / "packaging" / "released-skills.txt").write_text("ai/qwenpaw-usage\n", encoding="utf-8")
    skill = root / "ai" / "qwenpaw-usage"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("# Fixture\n", encoding="utf-8")
    toml_path = root / "component.toml"
    if component_bytes is not None:
        toml_path.write_bytes(component_bytes)
    else:
        toml_path.write_text(_component_toml() if component_toml is None else component_toml, "utf-8")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-c", "core.autocrlf=false", "-C", str(root), "add", "."], check=True)
    return root


def _extract_contract_bytes(archive: Path) -> bytes:
    with tarfile.open(archive) as tar:
        member = tar.extractfile("./.anolisa/component.toml")
        assert member is not None
        return member.read()


class _HardeningTestCase(unittest.TestCase):
    def _tmp(self) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name)

    def _assert_no_tmp(self, directory: Path) -> None:
        self.assertEqual([p.name for p in directory.iterdir() if p.name.endswith(".tmp")], [])


class CoshManifestHardeningTests(_HardeningTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cosh = _load_module("cosh_manifests_hardening", COSH_MANIFESTS)

    @unittest.skipUnless(os.name == "posix", "POSIX symlinks are required")
    def test_rejects_symlinked_category_directory_without_overwriting_target(self) -> None:
        tmp = self._tmp()
        source = _make_cosh_source(tmp / "src")
        outside = tmp / "outside_cat"
        outside.mkdir()
        outside_manifest = outside / "cosh-extension.json"
        original = json.dumps({"name": "outside", "skills": ["keep"]}) + "\n"
        outside_manifest.write_text(original, encoding="utf-8")
        (source / "linked").symlink_to(outside)

        for write_flag in (False, True):
            with self.subTest(write=write_flag), self.assertRaises(ValueError):
                self.cosh.sync_manifests(source, write=write_flag)
        self.assertEqual(outside_manifest.read_text(encoding="utf-8"), original)

    @unittest.skipUnless(os.name == "posix", "POSIX symlinks are required")
    def test_rejects_symlinked_manifest_files_including_dangling(self) -> None:
        for case in ("root", "category", "dangling"):
            with self.subTest(case=case):
                tmp = self._tmp()
                source = _make_cosh_source(tmp / "src")
                outside = tmp / "outside.json"
                original = json.dumps({"name": "secret", "skills": ["keep"]}) + "\n"
                outside.write_text(original, encoding="utf-8")
                rel = "cosh-extension.json" if case == "root" else "devops/cosh-extension.json"
                target = source / rel
                target.unlink()
                target.symlink_to(tmp / "nonexistent.json" if case == "dangling" else outside)
                with self.assertRaises(ValueError):
                    self.cosh.sync_manifests(source, write=True)
                self.assertEqual(outside.read_text(encoding="utf-8"), original)

    def test_rejects_non_object_json_manifest_cleanly_in_api_and_cli(self) -> None:
        for bad_json in ("[]", '"text"', "42", "null"):
            with self.subTest(bad_json=bad_json):
                source = _make_cosh_source(self._tmp() / "src")
                root_manifest = source / "cosh-extension.json"
                original_root = root_manifest.read_text(encoding="utf-8")
                (source / "devops" / "cosh-extension.json").write_text(bad_json, encoding="utf-8")
                with self.assertRaises(ValueError):
                    self.cosh.sync_manifests(source, write=True)
                self.assertEqual(root_manifest.read_text(encoding="utf-8"), original_root)

        source = _make_cosh_source(self._tmp() / "src")
        shutil.copyfile(RELEASE_CATALOG, source / "packaging" / "release_catalog.py")
        script = source / "packaging" / "cosh_manifests.py"
        shutil.copyfile(COSH_MANIFESTS, script)
        (source / "cosh-extension.json").write_text("[]\n", encoding="utf-8")
        result = _run_cli(script)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn("JSON object", result.stderr)

    def test_atomic_write_preserves_original_and_cleans_temp_file_on_error(self) -> None:
        source = _make_cosh_source(self._tmp() / "src")
        root_manifest = source / "cosh-extension.json"
        original = root_manifest.read_text(encoding="utf-8")
        with (
            mock.patch.object(self.cosh.os, "replace", side_effect=OSError("replace failed")),
            self.assertRaises(OSError),
        ):
            self.cosh.sync_manifests(source, write=True)
        self.assertEqual(root_manifest.read_text(encoding="utf-8"), original)
        self._assert_no_tmp(source)
        self._assert_no_tmp(source / "devops")

        if os.name == "posix":
            root_manifest.chmod(0o640)
        self.cosh.sync_manifests(source, write=True)
        skills = json.loads(root_manifest.read_text(encoding="utf-8"))["skills"]
        self.assertEqual(skills, ["devops/released"])
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(root_manifest.stat().st_mode), 0o640)
        self._assert_no_tmp(source)

        new_manifest = source / "new-cosh-extension.json"
        self.cosh._write_text_atomic(new_manifest, '{"skills": []}\n')
        self.assertEqual(new_manifest.read_text(encoding="utf-8"), '{"skills": []}\n')
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(new_manifest.stat().st_mode), 0o644)
        self._assert_no_tmp(source)


class ReleaseCatalogHardeningTests(_HardeningTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = _load_module("release_catalog_hardening", RELEASE_CATALOG)

    def test_release_manifest_handles_crlf_sections_and_keys(self) -> None:
        crlf_toml = (
            '[component]\r\nname = "os-skills"\r\n'
            '[[adapters]] # primary\r\nframework = "openclaw"\r\n'
            '[[adapters.openclaw.skills]]\r\nname = "released"\r\n'
            'source = "{datadir}/skills/released/"\r\n'
            '[[adapters.openclaw.skills]]\r\nname = "incubating"\r\n'
            'source = "{datadir}/skills/incubating/"\r\n'
            '[[adapters]]\r\nframework = "hermes"\r\n'
            '[[adapters.hermes.skills]]\r\nname = "released" # kept\r\n'
            'source = "{datadir}/skills/released/"\r\n'
        )
        filtered = self.catalog.release_manifest(crlf_toml, [Path("devops/released")])
        parsed = tomllib.loads(filtered)
        for idx, fw in enumerate(("openclaw", "hermes")):
            names = [s["name"] for s in parsed["adapters"][idx][fw]["skills"]]
            self.assertEqual(names, ["released"])
        self.assertNotIn("incubating", filtered)

    def test_release_manifest_resets_framework_across_non_adapter_section(self) -> None:
        toml_text = (
            '[component]\nname = "os-skills"\n[[adapters]]\nframework = "openclaw"\n'
            '[backends.rpm]\npackage = "os-skills"\n[[adapters.openclaw.skills]]\n'
            'name = "released"\nsource = "{datadir}/skills/released/"\n'
        )
        with self.assertRaises(ValueError):
            self.catalog.release_manifest(toml_text, [Path("devops/released")])

    def test_release_manifest_rejects_duplicate_adapter_framework(self) -> None:
        toml_text = (
            '[component]\nname = "os-skills"\n[[adapters]]\nframework = "openclaw"\n'
            '[[adapters.openclaw.skills]]\nname = "released"\n'
            'source = "{datadir}/skills/released/"\n[[adapters]]\nframework = "openclaw"\n'
            '[[adapters.openclaw.skills]]\nname = "other"\nsource = "{datadir}/skills/other/"\n'
        )
        with self.assertRaises(ValueError):
            self.catalog.release_manifest(toml_text, [Path("devops/released"), Path("devops/other")])

    @unittest.skipUnless(os.name == "posix", "POSIX symlinks are required")
    def test_stage_rejects_symlink_destination_and_validates_payload(self) -> None:
        tmp = self._tmp()
        source = tmp / "src"
        skill = source / "devops" / "released"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text("released\n", encoding="utf-8")
        released = [Path("devops/released")]

        # Dangling and existing-dir symlink destinations must raise ValueError before mkdir.
        missing_target, existing_target = tmp / "never_created", tmp / "existing_dir"
        existing_target.mkdir()
        for name, target in (("dangling_dest", missing_target), ("linked_dest", existing_target)):
            dest = tmp / name
            dest.symlink_to(target)
            with self.subTest(dest=name), self.assertRaises(ValueError):
                self.catalog.stage(source, dest, released, "flat")
        self.assertFalse(missing_target.exists())
        self.assertEqual(list(existing_target.iterdir()), [])

        # Direct stage() call must enforce check_payload for symlinks and nested SKILL.md.
        secret = tmp / "secret.txt"
        secret.write_text("secret\n", encoding="utf-8")
        (skill / "leak.txt").symlink_to(secret)
        for dest_name in ("stage_symlink", "stage_nested"):
            dest = tmp / dest_name
            with self.subTest(payload=dest_name), self.assertRaises(ValueError):
                self.catalog.stage(source, dest, released, "flat")
            self.assertFalse(dest.exists())
            if dest_name == "stage_symlink":
                (skill / "leak.txt").unlink()
                (skill / "sub").mkdir()
                (skill / "sub" / "SKILL.md").write_text("nested\n", encoding="utf-8")

    def test_stage_rejects_invalid_layout(self) -> None:
        tmp = self._tmp()
        source = tmp / "src"
        skill = source / "devops" / "released"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text("released\n", encoding="utf-8")
        dest = tmp / "invalid_layout"
        with self.assertRaises(ValueError):
            self.catalog.stage(source, dest, [Path("devops/released")], "invalid")
        self.assertFalse(dest.exists())


class RawPackageHardeningTests(_HardeningTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.raw_pkg = _load_module("raw_pkg_hardening", RAW_PACKAGE)

    def test_rewrites_adapters_independently_of_declaration_order(self) -> None:
        tmp = self._tmp()
        toml = _component_toml(("hermes", "openclaw"))
        source = _make_raw_source(tmp / "src", component_toml=toml)
        archive = self.raw_pkg.package(source, tmp / "out", "0.9.0", "x86_64", 1234567890)
        contract = tomllib.loads(_extract_contract_bytes(archive).decode("utf-8"))
        got = [(a["framework"], a["source"], a["dest"]) for a in contract["adapters"]]
        self.assertEqual(
            got,
            [
                ("hermes", ".anolisa", "{datadir}/adapters/os-skills/hermes"),
                ("openclaw", ".anolisa", "{datadir}/adapters/os-skills/openclaw"),
            ],
        )

    def test_normalizes_crlf_line_endings_before_rewriting(self) -> None:
        tmp = self._tmp()
        crlf_bytes = _component_toml().replace("\n", "\r\n").encode("utf-8")
        source = _make_raw_source(tmp / "src", component_bytes=crlf_bytes)
        archive = self.raw_pkg.package(source, tmp / "out", "0.9.0", "x86_64", 1234567890)
        contract_bytes = _extract_contract_bytes(archive)
        self.assertNotIn(b"\r\n", contract_bytes)
        modes = tomllib.loads(contract_bytes.decode("utf-8"))["install"]["modes"]
        self.assertEqual(modes, ["user", "system"])

    def test_validates_component_and_platform_types_as_value_error(self) -> None:
        bad_components = ('component = "os-skills"\n', "component = 123\n", 'component = ["x"]\n')
        for bad_component in bad_components:
            with self.subTest(bad_component=bad_component.strip()):
                tmp = self._tmp()
                source = _make_raw_source(tmp / "src", component_toml=bad_component)
                with self.assertRaises(ValueError):
                    self.raw_pkg.package(source, tmp / "out", "0.9.0", "x86_64", 0)

        tmp = self._tmp()
        source = _make_raw_source(tmp / "src", component_toml='component = "os-skills"\n')
        result = _run_cli(
            RAW_PACKAGE, "--source-dir", str(source), "--output-dir", str(tmp / "out"),
            "--version", "0.9.0", "--target-arch", "x86_64", "--epoch", "0",
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("ERROR:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

        std = _component_toml()
        plat = "[component.platform]\n"
        bad_plat_toml = _component_toml(extra_component='platform = "linux"\n')
        bad_layouts = [
            ("string-in-string", std, plat + 'os = "not-linux"\narch = "not-x86_64"\n'),
            ("int-os", std, plat + 'os = 123\narch = ["x86_64"]\n'),
            ("int-arch", std, plat + 'os = ["linux"]\narch = 456\n'),
            ("non-dict-platform", bad_plat_toml, '[component.contract]\nschema_version = "1.0"\n'),
        ]
        for idx, (label, comp_toml, bad_layout) in enumerate(bad_layouts):
            with self.subTest(case=label):
                case_tmp = self._tmp()
                pkg_copy, raw_copy = case_tmp / "pkg", case_tmp / "pkg" / "raw"
                raw_copy.mkdir(parents=True)
                shutil.copyfile(RELEASE_CATALOG, pkg_copy / "release_catalog.py")
                shutil.copyfile(RAW_PACKAGE, raw_copy / "package.py")
                (raw_copy / "layout.toml").write_text(bad_layout, encoding="utf-8")
                mod = _load_module(f"raw_pkg_bad_layout_{idx}", raw_copy / "package.py")
                case_src = _make_raw_source(case_tmp / "src", component_toml=comp_toml)
                with self.assertRaises(ValueError):
                    mod.package(case_src, case_tmp / "out", "0.9.0", "x86_64", 0)

    def test_rejects_extra_unknown_or_duplicate_adapters_in_raw_manifest(self) -> None:
        base_layout = '[component.platform]\nos = ["linux"]\narch = ["x86_64"]\n'
        adapter_cases = [
            (
                "unknown-adapter",
                base_layout
                + '\n[[adapters]]\nframework = "unknown"\nsource = ".anolisa"\n'
                'dest = "{datadir}/adapters/os-skills/unknown"\n',
            ),
            (
                "duplicate-adapter",
                base_layout
                + '\n[[adapters]]\nframework = "openclaw"\nsource = ".anolisa"\n'
                'dest = "{datadir}/adapters/os-skills/openclaw"\n',
            ),
        ]
        for idx, (label, bad_layout) in enumerate(adapter_cases):
            with self.subTest(case=label):
                case_tmp = self._tmp()
                pkg_copy, raw_copy = case_tmp / "pkg", case_tmp / "pkg" / "raw"
                raw_copy.mkdir(parents=True)
                shutil.copyfile(RELEASE_CATALOG, pkg_copy / "release_catalog.py")
                shutil.copyfile(RAW_PACKAGE, raw_copy / "package.py")
                (raw_copy / "layout.toml").write_text(bad_layout, encoding="utf-8")
                mod = _load_module(f"raw_pkg_bad_adapter_{idx}", raw_copy / "package.py")
                case_src = _make_raw_source(case_tmp / "src")
                with self.assertRaises(ValueError):
                    mod.package(case_src, case_tmp / "out", "0.9.0", "x86_64", 0)

        incomplete_manifest = {
            "component": {"platform": {"os": ["linux"], "arch": ["x86_64"]}},
            "adapters": [
                {
                    "framework": "openclaw",
                    "source": ".anolisa",
                    "dest": "{datadir}/adapters/os-skills/openclaw",
                }
            ],
        }
        with self.assertRaises(ValueError):
            self.raw_pkg._validate_raw_manifest(incomplete_manifest, "x86_64")

    def test_writes_sidecars_atomically_and_cleans_temp_files_on_error(self) -> None:
        tmp = self._tmp()
        source = _make_raw_source(tmp / "src")
        output = tmp / "out"
        output.mkdir()
        archive_name = "os-skills-0.9.0-linux-x86_64.tar.gz"
        sha_sidecar = output / f"{archive_name}.sha256"
        sbom_path = output / f"{archive_name}.cdx.json"
        sentinel = "keep-existing-sidecar\n"
        for sidecar in (sha_sidecar, sbom_path):
            sidecar.write_text(sentinel, encoding="utf-8")

        real_replace = os.replace
        for suffix, target_file in ((".sha256", sha_sidecar), (".cdx.json", sbom_path)):
            with self.subTest(suffix=suffix):
                def fail_on_sidecar(src: str, dst: str, blocked: str = suffix) -> None:
                    if str(dst).endswith(blocked):
                        raise OSError(f"simulated {blocked} replace error")
                    real_replace(src, dst)

                with (
                    mock.patch.object(self.raw_pkg.os, "replace", side_effect=fail_on_sidecar),
                    self.assertRaises(OSError),
                ):
                    self.raw_pkg.package(source, output, "0.9.0", "x86_64", 1234567890)
                self.assertEqual(target_file.read_text(encoding="utf-8"), sentinel)
                self._assert_no_tmp(output)

        if os.name == "posix":
            symlinks = [
                (sha_sidecar, tmp / "outside_sha.txt", "do-not-overwrite-sha\n"),
                (sbom_path, tmp / "outside_sbom.txt", "do-not-overwrite-sbom\n"),
            ]
            for sidecar, outside, text in symlinks:
                outside.write_text(text, encoding="utf-8")
                sidecar.unlink()
                sidecar.symlink_to(outside)
            self.raw_pkg.package(source, output, "0.9.0", "x86_64", 1234567890)
            for sidecar, outside, text in symlinks:
                self.assertEqual(outside.read_text(encoding="utf-8"), text)
                self.assertFalse(sidecar.is_symlink())
                self.assertEqual(stat.S_IMODE(sidecar.stat().st_mode), 0o644)
            self._assert_no_tmp(output)


if __name__ == "__main__":
    unittest.main()
