"""Deterministic offline regression and security tests for the tls-cert-admin skill."""

from __future__ import annotations

import ast
import datetime as dt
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
import textwrap
import unittest
from pathlib import Path

# Prevent writing .pyc files into src/os-skills/ which would pollute raw packaging tests.
sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / "security" / "tls-cert-admin"
SKILL_MD = SKILL_DIR / "SKILL.md"
REF_QUICKREF = SKILL_DIR / "references" / "diagnostics-quickref.md"
REF_CHECKLIST = SKILL_DIR / "references" / "renewal-safety-checklist.md"
WRAPPER_SH = SKILL_DIR / "scripts" / "tls-inspect.sh"
DIAGNOSE_PY = SKILL_DIR / "scripts" / "tls_diagnose.py"
PACKAGE_PY = ROOT / "packaging" / "raw" / "package.py"


def _load_diagnose_module():
    spec = importlib.util.spec_from_file_location("tls_diagnose", str(DIAGNOSE_PY))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write_fake_bin(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{textwrap.dedent(body)}", encoding="utf-8")
    path.chmod(0o755)
    return path


def _run_openssl(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["openssl", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )


class EphemeralPKIFixture:
    """Builds a real local Root CA -> Intermediate CA -> Leaf PKI once per test class."""

    def __init__(self, base: Path) -> None:
        self.base = base
        self.base.mkdir(parents=True, exist_ok=True)

        # 1. Root CA (RSA 2048, 365 days)
        self.root_key = base / "root.key"
        self.root_cert = base / "root.crt"
        _run_openssl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(self.root_key),
            "-out", str(self.root_cert),
            "-days", "365",
            "-subj", "/CN=Test Root CA/O=Anolisa Test",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        )
        self.root_key.chmod(0o600)

        # 2. Intermediate CA signed by Root CA (180 days)
        self.inter_key = base / "intermediate.key"
        self.inter_csr = base / "intermediate.csr"
        self.inter_cert = base / "intermediate.crt"
        self.inter_ext = base / "inter.ext"
        self.inter_ext.write_text(
            "basicConstraints=critical,CA:TRUE,pathlen:0\n"
            "keyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\n"
            "authorityKeyIdentifier=keyid:always,issuer\n",
            encoding="utf-8",
        )
        _run_openssl(
            "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(self.inter_key),
            "-out", str(self.inter_csr),
            "-subj", "/CN=Test Intermediate CA/O=Anolisa Test",
        )
        self.inter_key.chmod(0o600)
        _run_openssl(
            "x509", "-req", "-in", str(self.inter_csr),
            "-CA", str(self.root_cert), "-CAkey", str(self.root_key),
            "-CAcreateserial",
            "-out", str(self.inter_cert),
            "-days", "180",
            "-extfile", str(self.inter_ext),
        )

        # 3. Valid Leaf RSA-2048 cert signed by Intermediate CA (90 days) with SANs
        self.leaf_key = base / "leaf.key"
        self.leaf_csr = base / "leaf.csr"
        self.leaf_cert = base / "leaf.crt"
        self.leaf_ext = base / "leaf.ext"
        self.leaf_ext.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:api.example.com,DNS:*.svc.example.com,IP:127.0.0.1\n",
            encoding="utf-8",
        )
        _run_openssl(
            "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(self.leaf_key),
            "-out", str(self.leaf_csr),
            "-subj", "/CN=api.example.com",
        )
        self.leaf_key.chmod(0o600)
        _run_openssl(
            "x509", "-req", "-in", str(self.leaf_csr),
            "-CA", str(self.inter_cert), "-CAkey", str(self.inter_key),
            "-CAcreateserial",
            "-out", str(self.leaf_cert),
            "-days", "90",
            "-extfile", str(self.leaf_ext),
        )

        # Fullchain bundles
        self.fullchain = base / "fullchain.pem"
        self.fullchain.write_text(
            self.leaf_cert.read_text(encoding="utf-8") + "\n" + self.inter_cert.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        self.fullchain_with_root = base / "fullchain_with_root.pem"
        self.fullchain_with_root.write_text(
            self.leaf_cert.read_text(encoding="utf-8")
            + "\n"
            + self.inter_cert.read_text(encoding="utf-8")
            + "\n"
            + self.root_cert.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        self.misordered_chain = base / "misordered.pem"
        self.misordered_chain.write_text(
            self.inter_cert.read_text(encoding="utf-8") + "\n" + self.leaf_cert.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        self.broken_chain = base / "broken.pem"
        self.broken_chain.write_text(
            self.leaf_cert.read_text(encoding="utf-8") + "\n" + self.root_cert.read_text(encoding="utf-8"),
            encoding="utf-8",
        )

        # 4. DER copy of leaf cert
        self.leaf_der = base / "leaf.der"
        _run_openssl("x509", "-in", str(self.leaf_cert), "-outform", "DER", "-out", str(self.leaf_der))

        # 5. Unrelated key for mismatch testing
        self.other_key = base / "other.key"
        _run_openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(self.other_key))
        self.other_key.chmod(0o600)

        # 6. EC P-256 cert + key (0400)
        self.ec_key = base / "ec.key"
        self.ec_cert = base / "ec.crt"
        _run_openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.ec_key))
        self.ec_key.chmod(0o400)
        _run_openssl(
            "req", "-x509", "-key", str(self.ec_key), "-out", str(self.ec_cert),
            "-days", "90", "-subj", "/CN=ec.example.com",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "subjectAltName=DNS:ec.example.com",
        )

        # 7. Ed25519 cert + key
        self.ed_key = base / "ed25519.key"
        self.ed_cert = base / "ed25519.crt"
        _run_openssl("genpkey", "-algorithm", "ED25519", "-out", str(self.ed_key))
        self.ed_key.chmod(0o600)
        _run_openssl(
            "req", "-x509", "-key", str(self.ed_key), "-out", str(self.ed_cert),
            "-days", "90", "-subj", "/CN=ed.example.com",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "subjectAltName=DNS:ed.example.com",
        )

        # 8. Leaf without SAN (signed by Intermediate CA)
        self.nosan_key = base / "nosan.key"
        self.nosan_csr = base / "nosan.csr"
        self.nosan_cert = base / "nosan.crt"
        self.nosan_ext = base / "nosan.ext"
        self.nosan_ext.write_text("basicConstraints=critical,CA:FALSE\n", encoding="utf-8")
        _run_openssl(
            "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(self.nosan_key), "-out", str(self.nosan_csr),
            "-subj", "/CN=nosan.example.com",
        )
        self.nosan_key.chmod(0o600)
        _run_openssl(
            "x509", "-req", "-in", str(self.nosan_csr),
            "-CA", str(self.inter_cert), "-CAkey", str(self.inter_key),
            "-CAcreateserial",
            "-out", str(self.nosan_cert),
            "-days", "90",
            "-extfile", str(self.nosan_ext),
        )

        # 9. Combined cert + key PEM (0644 insecure and 0600 secure)
        self.combined_insecure = base / "combined_bad.pem"
        self.combined_insecure.write_text(
            self.leaf_cert.read_text(encoding="utf-8") + "\n" + self.leaf_key.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        self.combined_insecure.chmod(0o644)

        self.combined_secure = base / "combined_ok.pem"
        self.combined_secure.write_text(
            self.leaf_cert.read_text(encoding="utf-8") + "\n" + self.leaf_key.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        self.combined_secure.chmod(0o600)

        # 10. Encrypted private key
        self.enc_key = base / "encrypted.key"
        _run_openssl(
            "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
            "-aes-256-cbc", "-pass", "pass:testpass123",
            "-out", str(self.enc_key),
        )
        self.enc_key.chmod(0o600)


# ===========================================================================
# Group 1: Skill Layout, Metadata, Manifests, Syntax & Packaging
# ===========================================================================
class TlsSkillMetadataAndPackagingTests(unittest.TestCase):
    def test_required_skill_files_exist(self) -> None:
        for req in (SKILL_MD, REF_QUICKREF, REF_CHECKLIST, WRAPPER_SH, DIAGNOSE_PY):
            self.assertTrue(req.is_file(), f"missing required file: {req}")

    def test_script_permissions_umask_safe_and_docs_non_executable(self) -> None:
        for exe in (WRAPPER_SH, DIAGNOSE_PY):
            mode = stat.S_IMODE(exe.stat().st_mode)
            self.assertEqual(mode & 0o700, 0o700, f"{exe} must be owner-rwx")
            self.assertEqual(mode & 0o022, 0, f"{exe} must not be group/world-writable")
        for doc in (SKILL_MD, REF_QUICKREF, REF_CHECKLIST):
            mode = stat.S_IMODE(doc.stat().st_mode)
            self.assertEqual(mode & 0o111, 0, f"{doc} must not be executable")

    def test_skill_md_frontmatter_schema(self) -> None:
        text = SKILL_MD.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("---\n"))
        frontmatter = text.split("---\n", 2)[1]
        for expected in (
            "name: tls-cert-admin",
            "version: 0.1.0",
            "layer: system",
            "lifecycle: production",
            "category: security",
            "dependencies: []",
            "license: Apache-2.0",
            "maintainers:",
        ):
            self.assertIn(expected, frontmatter)

    def test_references_content_covers_key_safety_and_reload_checklist(self) -> None:
        quickref = REF_QUICKREF.read_text(encoding="utf-8")
        checklist = REF_CHECKLIST.read_text(encoding="utf-8")
        for cmd in ("cert-inspect", "chain-verify", "key-match", "scan-dir", "endpoint", "renewal-preflight", "summary"):
            self.assertIn(cmd, quickref)
        self.assertIn("notBefore", quickref)
        self.assertIn("0600", checklist)
        self.assertIn("Rollback", checklist)
        self.assertIn("Never", checklist)

    def test_component_toml_registers_openclaw_and_hermes(self) -> None:
        manifest = (ROOT / "component.toml").read_text(encoding="utf-8")
        self.assertEqual(manifest.count('name = "tls-cert-admin"'), 2)
        self.assertEqual(manifest.count('source = "{datadir}/skills/tls-cert-admin/"'), 2)

    def test_bilingual_readme_entries_under_security_section(self) -> None:
        readme_en = (ROOT / "README.md").read_text(encoding="utf-8")
        readme_zh = (ROOT / "README_zh.md").read_text(encoding="utf-8")
        self.assertIn("- **tls-cert-admin** —", readme_en)
        self.assertIn("- **tls-cert-admin** —", readme_zh)
        self.assertLess(
            readme_en.index("- **alinux-cve-query**"),
            readme_en.index("- **tls-cert-admin**"),
        )
        self.assertLess(
            readme_zh.index("- **alinux-cve-query**"),
            readme_zh.index("- **tls-cert-admin**"),
        )

    def test_released_skills_catalog_untouched(self) -> None:
        catalog = (ROOT / "packaging" / "released-skills.txt").read_text(encoding="utf-8")
        self.assertNotIn("tls-cert-admin", catalog)

    def test_diagnose_script_preserves_python38_syntax_and_zero_shell_true(self) -> None:
        source = DIAGNOSE_PY.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(DIAGNOSE_PY), feature_version=(3, 8))
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "shell":
                if isinstance(node.value, ast.Constant):
                    self.assertFalse(node.value.value, "shell=True is strictly forbidden")
            if isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if isinstance(k, ast.Constant) and k.value == "shell":
                        if isinstance(v, ast.Constant):
                            self.assertFalse(v.value, "shell=True in kwargs dict is strictly forbidden")

    def test_raw_packaging_and_cyclonedx_sbom_include_tls_cert_admin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stage = tmp_path / "os-skills-stage"
            stage.mkdir()
            shutil.copyfile(ROOT / "component.toml", stage / "component.toml")
            (stage / "packaging").mkdir()
            (stage / "packaging" / "released-skills.txt").write_text(
                "security/tls-cert-admin\n", encoding="utf-8"
            )
            shutil.copytree(SKILL_DIR, stage / "security" / "tls-cert-admin")

            subprocess.run(["git", "init", "-q", str(stage)], check=True)
            subprocess.run(
                ["git", "-C", str(stage), "add", "component.toml", "packaging", "security"],
                check=True,
            )

            version = ""
            for line in (stage / "component.toml").read_text(encoding="utf-8").splitlines():
                if line.strip().startswith("version = "):
                    version = line.split('"', 2)[1]
                    break
            self.assertTrue(version)

            out_dir = tmp_path / "dist"
            proc = subprocess.run(
                [
                    sys.executable, "-B", str(PACKAGE_PY),
                    "--source-dir", str(stage),
                    "--output-dir", str(out_dir),
                    "--version", version,
                    "--target-arch", "x86_64",
                    "--epoch", "1234567890",
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            archive = out_dir / f"os-skills-{version}-linux-x86_64.tar.gz"
            sbom_path = out_dir / f"{archive.name}.cdx.json"
            self.assertTrue(archive.is_file())
            self.assertTrue(sbom_path.is_file())

            expected_modes = {
                "share/anolisa/skills/tls-cert-admin/SKILL.md": 0o644,
                "share/anolisa/skills/tls-cert-admin/references/diagnostics-quickref.md": 0o644,
                "share/anolisa/skills/tls-cert-admin/references/renewal-safety-checklist.md": 0o644,
                "share/anolisa/skills/tls-cert-admin/scripts/tls-inspect.sh": 0o755,
                "share/anolisa/skills/tls-cert-admin/scripts/tls_diagnose.py": 0o755,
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


# ===========================================================================
# Shared Base for Functional & Security Tests
# ===========================================================================
_MODULE_MOD = None
_MODULE_PKI_TMP = None
_MODULE_PKI: EphemeralPKIFixture | None = None


def setUpModule() -> None:
    global _MODULE_MOD, _MODULE_PKI_TMP, _MODULE_PKI
    _MODULE_MOD = _load_diagnose_module()
    _MODULE_PKI_TMP = tempfile.TemporaryDirectory(prefix="tls_skill_pki_")
    _MODULE_PKI = EphemeralPKIFixture(Path(_MODULE_PKI_TMP.name))


def tearDownModule() -> None:
    global _MODULE_PKI_TMP, _MODULE_PKI
    if _MODULE_PKI_TMP is not None:
        _MODULE_PKI_TMP.cleanup()
        _MODULE_PKI_TMP = None
        _MODULE_PKI = None


class _TlsTestBase(unittest.TestCase):
    mod = None
    pki: EphemeralPKIFixture

    @classmethod
    def setUpClass(cls) -> None:
        if _MODULE_MOD is None or _MODULE_PKI is None:
            setUpModule()
        cls.mod = _MODULE_MOD
        assert _MODULE_PKI is not None
        cls.pki = _MODULE_PKI

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tls_skill_case_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp_path = Path(self._tmp.name)

    def _run_cli(
        self, *args: str, env_extra: dict | None = None, via_wrapper: bool = False
    ) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if env_extra:
            env.update(env_extra)
        cmd = [str(WRAPPER_SH), *args] if via_wrapper else [sys.executable, "-B", str(DIAGNOSE_PY), *args]
        return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=20)


# ===========================================================================
# Group 2: Input Security Validation & Option Injection Guards (14 tests)
# ===========================================================================
class TlsInputValidationTests(_TlsTestBase):
    def test_reject_option_injection_leading_dash_cert(self) -> None:
        res = self._run_cli("--json", "cert-inspect", "--cert=--evil")
        self.assertEqual(res.returncode, 2)
        payload = json.loads(res.stdout)
        self.assertFalse(payload["ok"])
        self.assertIn("'-'", payload["error"])

    def test_reject_stdin_dash_cert_and_key(self) -> None:
        r1 = self._run_cli("--json", "cert-inspect", "--cert=-")
        r2 = self._run_cli("--json", "key-match", "--cert", str(self.pki.leaf_cert), "--key=-")
        self.assertEqual(r1.returncode, 2)
        self.assertEqual(r2.returncode, 2)

    def test_reject_path_traversal_dotdot_in_cert_key_dir_ca(self) -> None:
        for argv in (
            ["cert-inspect", "--cert", "/tmp/../etc/passwd"],
            ["key-match", "--cert", str(self.pki.leaf_cert), "--key", "/tmp/../etc/shadow"],
            ["scan-dir", "--dir", "/tmp/../etc"],
            ["chain-verify", "--cert", str(self.pki.fullchain), "--ca-file", "/tmp/../etc/ca.pem"],
        ):
            with self.subTest(argv=argv):
                res = self._run_cli("--json", *argv)
                self.assertEqual(res.returncode, 2)
                self.assertIn("..", json.loads(res.stdout)["error"])

    def test_reject_control_chars_and_nul_bytes_in_args(self) -> None:
        with self.assertRaises(self.mod.ValidationError):
            self.mod._validate_non_option("abc\x00def", "--cert")
        with self.assertRaises(self.mod.ValidationError):
            self.mod._validate_non_option("abc\ndef", "--host")
        with self.assertRaises(self.mod.ValidationError):
            self.mod._validate_non_option("abc\rdef", "--sni")

    def test_reject_invalid_openssl_bin_injection(self) -> None:
        r1 = self._run_cli("--json", "cert-inspect", "--cert", str(self.pki.leaf_cert), "--openssl-bin=-evil")
        r2 = self._run_cli("--json", "cert-inspect", "--cert", str(self.pki.leaf_cert), "--openssl-bin", "open ssl")
        self.assertEqual(r1.returncode, 2)
        self.assertEqual(r2.returncode, 2)

    def test_reject_invalid_host_formats(self) -> None:
        for bad in ("-connect", "example.com:443", "bad host", "bad..example.com", "exam_ple.com"):
            with self.subTest(bad=bad):
                with self.assertRaises(self.mod.ValidationError):
                    self.mod._validate_host(bad)

    def test_reject_invalid_port_bounds(self) -> None:
        for bad_port in (0, -1, 65536, 99999):
            with self.subTest(bad_port=bad_port):
                with self.assertRaises(self.mod.ValidationError):
                    self.mod._validate_port(bad_port)

    def test_reject_ip_address_as_sni(self) -> None:
        for ip_sni in ("127.0.0.1", "::1", "2001:db8::1"):
            with self.subTest(ip_sni=ip_sni):
                with self.assertRaises(self.mod.ValidationError):
                    self.mod._validate_sni(ip_sni)

    def test_reject_invalid_sni_hostname(self) -> None:
        for bad_sni in ("-servername", "bad host.com", "*.example.com", "a..b.com"):
            with self.subTest(bad_sni=bad_sni):
                with self.assertRaises(self.mod.ValidationError):
                    self.mod._validate_sni(bad_sni)

    def test_reject_invalid_warn_crit_thresholds(self) -> None:
        with self.assertRaises(self.mod.ValidationError):
            self.mod._validate_days(10, 20)
        with self.assertRaises(self.mod.ValidationError):
            self.mod._validate_days(-1, 0)
        with self.assertRaises(self.mod.ValidationError):
            self.mod._validate_days(30, -5)

    def test_reject_invalid_timeout_and_max_files_bounds(self) -> None:
        with self.assertRaises(self.mod.ValidationError):
            self.mod._validate_timeout(0)
        with self.assertRaises(self.mod.ValidationError):
            self.mod._validate_timeout(301)
        with self.assertRaises(self.mod.ValidationError):
            self.mod._validate_max_files(0)
        with self.assertRaises(self.mod.ValidationError):
            self.mod._validate_max_files(2001)

    def test_reject_nonexistent_and_directory_as_cert(self) -> None:
        r1 = self._run_cli("--json", "cert-inspect", "--cert", str(self.tmp_path / "does_not_exist.pem"))
        r2 = self._run_cli("--json", "cert-inspect", "--cert", str(self.tmp_path))
        self.assertEqual(r1.returncode, 2)
        self.assertEqual(r2.returncode, 2)

    def test_reject_symlinked_scan_root(self) -> None:
        real_dir = self.tmp_path / "real_certs"
        real_dir.mkdir()
        link_dir = self.tmp_path / "symlink_certs"
        link_dir.symlink_to(real_dir)
        res = self._run_cli("--json", "scan-dir", "--dir", str(link_dir))
        self.assertEqual(res.returncode, 2)
        self.assertIn("symlink", json.loads(res.stdout)["error"].lower())

    def test_reject_symlinked_renewal_dir(self) -> None:
        real_dir = self.tmp_path / "real_renewal"
        real_dir.mkdir()
        link_dir = self.tmp_path / "link_renewal"
        link_dir.symlink_to(real_dir)
        res = self._run_cli("--json", "renewal-preflight", "--renewal-dir", str(link_dir))
        self.assertEqual(res.returncode, 2)
        self.assertIn("symlink", json.loads(res.stdout)["error"].lower())


# ===========================================================================
# Group 3: Private Key & Secret Non-Disclosure Guarantees (9 tests)
# ===========================================================================
class TlsSecretNonDisclosureTests(_TlsTestBase):
    def test_redact_pem_private_key_blocks_rsa_ec_pkcs8(self) -> None:
        for hdr in ("RSA PRIVATE KEY", "EC PRIVATE KEY", "PRIVATE KEY", "ENCRYPTED PRIVATE KEY"):
            sample = f"prefix\n-----BEGIN {hdr}-----\nMIIEpAIBAAKCAQEAsecret\n-----END {hdr}-----\nsuffix"
            redacted = self.mod.redact_sensitive_text(sample)
            self.assertNotIn("MIIEpAIBAAKCAQEAsecret", redacted)
            self.assertNotIn(f"BEGIN {hdr}", redacted)
            self.assertIn("[REDACTED_PRIVATE_KEY]", redacted)

    def test_redact_pgp_and_openssh_private_keys(self) -> None:
        sample = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\n"
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsecretpgpdata\n-----END PGP PRIVATE KEY BLOCK-----"
        )
        redacted = self.mod.redact_sensitive_text(sample)
        self.assertNotIn("b3BlbnNzaC1rZXktdjE", redacted)
        self.assertNotIn("secretpgpdata", redacted)

    def test_redact_dns_api_tokens_and_passwords_and_jwk_private_fields(self) -> None:
        sample = (
            'CF_Token=cf_live_987654321 Ali_Secret="ali_top_secret" '
            'dns_cloudflare_api_token = super_secret_dns_tok '
            '{"kty":"RSA","n":"public","d":"jwk_private_d_value","p":"jwk_p_value"}'
        )
        redacted = self.mod.redact_sensitive_text(sample)
        for secret in ("cf_live_987654321", "ali_top_secret", "super_secret_dns_tok", "jwk_private_d_value", "jwk_p_value"):
            self.assertNotIn(secret, redacted)
        self.assertIn('"n":"public"', redacted)

    def test_redact_auth_headers_and_uri_credentials(self) -> None:
        sample = "Authorization: Bearer tok_secret_xyz https://admin:s3cr3tpass@acme.example.com/dir"
        redacted = self.mod.redact_sensitive_text(sample)
        self.assertNotIn("tok_secret_xyz", redacted)
        self.assertNotIn("s3cr3tpass", redacted)

    def test_cert_inspect_refuses_standalone_private_key_without_disclosure(self) -> None:
        key_body_fragment = self.pki.leaf_key.read_text(encoding="utf-8").splitlines()[2]
        res = self._run_cli("--json", "cert-inspect", "--cert", str(self.pki.leaf_key))
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("PRIVATE KEY", res.stdout)
        self.assertNotIn(key_body_fragment, res.stdout)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["status"], "ERROR")
        self.assertTrue(payload["contains_private_key"])

    def test_cert_inspect_combined_pem_flags_insecure_perms_and_never_leaks_key(self) -> None:
        key_body_fragment = self.pki.leaf_key.read_text(encoding="utf-8").splitlines()[2]
        res = self._run_cli("--json", "cert-inspect", "--cert", str(self.pki.combined_insecure))
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("BEGIN PRIVATE KEY", res.stdout)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", res.stdout)
        self.assertNotIn(key_body_fragment, res.stdout)
        payload = json.loads(res.stdout)
        codes = {f["code"] for f in payload["findings"]}
        self.assertIn("COMBINED_CERT_AND_KEY_FILE", codes)
        self.assertIn("INSECURE_COMBINED_KEY_PERMISSIONS", codes)

    def test_key_match_never_leaks_private_key_in_json_or_human_output(self) -> None:
        key_lines = self.pki.leaf_key.read_text(encoding="utf-8").splitlines()
        secret_line = key_lines[2]
        for extra in (["--json"], []):
            res = self._run_cli(*extra, "key-match", "--cert", str(self.pki.leaf_cert), "--key", str(self.pki.leaf_key))
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            combined = res.stdout + res.stderr
            self.assertNotIn("BEGIN PRIVATE KEY", combined)
            self.assertNotIn("BEGIN RSA PRIVATE KEY", combined)
            self.assertNotIn(secret_line, combined)

    def test_key_match_refuses_if_mock_openssl_echoes_private_key(self) -> None:
        evil_openssl = _write_fake_bin(
            self.tmp_path / "evil_openssl",
            """
            import sys
            if "x509" in sys.argv:
                print("-----BEGIN PUBLIC KEY-----\\nMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAKo=\\n-----END PUBLIC KEY-----")
            else:
                print("-----BEGIN PRIVATE KEY-----\\nLEAKED_SECRET_MATERIAL\\n-----END PRIVATE KEY-----")
            """,
        )
        res = self._run_cli(
            "--json", "key-match",
            "--cert", str(self.pki.leaf_cert),
            "--key", str(self.pki.leaf_key),
            "--openssl-bin", str(evil_openssl),
        )
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("LEAKED_SECRET_MATERIAL", res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["status"], "ERROR")
        self.assertIn("refused unexpected private key", payload["error"])

    def test_renewal_preflight_never_reads_or_leaks_dns_credentials_contents(self) -> None:
        rdir = self.tmp_path / "renewal"
        rdir.mkdir()
        cred = self.tmp_path / "cf.ini"
        cred.write_text("dns_cloudflare_api_token = ULTRA_SECRET_CF_TOKEN_99999\n", encoding="utf-8")
        cred.chmod(0o600)
        (rdir / "api.example.com.conf").write_text(
            f"authenticator = dns-cloudflare\n"
            f"account = acme_account_secret_id_12345\n"
            f"dns_cloudflare_credentials = {cred}\n"
            f"cert = {self.pki.leaf_cert}\n",
            encoding="utf-8",
        )
        res = self._run_cli("--json", "renewal-preflight", "--renewal-dir", str(rdir))
        combined = res.stdout + res.stderr
        self.assertNotIn("ULTRA_SECRET_CF_TOKEN_99999", combined)
        self.assertNotIn("acme_account_secret_id_12345", combined)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["renewal_configs"][0]["has_account"])


# ===========================================================================
# Group 4: cert-inspect (16 tests)
# ===========================================================================
class TlsCertInspectTests(_TlsTestBase):
    def test_cert_inspect_valid_rsa2048_leaf_ok(self) -> None:
        res = self._run_cli("--json", "cert-inspect", "--cert", str(self.pki.leaf_cert), "--hostname", "api.example.com")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["status"], "OK")
        self.assertEqual(payload["format"], "PEM")
        cert = payload["certificate"]
        self.assertEqual(cert["public_key_algorithm"], "RSA")
        self.assertEqual(cert["public_key_bits"], 2048)
        self.assertFalse(cert["expired"])
        self.assertFalse(cert["not_yet_valid"])
        self.assertTrue(cert["hostname_match"]["matched"])

    def test_cert_inspect_valid_ec_p256_cert(self) -> None:
        payload = self.mod.cmd_cert_inspect(str(self.pki.ec_cert), hostname="ec.example.com")
        cert = payload["certificate"]
        self.assertEqual(cert["public_key_algorithm"], "EC")
        self.assertEqual(cert["public_key_bits"], 256)
        self.assertTrue(cert["hostname_match"]["matched"])

    def test_cert_inspect_valid_ed25519_cert(self) -> None:
        payload = self.mod.cmd_cert_inspect(str(self.pki.ed_cert), hostname="ed.example.com")
        cert = payload["certificate"]
        self.assertEqual(cert["public_key_algorithm"], "Ed25519")
        self.assertEqual(cert["public_key_bits"], 256)
        self.assertTrue(cert["hostname_match"]["matched"])

    def test_cert_inspect_der_format_auto_detected(self) -> None:
        payload = self.mod.cmd_cert_inspect(str(self.pki.leaf_der), hostname="api.example.com")
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["format"], "DER")
        self.assertEqual(payload["certificate"]["public_key_bits"], 2048)

    def test_cert_inspect_bundle_counts_all_certs_and_inspects_leaf(self) -> None:
        payload = self.mod.cmd_cert_inspect(str(self.pki.fullchain))
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["bundle_cert_count"], 2)
        self.assertIn("api.example.com", payload["certificate"]["subject"])

    def test_cert_inspect_not_before_future_validity_critical(self) -> None:
        # Simulate host clock 10 days BEFORE cert's notBefore.
        past_now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=10)
        payload = self.mod.cmd_cert_inspect(str(self.pki.leaf_cert), now=past_now)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["status"], "CRITICAL")
        cert = payload["certificate"]
        self.assertTrue(cert["not_yet_valid"])
        self.assertGreater(cert["starts_in_seconds"], 800000)
        codes = {f["code"] for f in payload["findings"]}
        self.assertIn("CERT_NOT_YET_VALID", codes)

    def test_cert_inspect_expired_cert_critical(self) -> None:
        future_now = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=120)
        payload = self.mod.cmd_cert_inspect(str(self.pki.leaf_cert), now=future_now)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["status"], "CRITICAL")
        self.assertTrue(payload["certificate"]["expired"])
        self.assertLess(payload["certificate"]["days_remaining"], 0)
        self.assertIn("CERT_EXPIRED", {f["code"] for f in payload["findings"]})

    def test_cert_inspect_expiring_within_crit_days(self) -> None:
        near_now = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=86)
        payload = self.mod.cmd_cert_inspect(str(self.pki.leaf_cert), warn_days=30, crit_days=7, now=near_now)
        self.assertEqual(payload["status"], "CRITICAL")
        self.assertIn("CERT_EXPIRING_CRITICAL", {f["code"] for f in payload["findings"]})

    def test_cert_inspect_expiring_within_warn_days(self) -> None:
        warn_now = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=70)
        payload = self.mod.cmd_cert_inspect(str(self.pki.leaf_cert), warn_days=30, crit_days=7, now=warn_now)
        self.assertEqual(payload["status"], "WARN")
        self.assertIn("CERT_EXPIRING_SOON", {f["code"] for f in payload["findings"]})

    def test_cert_inspect_custom_warn_crit_thresholds_via_cli(self) -> None:
        res = self._run_cli(
            "--json", "cert-inspect",
            "--cert", str(self.pki.leaf_cert),
            "--warn-days", "100", "--crit-days", "10",
        )
        self.assertEqual(res.returncode, 1)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["status"], "WARN")
        self.assertIn("CERT_EXPIRING_SOON", {f["code"] for f in payload["findings"]})

    def test_cert_inspect_weak_signature_md5_and_sha1_critical(self) -> None:
        now = dt.datetime(2026, 12, 6, 12, 0, 0, tzinfo=dt.timezone.utc)
        for sig in ("md5WithRSAEncryption", "sha1WithRSAEncryption", "ecdsa-with-SHA1"):
            with self.subTest(sig=sig):
                parsed = {
                    "subject": "CN=weak.example.com",
                    "issuer": "CN=CA",
                    "serial": "01",
                    "sha256_fingerprint": "AA",
                    "not_before": "2026-01-01T00:00:00Z",
                    "not_after": "2027-01-01T00:00:00Z",
                    "_not_before_dt": dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc),
                    "_not_after_dt": dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc),
                    "signature_algorithm": sig,
                    "public_key_algorithm": "RSA",
                    "public_key_bits": 2048,
                    "is_ca": False,
                    "self_signed": False,
                    "sans": {"dns": ["weak.example.com"], "ip": [], "uri": [], "email": []},
                }
                _, findings = self.mod._evaluate_cert_findings(parsed, now=now, warn_days=30, crit_days=7)
                self.assertIn("WEAK_SIGNATURE_ALGORITHM", {f["code"] for f in findings})

    def test_cert_inspect_weak_rsa_1024_key_size_critical(self) -> None:
        now = dt.datetime(2026, 12, 6, 12, 0, 0, tzinfo=dt.timezone.utc)
        parsed = {
            "subject": "CN=small.example.com",
            "issuer": "CN=CA",
            "serial": "01",
            "sha256_fingerprint": "BB",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "_not_before_dt": dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc),
            "_not_after_dt": dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc),
            "signature_algorithm": "sha256WithRSAEncryption",
            "public_key_algorithm": "RSA",
            "public_key_bits": 1024,
            "is_ca": False,
            "self_signed": False,
            "sans": {"dns": ["small.example.com"], "ip": [], "uri": [], "email": []},
        }
        _, findings = self.mod._evaluate_cert_findings(parsed, now=now, warn_days=30, crit_days=7)
        self.assertIn("WEAK_RSA_KEY_SIZE", {f["code"] for f in findings})
        self.assertEqual(self.mod._overall_status(findings), "CRITICAL")

    def test_cert_inspect_weak_ec_192_key_size_warn(self) -> None:
        now = dt.datetime(2026, 12, 6, 12, 0, 0, tzinfo=dt.timezone.utc)
        parsed = {
            "subject": "CN=smallec.example.com",
            "issuer": "CN=CA",
            "serial": "01",
            "sha256_fingerprint": "CC",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "_not_before_dt": dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc),
            "_not_after_dt": dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc),
            "signature_algorithm": "ecdsa-with-SHA256",
            "public_key_algorithm": "EC",
            "public_key_bits": 192,
            "is_ca": False,
            "self_signed": False,
            "sans": {"dns": ["smallec.example.com"], "ip": [], "uri": [], "email": []},
        }
        _, findings = self.mod._evaluate_cert_findings(parsed, now=now, warn_days=30, crit_days=7)
        self.assertIn("WEAK_EC_KEY_SIZE", {f["code"] for f in findings})

    def test_cert_inspect_missing_san_leaf_warn(self) -> None:
        payload = self.mod.cmd_cert_inspect(str(self.pki.nosan_cert))
        self.assertEqual(payload["status"], "WARN")
        self.assertIn("MISSING_SAN", {f["code"] for f in payload["findings"]})

    def test_cert_inspect_self_signed_leaf_warn(self) -> None:
        payload = self.mod.cmd_cert_inspect(str(self.pki.ec_cert))
        self.assertEqual(payload["status"], "WARN")
        self.assertTrue(payload["certificate"]["self_signed"])
        self.assertIn("SELF_SIGNED_LEAF", {f["code"] for f in payload["findings"]})

    def test_cert_inspect_hostname_match_exact_wildcard_ip_and_mismatch(self) -> None:
        sans = {"dns": ["api.example.com", "*.svc.example.com"], "ip": ["127.0.0.1"], "uri": [], "email": []}
        self.assertTrue(self.mod.match_hostname_against_sans("API.EXAMPLE.COM", sans)["matched"])
        self.assertTrue(self.mod.match_hostname_against_sans("app.svc.example.com", sans)["matched"])
        self.assertTrue(self.mod.match_hostname_against_sans("127.0.0.1", sans)["matched"])
        # RFC 6125 wildcard must NOT match apex or multi-level subdomain
        self.assertFalse(self.mod.match_hostname_against_sans("svc.example.com", sans)["matched"])
        self.assertFalse(self.mod.match_hostname_against_sans("a.b.svc.example.com", sans)["matched"])
        self.assertFalse(self.mod.match_hostname_against_sans("10.0.0.1", sans)["matched"])

        payload = self.mod.cmd_cert_inspect(str(self.pki.leaf_cert), hostname="wrong.example.com")
        self.assertEqual(payload["status"], "CRITICAL")
        self.assertIn("HOSTNAME_MISMATCH", {f["code"] for f in payload["findings"]})


# ===========================================================================
# Group 5: chain-verify (9 tests)
# ===========================================================================
class TlsChainVerifyTests(_TlsTestBase):
    def test_chain_verify_valid_fullchain_with_ca_file_ok(self) -> None:
        res = self._run_cli(
            "--json", "chain-verify",
            "--cert", str(self.pki.fullchain),
            "--ca-file", str(self.pki.root_cert),
            "--hostname", "api.example.com",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["order_ok"])
        self.assertTrue(payload["verified"])
        self.assertEqual(payload["chain_length"], 2)

    def test_chain_verify_separate_leaf_and_chain_args_ok(self) -> None:
        payload = self.mod.cmd_chain_verify(
            str(self.pki.leaf_cert),
            chain_path=str(self.pki.inter_cert),
            ca_file=str(self.pki.root_cert),
        )
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["verified"])
        self.assertTrue(payload["order_ok"])

    def test_chain_verify_misordered_ca_first_critical(self) -> None:
        payload = self.mod.cmd_chain_verify(
            str(self.pki.misordered_chain),
            ca_file=str(self.pki.root_cert),
        )
        self.assertFalse(payload["ok"])
        self.assertFalse(payload["order_ok"])
        codes = {f["code"] for f in payload["findings"]}
        self.assertIn("CHAIN_MISORDERED_CA_FIRST", codes)

    def test_chain_verify_broken_issuer_subject_linkage_critical(self) -> None:
        payload = self.mod.cmd_chain_verify(
            str(self.pki.broken_chain),
            ca_file=str(self.pki.root_cert),
        )
        self.assertFalse(payload["ok"])
        self.assertFalse(payload["order_ok"])
        self.assertIn("CHAIN_BROKEN_ORDER", {f["code"] for f in payload["findings"]})

    def test_chain_verify_missing_intermediate_fails_verification(self) -> None:
        payload = self.mod.cmd_chain_verify(
            str(self.pki.leaf_cert),
            ca_file=str(self.pki.root_cert),
        )
        self.assertFalse(payload["verified"])
        codes = {f["code"] for f in payload["findings"]}
        self.assertIn("MISSING_INTERMEDIATE_CHAIN", codes)
        self.assertIn("UNTRUSTED_OR_MISSING_ISSUER", codes)

    def test_chain_verify_root_included_in_bundle_warns(self) -> None:
        payload = self.mod.cmd_chain_verify(
            str(self.pki.fullchain_with_root),
            ca_file=str(self.pki.root_cert),
        )
        self.assertTrue(payload["verified"])
        self.assertEqual(payload["status"], "WARN")
        self.assertIn("ROOT_INCLUDED_IN_BUNDLE", {f["code"] for f in payload["findings"]})

    def test_chain_verify_untrusted_self_signed_critical(self) -> None:
        payload = self.mod.cmd_chain_verify(
            str(self.pki.ec_cert),
            ca_file=str(self.pki.root_cert),
        )
        self.assertFalse(payload["verified"])
        self.assertEqual(payload["status"], "CRITICAL")

    def test_chain_verify_expired_or_future_intermediate_flagged(self) -> None:
        past_now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=5)
        payload = self.mod.cmd_chain_verify(
            str(self.pki.fullchain),
            ca_file=str(self.pki.root_cert),
            now=past_now,
        )
        self.assertEqual(payload["status"], "CRITICAL")
        not_yet_findings = [f for f in payload["findings"] if f["code"] == "CERT_NOT_YET_VALID"]
        # Both leaf (chain[0]) and intermediate (chain[1]) flagged.
        self.assertEqual(len(not_yet_findings), 2)

    def test_chain_verify_with_hostname_match_and_mismatch(self) -> None:
        ok_p = self.mod.cmd_chain_verify(
            str(self.pki.fullchain), ca_file=str(self.pki.root_cert), hostname="sub.svc.example.com"
        )
        bad_p = self.mod.cmd_chain_verify(
            str(self.pki.fullchain), ca_file=str(self.pki.root_cert), hostname="evil.other.com"
        )
        self.assertTrue(ok_p["ok"])
        self.assertFalse(bad_p["ok"])
        self.assertIn("HOSTNAME_MISMATCH", {f["code"] for f in bad_p["findings"]})


# ===========================================================================
# Group 6: key-match (8 tests)
# ===========================================================================
class TlsKeyMatchTests(_TlsTestBase):
    def test_key_match_rsa_matching_pair_0600_ok(self) -> None:
        res = self._run_cli(
            "--json", "key-match",
            "--cert", str(self.pki.fullchain),
            "--key", str(self.pki.leaf_key),
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["match"])
        self.assertEqual(payload["cert_pubkey_sha256"], payload["key_pubkey_sha256"])
        self.assertEqual(len(payload["cert_pubkey_sha256"]), 64)
        self.assertTrue(payload["key_permissions"]["owner_only"])

    def test_key_match_ec_matching_pair_0400_ok(self) -> None:
        payload = self.mod.cmd_key_match(str(self.pki.ec_cert), str(self.pki.ec_key))
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["match"])
        self.assertEqual(payload["key_permissions"]["mode_octal"], "0400")

    def test_key_match_ed25519_matching_pair_ok(self) -> None:
        payload = self.mod.cmd_key_match(str(self.pki.ed_cert), str(self.pki.ed_key))
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["match"])

    def test_key_match_mismatched_key_critical(self) -> None:
        res = self._run_cli(
            "--json", "key-match",
            "--cert", str(self.pki.leaf_cert),
            "--key", str(self.pki.other_key),
        )
        self.assertEqual(res.returncode, 1)
        payload = json.loads(res.stdout)
        self.assertFalse(payload["match"])
        self.assertNotEqual(payload["cert_pubkey_sha256"], payload["key_pubkey_sha256"])
        self.assertEqual(payload["status"], "CRITICAL")
        self.assertIn("KEY_CERT_MISMATCH", {f["code"] for f in payload["findings"]})

    def test_key_match_group_readable_0640_critical(self) -> None:
        key_copy = self.tmp_path / "group_key.pem"
        shutil.copyfile(self.pki.leaf_key, key_copy)
        key_copy.chmod(0o640)
        payload = self.mod.cmd_key_match(str(self.pki.leaf_cert), str(key_copy))
        self.assertTrue(payload["match"])
        self.assertEqual(payload["status"], "CRITICAL")
        self.assertFalse(payload["key_permissions"]["owner_only"])
        self.assertTrue(payload["key_permissions"]["group_accessible"])
        self.assertIn("INSECURE_PRIVATE_KEY_PERMISSIONS", {f["code"] for f in payload["findings"]})

    def test_key_match_world_readable_0644_critical(self) -> None:
        key_copy = self.tmp_path / "world_key.pem"
        shutil.copyfile(self.pki.leaf_key, key_copy)
        key_copy.chmod(0o644)
        payload = self.mod.cmd_key_match(str(self.pki.leaf_cert), str(key_copy))
        self.assertEqual(payload["status"], "CRITICAL")
        self.assertTrue(payload["key_permissions"]["world_accessible"])
        self.assertIn("INSECURE_PRIVATE_KEY_PERMISSIONS", {f["code"] for f in payload["findings"]})

    def test_key_match_encrypted_private_key_fails_fast_no_hang(self) -> None:
        res = self._run_cli(
            "--json", "key-match",
            "--cert", str(self.pki.leaf_cert),
            "--key", str(self.pki.enc_key),
            "--timeout", "5",
        )
        self.assertEqual(res.returncode, 1)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["encrypted_key"])
        self.assertIn("ENCRYPTED_PRIVATE_KEY", {f["code"] for f in payload["findings"]})

    def test_key_match_der_cert_matching_key_ok(self) -> None:
        payload = self.mod.cmd_key_match(str(self.pki.leaf_der), str(self.pki.leaf_key))
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["match"])


# ===========================================================================
# Group 7: scan-dir (7 tests)
# ===========================================================================
class TlsScanDirTests(_TlsTestBase):
    def test_scan_dir_healthy_certs_and_0600_key_ok(self) -> None:
        scan_root = self.tmp_path / "tls_ok"
        scan_root.mkdir()
        shutil.copyfile(self.pki.leaf_cert, scan_root / "leaf.crt")
        shutil.copyfile(self.pki.leaf_key, scan_root / "leaf.key")
        (scan_root / "leaf.key").chmod(0o600)

        res = self._run_cli("--json", "scan-dir", "--dir", str(scan_root))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["counts"]["certificates_scanned"], 1)
        self.assertEqual(payload["counts"]["keys_audited"], 1)
        self.assertEqual(payload["counts"]["insecure_keys"], 0)

    def test_scan_dir_flags_insecure_key_and_expiring_cert(self) -> None:
        scan_root = self.tmp_path / "tls_warn"
        scan_root.mkdir()
        shutil.copyfile(self.pki.leaf_cert, scan_root / "leaf.crt")
        shutil.copyfile(self.pki.leaf_key, scan_root / "bad.key")
        (scan_root / "bad.key").chmod(0o644)

        near_now = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=80)
        payload = self.mod.cmd_scan_dir(str(scan_root), warn_days=30, crit_days=7, now=near_now)
        self.assertEqual(payload["status"], "CRITICAL")
        self.assertEqual(payload["counts"]["insecure_keys"], 1)
        self.assertEqual(payload["counts"]["expiring_warn"], 1)
        codes = {f["code"] for f in payload["findings"]}
        self.assertIn("INSECURE_PRIVATE_KEY_PERMISSIONS", codes)
        self.assertIn("CERT_EXPIRING_SOON", codes)

    def test_scan_dir_skips_symlinked_files_and_subdirs_safely(self) -> None:
        outside = self.tmp_path / "outside"
        outside.mkdir()
        shutil.copyfile(self.pki.leaf_cert, outside / "secret.crt")

        scan_root = self.tmp_path / "tls_links"
        scan_root.mkdir()
        shutil.copyfile(self.pki.leaf_cert, scan_root / "local.crt")
        (scan_root / "linked_file.crt").symlink_to(outside / "secret.crt")
        (scan_root / "linked_dir").symlink_to(outside)

        payload = self.mod.cmd_scan_dir(str(scan_root))
        self.assertEqual(payload["counts"]["certificates_scanned"], 1)
        self.assertEqual(payload["counts"]["skipped_symlinks"], 2)
        paths = [c["path"] for c in payload["certificates"]]
        self.assertEqual(len(paths), 1)
        self.assertTrue(paths[0].endswith("local.crt"))

    def test_scan_dir_handles_pem_private_key_without_cert_error(self) -> None:
        scan_root = self.tmp_path / "tls_pem_key"
        scan_root.mkdir()
        priv_pem = scan_root / "privkey.pem"
        shutil.copyfile(self.pki.leaf_key, priv_pem)
        priv_pem.chmod(0o640)

        payload = self.mod.cmd_scan_dir(str(scan_root))
        self.assertEqual(payload["counts"]["keys_audited"], 1)
        self.assertEqual(payload["counts"]["insecure_keys"], 1)
        self.assertEqual(payload["counts"]["errors"], 0)
        self.assertNotIn("PRIVATE KEY", json.dumps(payload))

    def test_scan_dir_handles_combined_cert_key_pem_permissions(self) -> None:
        scan_root = self.tmp_path / "tls_combined"
        scan_root.mkdir()
        target = scan_root / "haproxy.pem"
        shutil.copyfile(self.pki.combined_insecure, target)
        target.chmod(0o644)

        payload = self.mod.cmd_scan_dir(str(scan_root))
        self.assertEqual(payload["status"], "CRITICAL")
        self.assertEqual(payload["counts"]["certificates_scanned"], 1)
        self.assertIn("INSECURE_COMBINED_KEY_PERMISSIONS", {f["code"] for f in payload["findings"]})

    def test_scan_dir_respects_max_files_truncation_limit(self) -> None:
        scan_root = self.tmp_path / "tls_many"
        scan_root.mkdir()
        for i in range(4):
            shutil.copyfile(self.pki.leaf_cert, scan_root / f"c{i}.crt")
        payload = self.mod.cmd_scan_dir(str(scan_root), max_files=2)
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["counts"]["certificates_scanned"], 2)
        self.assertIn("SCAN_LIMIT_REACHED", {f["code"] for f in payload["findings"]})

    def test_scan_dir_reports_corrupt_cert_in_errors_cleanly(self) -> None:
        scan_root = self.tmp_path / "tls_corrupt"
        scan_root.mkdir()
        (scan_root / "broken.crt").write_text("not a valid cert\n", encoding="utf-8")
        payload = self.mod.cmd_scan_dir(str(scan_root))
        self.assertEqual(payload["counts"]["errors"], 1)
        self.assertFalse(payload["ok"])


# ===========================================================================
# Group 8: endpoint — Deterministic Mocked openssl s_client (8 tests)
# ===========================================================================
class TlsEndpointTests(_TlsTestBase):
    def _make_mock_openssl(
        self,
        *,
        protocol: str = "TLSv1.3",
        cipher: str = "TLS_AES_256_GCM_SHA384",
        verify_code: int = 0,
        verify_msg: str = "ok",
        certs: list[str] | None = None,
        fail_rc: int = 0,
        stderr_msg: str = "",
        argv_log: Path | None = None,
    ) -> Path:
        certs_text = "\n".join(certs if certs is not None else [
            self.pki.leaf_cert.read_text(encoding="utf-8"),
            self.pki.inter_cert.read_text(encoding="utf-8"),
        ])
        s_client_out = (
            "CONNECTED(00000003)\n"
            f"{certs_text}\n"
            "---\n"
            "SSL-Session:\n"
            f"    Protocol  : {protocol}\n"
            f"    Cipher    : {cipher}\n"
            f"    Verify return code: {verify_code} ({verify_msg})\n"
            "---\n"
        )
        return _write_fake_bin(
            self.tmp_path / f"mock_openssl_{abs(hash((protocol, cipher, verify_code, fail_rc))) % 100000}",
            f"""
            import json, os, subprocess, sys
            log_path = {str(argv_log) if argv_log else None!r}
            if log_path:
                with open(log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({{"argv": sys.argv[1:], "LC_ALL": os.environ.get("LC_ALL")}}) + "\\n")
            if len(sys.argv) > 1 and sys.argv[1] == "s_client":
                if {fail_rc} != 0:
                    sys.stderr.write({stderr_msg!r})
                    sys.exit({fail_rc})
                sys.stdout.write({s_client_out!r})
                sys.exit(0)
            # Delegate x509 inspection to real openssl for full end-to-end parsing.
            proc = subprocess.run(["openssl", *sys.argv[1:]], stdin=sys.stdin.buffer, capture_output=True)
            sys.stdout.buffer.write(proc.stdout)
            sys.stderr.buffer.write(proc.stderr)
            sys.exit(proc.returncode)
            """,
        )

    def test_endpoint_healthy_tls13_strong_cipher_ok(self) -> None:
        mock_bin = self._make_mock_openssl()
        res = self._run_cli(
            "--json", "endpoint",
            "--host", "api.example.com", "--port", "443",
            "--openssl-bin", str(mock_bin),
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["protocol"], "TLSv1.3")
        self.assertEqual(payload["cipher"], "TLS_AES_256_GCM_SHA384")
        self.assertEqual(payload["verify_return_code"], 0)
        self.assertEqual(payload["presented_chain_length"], 2)
        self.assertTrue(payload["leaf_certificate"]["hostname_match"]["matched"])

    def test_endpoint_deprecated_tls10_and_tls11_critical(self) -> None:
        for proto in ("TLSv1", "TLSv1.1", "SSLv3"):
            with self.subTest(proto=proto):
                mock_bin = self._make_mock_openssl(protocol=proto, cipher="ECDHE-RSA-AES128-GCM-SHA256")
                payload = self.mod.cmd_endpoint("api.example.com", openssl_bin=str(mock_bin))
                self.assertEqual(payload["status"], "CRITICAL")
                self.assertIn("DEPRECATED_TLS_PROTOCOL", {f["code"] for f in payload["findings"]})

    def test_endpoint_weak_cipher_rc4_and_null_critical(self) -> None:
        for cipher in ("RC4-SHA", "NULL-SHA256", "DES-CBC3-SHA", "EXP-RC4-MD5"):
            with self.subTest(cipher=cipher):
                mock_bin = self._make_mock_openssl(protocol="TLSv1.2", cipher=cipher)
                payload = self.mod.cmd_endpoint("api.example.com", openssl_bin=str(mock_bin))
                self.assertEqual(payload["status"], "CRITICAL")
                self.assertIn("WEAK_CIPHER_SUITE", {f["code"] for f in payload["findings"]})

    def test_endpoint_verify_return_code_nonzero_critical(self) -> None:
        mock_bin = self._make_mock_openssl(verify_code=21, verify_msg="unable to verify the first certificate")
        payload = self.mod.cmd_endpoint("api.example.com", openssl_bin=str(mock_bin))
        self.assertEqual(payload["status"], "CRITICAL")
        self.assertIn("ENDPOINT_VERIFY_FAILED", {f["code"] for f in payload["findings"]})

    def test_endpoint_missing_intermediate_single_cert_warns(self) -> None:
        mock_bin = self._make_mock_openssl(certs=[self.pki.leaf_cert.read_text(encoding="utf-8")])
        payload = self.mod.cmd_endpoint("api.example.com", openssl_bin=str(mock_bin))
        self.assertEqual(payload["status"], "WARN")
        self.assertIn("MISSING_INTERMEDIATE_CHAIN", {f["code"] for f in payload["findings"]})

    def test_endpoint_ipv6_bracketed_connect_and_explicit_sni(self) -> None:
        argv_log = self.tmp_path / "ep_argv.jsonl"
        mock_bin = self._make_mock_openssl(argv_log=argv_log)
        payload = self.mod.cmd_endpoint("2001:db8::1", port=8443, sni="api.example.com", openssl_bin=str(mock_bin))
        self.assertTrue(payload["ok"])
        entries = [json.loads(line) for line in argv_log.read_text(encoding="utf-8").splitlines()]
        s_client_call = [e for e in entries if e["argv"][0] == "s_client"][0]
        self.assertIn("[2001:db8::1]:8443", s_client_call["argv"])
        self.assertIn("-servername", s_client_call["argv"])
        self.assertIn("api.example.com", s_client_call["argv"])
        self.assertEqual(s_client_call["LC_ALL"], "C")

    def test_endpoint_handshake_failure_and_timeout_error_handling(self) -> None:
        fail_bin = self._make_mock_openssl(fail_rc=1, stderr_msg="connect:errno=111 Connection refused")
        payload = self.mod.cmd_endpoint("127.0.0.1", port=1, openssl_bin=str(fail_bin))
        self.assertEqual(payload["status"], "ERROR")
        self.assertIn("Connection refused", payload["error"])

        slow_bin = _write_fake_bin(self.tmp_path / "slow_openssl", "import time; time.sleep(5)")
        t_payload = self.mod.cmd_endpoint("127.0.0.1", port=443, openssl_bin=str(slow_bin), timeout=1)
        self.assertEqual(t_payload["status"], "ERROR")
        self.assertIn("timed out", t_payload["error"])

    def test_endpoint_hostname_mismatch_on_served_cert_critical(self) -> None:
        mock_bin = self._make_mock_openssl()
        payload = self.mod.cmd_endpoint("other.example.org", openssl_bin=str(mock_bin))
        self.assertEqual(payload["status"], "CRITICAL")
        self.assertIn("HOSTNAME_MISMATCH", {f["code"] for f in payload["findings"]})


# ===========================================================================
# Group 9: renewal-preflight, summary, CLI flags & wrapper script (8 tests)
# ===========================================================================
class TlsRenewalSummaryAndWrapperTests(_TlsTestBase):
    def test_renewal_preflight_detects_certbot_and_parses_safe_conf_metadata(self) -> None:
        fake_cb = _write_fake_bin(self.tmp_path / "fake_certbot", "print('certbot 2.11.0')")
        fake_acme = _write_fake_bin(self.tmp_path / "fake_acme", "print('https://github.com/acmesh-official/acme.sh\\nv3.0.7')")
        rdir = self.tmp_path / "renewal"
        rdir.mkdir()
        (rdir / "api.example.com.conf").write_text(
            f"[renewalparams]\nauthenticator = webroot\ninstaller = nginx\n"
            f"cert = {self.pki.leaf_cert}\nprivkey = {self.pki.leaf_key}\n",
            encoding="utf-8",
        )
        res = self._run_cli(
            "--json", "renewal-preflight",
            "--certbot-bin", str(fake_cb),
            "--acme-sh-bin", str(fake_acme),
            "--renewal-dir", str(rdir),
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["read_only"])
        self.assertTrue(payload["tools"]["certbot"]["installed"])
        self.assertTrue(payload["tools"]["acme_sh"]["installed"])
        self.assertEqual(payload["renewal_configs"][0]["authenticator"], "webroot")
        self.assertIn("sudo certbot renew --dry-run", payload["recommended_dry_run"])

    def test_renewal_preflight_flags_insecure_dns_credentials_and_privkey_perms(self) -> None:
        fake_cb = _write_fake_bin(self.tmp_path / "fake_cb2", "print('certbot 2.11.0')")
        rdir = self.tmp_path / "renewal_bad"
        rdir.mkdir()
        bad_cred = self.tmp_path / "dns.ini"
        bad_cred.write_text("dns_aliyun_access_key_secret = TOPSECRET_VAL\n", encoding="utf-8")
        bad_cred.chmod(0o644)
        bad_key = self.tmp_path / "bad_priv.pem"
        shutil.copyfile(self.pki.leaf_key, bad_key)
        bad_key.chmod(0o640)
        (rdir / "site.conf").write_text(
            f"authenticator = dns-aliyun\ndns_aliyun_credentials = {bad_cred}\nprivkey = {bad_key}\n",
            encoding="utf-8",
        )
        payload = self.mod.cmd_renewal_preflight(
            certbot_bin=str(fake_cb),
            acme_sh_bin=str(self.tmp_path / "no_acme"),
            renewal_dir=str(rdir),
        )
        self.assertEqual(payload["status"], "CRITICAL")
        self.assertNotIn("TOPSECRET_VAL", json.dumps(payload))
        codes = {f["code"] for f in payload["findings"]}
        self.assertIn("INSECURE_ACME_CREDENTIALS_PERMS", codes)
        self.assertIn("INSECURE_PRIVATE_KEY_PERMISSIONS", codes)

    def test_renewal_preflight_missing_acme_clients_warns_and_checks_cert_due(self) -> None:
        near_now = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=75)
        payload = self.mod.cmd_renewal_preflight(
            certbot_bin=str(self.tmp_path / "missing_certbot"),
            acme_sh_bin=str(self.tmp_path / "missing_acme"),
            renewal_dir=None,
            cert_path=str(self.pki.leaf_cert),
            warn_days=30,
            crit_days=7,
            now=near_now,
        )
        self.assertTrue(payload["renewal_due"])
        codes = {f["code"] for f in payload["findings"]}
        self.assertIn("NO_ACME_CLIENT_FOUND", codes)
        self.assertIn("CERT_EXPIRING_SOON", codes)

    def test_renewal_preflight_services_reload_checklist_and_invalid_service_rejected(self) -> None:
        fake_cb = _write_fake_bin(self.tmp_path / "fake_cb3", "print('certbot 2.11.0')")
        rdir = self.tmp_path / "r_svc"
        rdir.mkdir()
        payload = self.mod.cmd_renewal_preflight(
            certbot_bin=str(fake_cb),
            renewal_dir=str(rdir),
            services="nginx,haproxy,apache2",
        )
        checklist = "\n".join(payload["reload_checklist"])
        self.assertIn("nginx -t", checklist)
        self.assertIn("haproxy -c", checklist)
        self.assertIn("apachectl configtest", checklist)

        with self.assertRaises(self.mod.ValidationError):
            self.mod.cmd_renewal_preflight(services="nginx;rm -rf /")

    def test_summary_aggregates_cert_key_dir_and_human_json_outputs(self) -> None:
        scan_root = self.tmp_path / "sum_dir"
        scan_root.mkdir()
        shutil.copyfile(self.pki.leaf_cert, scan_root / "leaf.crt")

        r_json = self._run_cli(
            "--json", "summary",
            "--cert", str(self.pki.leaf_cert),
            "--key", str(self.pki.leaf_key),
            "--hostname", "api.example.com",
            "--dir", str(scan_root),
        )
        self.assertEqual(r_json.returncode, 0, r_json.stdout + r_json.stderr)
        payload = json.loads(r_json.stdout)
        self.assertTrue(payload["ok"])
        self.assertIn("cert_inspect", payload["sections"])
        self.assertIn("key_match", payload["sections"])
        self.assertIn("scan_dir", payload["sections"])

        r_human = self._run_cli(
            "summary",
            "--cert", str(self.pki.leaf_cert),
            "--key", str(self.pki.leaf_key),
        )
        self.assertEqual(r_human.returncode, 0, r_human.stdout + r_human.stderr)
        self.assertIn("[OK] tls-cert-admin summary", r_human.stdout)

    def test_summary_key_without_cert_rejected(self) -> None:
        res = self._run_cli("--json", "summary", "--key", str(self.pki.leaf_key))
        self.assertEqual(res.returncode, 2)
        self.assertIn("requires --cert", json.loads(res.stdout)["error"])

    def test_pre_and_post_subcommand_flags_and_lc_all_c_subprocess_env(self) -> None:
        parser = self.mod.build_parser()
        ns_pre = parser.parse_args(["--json", "--warn-days", "45", "--crit-days", "10", "--timeout", "15", "cert-inspect", "--cert", "a.pem"])
        self.assertTrue(ns_pre.json)
        self.assertEqual(ns_pre.warn_days, 45)
        self.assertEqual(ns_pre.crit_days, 10)
        self.assertEqual(ns_pre.timeout, 15)

        ns_post = parser.parse_args(["cert-inspect", "--cert", "a.pem", "--json", "--warn-days", "60", "--crit-days", "12"])
        self.assertTrue(ns_post.json)
        self.assertEqual(ns_post.warn_days, 60)
        self.assertEqual(ns_post.crit_days, 12)

        env_log = self.tmp_path / "env.json"
        probe_bin = _write_fake_bin(
            self.tmp_path / "probe_openssl",
            f"""
            import json, os, subprocess, sys
            with open({str(env_log)!r}, "w", encoding="utf-8") as fh:
                json.dump({{"LC_ALL": os.environ.get("LC_ALL"), "LANG": os.environ.get("LANG")}}, fh)
            proc = subprocess.run(["openssl", *sys.argv[1:]], stdin=sys.stdin.buffer, capture_output=True)
            sys.stdout.buffer.write(proc.stdout)
            sys.stderr.buffer.write(proc.stderr)
            sys.exit(proc.returncode)
            """,
        )
        res = self._run_cli(
            "--json", "cert-inspect", "--cert", str(self.pki.leaf_cert), "--openssl-bin", str(probe_bin),
            env_extra={"LC_ALL": "zh_CN.UTF-8", "LANG": "fr_FR.UTF-8"},
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        recorded = json.loads(env_log.read_text(encoding="utf-8"))
        self.assertEqual(recorded["LC_ALL"], "C")
        self.assertEqual(recorded["LANG"], "C")

    def test_shell_wrapper_symlink_cdpath_spaced_path_and_missing_python(self) -> None:
        spaced_dir = self.tmp_path / "dir with spaces"
        spaced_dir.mkdir()
        link = spaced_dir / "tls-link.sh"
        link.symlink_to(WRAPPER_SH)

        env = os.environ.copy()
        env["CDPATH"] = str(self.tmp_path)
        env["TLS_ADMIN_PYTHON"] = sys.executable
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        res = subprocess.run(
            [str(link), "--json", "cert-inspect", "--cert", str(self.pki.leaf_cert)],
            capture_output=True, text=True, env=env, timeout=20,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["ok"])

        env_bad = os.environ.copy()
        env_bad["TLS_ADMIN_PYTHON"] = "nonexistent_python_binary_xyz_999"
        res_bad = subprocess.run(
            [str(WRAPPER_SH), "summary"],
            capture_output=True, text=True, env=env_bad, timeout=15,
        )
        self.assertEqual(res_bad.returncode, 1)
        self.assertIn("python3 runtime not found", res_bad.stderr)


# ===========================================================================
# Group 10: Red-Team Hardening & Edge-Case Regression Tests (10 tests)
# ===========================================================================
class TlsRedTeamRegressionTests(_TlsTestBase):
    def test_redact_truncated_unclosed_pem_and_pgp_private_keys(self) -> None:
        unclosed_pem = (
            "openssl stderr: parse error near\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "Proc-Type: 4,ENCRYPTED\n"
            "MIIEpAIBAAKCAQEA_TRUNCATED_KEY_PAYLOAD_LINE_1\n"
            "MIIEpAIBAAKCAQEA_TRUNCATED_KEY_PAYLOAD_LINE_2"
        )
        redacted_pem = self.mod.redact_sensitive_text(unclosed_pem)
        self.assertNotIn("TRUNCATED_KEY_PAYLOAD_LINE_1", redacted_pem)
        self.assertNotIn("TRUNCATED_KEY_PAYLOAD_LINE_2", redacted_pem)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", redacted_pem)
        self.assertIn("[REDACTED_PRIVATE_KEY]", redacted_pem)
        self.assertIn("openssl stderr: parse error near", redacted_pem)

        unclosed_pgp = (
            "prefix\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
            "lQOYB_TRUNCATED_PGP_SECRET_PAYLOAD"
        )
        redacted_pgp = self.mod.redact_sensitive_text(unclosed_pgp)
        self.assertNotIn("TRUNCATED_PGP_SECRET_PAYLOAD", redacted_pgp)
        self.assertIn("[REDACTED_PRIVATE_KEY]", redacted_pgp)

    def test_redact_pem_straddling_max_redact_len_boundary(self) -> None:
        # Place a closed PEM private key whose secret body straddles MAX_REDACT_LEN (65536).
        pad = "A" * (self.mod.MAX_REDACT_LEN - 30)
        straddling_closed = (
            pad
            + "-----BEGIN PRIVATE KEY-----\n"
            + "STRADDLING_SECRET_BODY_XYZ987\n"
            + "-----END PRIVATE KEY-----\n"
            + "trailing_text"
        )
        redacted = self.mod.redact_sensitive_text(straddling_closed)
        self.assertNotIn("STRADDLING_SECRET_BODY_XYZ987", redacted)
        self.assertNotIn("BEGIN PRIVATE KEY", redacted)
        self.assertIn("[REDACTED_PRIVATE_KEY]", redacted)

        # Also test when the BEGIN header itself starts just before MAX_REDACT_LEN.
        pad_tight = "A" * (self.mod.MAX_REDACT_LEN - 10)
        straddling_unclosed = (
            pad_tight
            + "-----BEGIN EC PRIVATE KEY-----\n"
            + "UNCLOSED_STRADDLING_EC_SECRET_654"
        )
        redacted_u = self.mod.redact_sensitive_text(straddling_unclosed)
        self.assertNotIn("UNCLOSED_STRADDLING_EC_SECRET_654", redacted_u)
        self.assertNotIn("BEGIN EC PRIVATE KEY", redacted_u)
        self.assertIn("[REDACTED_", redacted_u)

    def test_read_file_bounded_and_stat_permissions_nofollow_reject_symlinks(self) -> None:
        real_file = self.tmp_path / "real.pem"
        shutil.copyfile(self.pki.leaf_cert, real_file)
        real_file.chmod(0o600)
        sym_file = self.tmp_path / "live_cert.pem"
        sym_file.symlink_to(real_file)

        # nofollow=True must reject symlinks atomically (O_NOFOLLOW / lstat).
        with self.assertRaises(self.mod.FileLimitError):
            self.mod._read_file_bounded(sym_file, nofollow=True)
        with self.assertRaises(self.mod.FileLimitError):
            self.mod._stat_permissions(sym_file, nofollow=True)

        # nofollow=False still supports explicit Certbot /etc/letsencrypt/live/* symlinks.
        raw = self.mod._read_file_bounded(sym_file, nofollow=False)
        self.assertIn(b"BEGIN CERTIFICATE", raw)
        perms = self.mod._stat_permissions(sym_file, nofollow=False)
        self.assertTrue(perms["is_symlink"])
        self.assertTrue(perms["owner_only"])
        # Explicit CLI --cert and --key symlink still works.
        sym_key = self.tmp_path / "live_key.pem"
        sym_key.symlink_to(self.pki.leaf_key)
        km = self.mod.cmd_key_match(str(sym_file), str(sym_key))
        self.assertTrue(km["ok"])
        self.assertTrue(km["match"])

    def test_renewal_preflight_symlinked_insecure_credentials_flagged_critical(self) -> None:
        fake_cb = _write_fake_bin(self.tmp_path / "fake_cb_sym", "print('certbot 2.11.0')")
        rdir = self.tmp_path / "renewal_sym"
        rdir.mkdir()
        target_cred = self.tmp_path / "real_cf.ini"
        target_cred.write_text("dns_cloudflare_api_token = SYMLINK_SECRET_TOKEN_777\n", encoding="utf-8")
        target_cred.chmod(0o644)
        link_cred = self.tmp_path / "linked_cf.ini"
        link_cred.symlink_to(target_cred)
        (rdir / "sym.conf").write_text(
            f"authenticator = dns-cloudflare\ndns_cloudflare_credentials = {link_cred}\n",
            encoding="utf-8",
        )
        payload = self.mod.cmd_renewal_preflight(
            certbot_bin=str(fake_cb),
            acme_sh_bin=str(self.tmp_path / "no_acme"),
            renewal_dir=str(rdir),
        )
        self.assertEqual(payload["status"], "CRITICAL")
        self.assertNotIn("SYMLINK_SECRET_TOKEN_777", json.dumps(payload))
        codes = {f["code"] for f in payload["findings"]}
        self.assertIn("SYMLINKED_ACME_CREDENTIALS_FILE", codes)
        self.assertIn("INSECURE_ACME_CREDENTIALS_PERMS", codes)

    def test_chain_verify_trailing_dot_hostname_and_libressl_verify_fallback(self) -> None:
        # 1. Real OpenSSL with trailing-dot FQDN must strip single dot for -verify_hostname.
        res_dot = self.mod.cmd_chain_verify(
            str(self.pki.fullchain),
            ca_file=str(self.pki.root_cert),
            hostname="api.example.com.",
        )
        self.assertTrue(res_dot["ok"], res_dot)
        self.assertTrue(res_dot["verified"])

        # 2. Simulated LibreSSL that rejects -verify_hostname with "usage: verify".
        libressl_mock = _write_fake_bin(
            self.tmp_path / "fake_libressl",
            """
            import subprocess, sys
            args = sys.argv[1:]
            if args and args[0] == "verify" and ("-verify_hostname" in args or "-verify_ip" in args):
                sys.stderr.write("verify: unknown option -verify_hostname\\nusage: verify [-CAfile file] ...\\n")
                sys.exit(1)
            proc = subprocess.run(["openssl", *args], stdin=sys.stdin.buffer, capture_output=True)
            sys.stdout.buffer.write(proc.stdout)
            sys.stderr.buffer.write(proc.stderr)
            sys.exit(proc.returncode)
            """,
        )
        ok_libre = self.mod.cmd_chain_verify(
            str(self.pki.fullchain),
            ca_file=str(self.pki.root_cert),
            hostname="api.example.com.",
            openssl_bin=str(libressl_mock),
        )
        self.assertTrue(ok_libre["ok"], ok_libre)
        self.assertTrue(ok_libre["verified"])

        # Mismatched hostname MUST still fail via Python RFC 6125 check even under LibreSSL fallback.
        bad_libre = self.mod.cmd_chain_verify(
            str(self.pki.fullchain),
            ca_file=str(self.pki.root_cert),
            hostname="wrong.example.com.",
            openssl_bin=str(libressl_mock),
        )
        self.assertFalse(bad_libre["ok"])
        self.assertEqual(bad_libre["status"], "CRITICAL")
        self.assertIn("HOSTNAME_MISMATCH", {f["code"] for f in bad_libre["findings"]})

    def test_parse_openssl_date_locale_independent_all_months(self) -> None:
        months = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
        for idx, mon in enumerate(months, start=1):
            parsed = self.mod._parse_openssl_date(f"{mon}  6 08:58:02 2026 GMT")
            self.assertIsNotNone(parsed)
            assert parsed is not None
            self.assertEqual((parsed.year, parsed.month, parsed.day), (2026, idx, 6))
            self.assertEqual(parsed.tzinfo, dt.timezone.utc)

        iso = self.mod._parse_openssl_date("2026-12-06T08:58:02Z")
        self.assertEqual(iso, dt.datetime(2026, 12, 6, 8, 58, 2, tzinfo=dt.timezone.utc))
        self.assertIsNone(self.mod._parse_openssl_date("NotAMonth 99 00:00:00 2026 GMT"))

    def test_endpoint_missing_verify_code_warns_and_checks_presented_intermediates(self) -> None:
        # Mock s_client output with NO "Verify return code:" line and leaf + intermediate chain.
        certs_text = (
            self.pki.leaf_cert.read_text(encoding="utf-8")
            + "\n"
            + self.pki.inter_cert.read_text(encoding="utf-8")
        )
        s_client_out = (
            "CONNECTED(00000003)\n"
            f"{certs_text}\n"
            "---\n"
            "SSL-Session:\n"
            "    Protocol  : TLSv1.3\n"
            "    Cipher    : TLS_AES_256_GCM_SHA384\n"
            "---\n"
        )
        mock_bin = _write_fake_bin(
            self.tmp_path / "mock_ep_noverify",
            f"""
            import subprocess, sys
            if len(sys.argv) > 1 and sys.argv[1] == "s_client":
                sys.stdout.write({s_client_out!r})
                sys.exit(0)
            proc = subprocess.run(["openssl", *sys.argv[1:]], stdin=sys.stdin.buffer, capture_output=True)
            sys.stdout.buffer.write(proc.stdout)
            sys.stderr.buffer.write(proc.stderr)
            sys.exit(proc.returncode)
            """,
        )
        # 1. Missing verify return code emits WARN ENDPOINT_VERIFY_CODE_MISSING.
        p1 = self.mod.cmd_endpoint("api.example.com", openssl_bin=str(mock_bin))
        self.assertEqual(p1["status"], "WARN")
        self.assertIn("ENDPOINT_VERIFY_CODE_MISSING", {f["code"] for f in p1["findings"]})
        self.assertEqual(len(p1["presented_intermediates"]), 1)

        # 2. Future clock past intermediate expiry flags presented intermediate as expired.
        future_now = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=200)
        p2 = self.mod.cmd_endpoint("api.example.com", openssl_bin=str(mock_bin), now=future_now)
        self.assertEqual(p2["status"], "CRITICAL")
        self.assertTrue(p2["presented_intermediates"][0]["expired"])
        expired_msgs = [f["message"] for f in p2["findings"] if f["code"] == "CERT_EXPIRED"]
        self.assertTrue(any("chain[1]" in m for m in expired_msgs))

    def test_hostname_match_strips_at_most_one_trailing_dot_and_aki_dirname_self_signed(self) -> None:
        sans = {"dns": ["api.example.com"], "ip": [], "uri": [], "email": []}
        self.assertTrue(self.mod.match_hostname_against_sans("api.example.com.", sans)["matched"])
        self.assertFalse(self.mod.match_hostname_against_sans("api.example.com..", sans)["matched"])

        # Synthetic OpenSSL x509 output where AKI contains DirName (no hex keyid).
        sample_x509 = textwrap.dedent(
            """\
            Certificate:
                Data:
                    Signature Algorithm: sha256WithRSAEncryption
                    Issuer: CN=self.example.com
                    Validity
                        Not Before: Jan  1 00:00:00 2026 GMT
                        Not After : Jan  1 00:00:00 2027 GMT
                    Subject: CN=self.example.com
                    Subject Public Key Info:
                        Public Key Algorithm: rsaEncryption
                            Public-Key: (2048 bit)
                    X509v3 extensions:
                        X509v3 Subject Key Identifier:
                            AA:BB:CC:DD:EE:FF
                        X509v3 Authority Key Identifier:
                            DirName:/CN=self.example.com
                            serial:01:02:03
            subject=CN=self.example.com
            issuer=CN=self.example.com
            notBefore=Jan  1 00:00:00 2026 GMT
            notAfter=Jan  1 00:00:00 2027 GMT
            """
        )
        parsed = self.mod._parse_x509_output(sample_x509)
        self.assertTrue(parsed["self_signed"])

    def test_shell_wrapper_guards_circular_symlink_loop(self) -> None:
        # Exercise the wrapper's explicit 40-hop guard by placing a fake readlink in PATH
        # that echoes the link back to itself (simulating a circular symlink after exec).
        bin_dir = self.tmp_path / "loop_bin"
        bin_dir.mkdir()
        link = self.tmp_path / "loop_link.sh"
        link.symlink_to(WRAPPER_SH)
        fake_readlink = bin_dir / "readlink"
        fake_readlink.write_text(f"#!/bin/sh\nprintf '%s\\n' '{link}'\n", encoding="utf-8")
        fake_readlink.chmod(0o755)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        res = subprocess.run(
            [str(link), "summary"],
            capture_output=True, text=True, env=env, timeout=15,
        )
        self.assertEqual(res.returncode, 1)
        self.assertIn("too many levels of symbolic links", res.stderr)

    def test_skill_md_has_no_unmerged_skill_cross_references(self) -> None:
        text = SKILL_MD.read_text(encoding="utf-8")
        self.assertNotIn("nginx-admin", text)
        self.assertNotIn("systemd-admin", text)


if __name__ == "__main__":
    unittest.main()
