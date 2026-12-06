"""Offline regression tests for the devops/k8s-admin operational skill and helpers."""

from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

# Prevent writing __pycache__/*.pyc into src/os-skills/devops/k8s-admin/scripts/
# because packaging tests walk the filesystem against tracked files.
sys.dont_write_bytecode = True

try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / "devops" / "k8s-admin"
SKILL_MD = SKILL_DIR / "SKILL.md"
REF_QUICKREF = SKILL_DIR / "references" / "diagnostics-quickref.md"
REF_CHECKLIST = SKILL_DIR / "references" / "rollout-safety-checklist.md"
WRAPPER_SH = SKILL_DIR / "scripts" / "k8s-inspect.sh"
DIAGNOSE_PY = SKILL_DIR / "scripts" / "k8s_diagnose.py"

sys.path.insert(0, str(DIAGNOSE_PY.parent))
import k8s_diagnose  # noqa: E402
sys.path.pop(0)


def _make_executable(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)
    return path


def _healthy_container(name: str = "app", image: str = "registry.example.com/app:1.2.3") -> Dict[str, Any]:
    return {
        "name": name,
        "image": image,
        "readinessProbe": {"httpGet": {"path": "/readyz", "port": 8080}},
        "livenessProbe": {"httpGet": {"path": "/healthz", "port": 8080}},
        "resources": {
            "requests": {"cpu": "100m", "memory": "128Mi"},
            "limits": {"cpu": "500m", "memory": "512Mi"},
        },
    }


def _healthy_node(name: str = "node-1") -> Dict[str, Any]:
    return {
        "metadata": {"name": name},
        "spec": {"unschedulable": False},
        "status": {
            "conditions": [
                {"type": "Ready", "status": "True", "reason": "KubeletReady"},
                {"type": "MemoryPressure", "status": "False"},
                {"type": "DiskPressure", "status": "False"},
                {"type": "PIDPressure", "status": "False"},
            ],
            "nodeInfo": {"kubeletVersion": "v1.31.2", "osImage": "Alibaba Cloud Linux 4"},
            "allocatable": {"cpu": "4", "memory": "16Gi", "pods": "110"},
        },
    }


def _healthy_pod(name: str = "api-1", ns: str = "prod") -> Dict[str, Any]:
    return {
        "metadata": {"name": name, "namespace": ns},
        "spec": {"nodeName": "node-1", "containers": [_healthy_container()]},
        "status": {
            "phase": "Running",
            "containerStatuses": [
                {
                    "name": "app",
                    "ready": True,
                    "restartCount": 0,
                    "state": {"running": {"startedAt": "2026-12-06T00:00:00Z"}},
                }
            ],
        },
    }


def _healthy_deployment(name: str = "api", ns: str = "prod", replicas: int = 2) -> Dict[str, Any]:
    return {
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": ns},
        "spec": {
            "replicas": replicas,
            "strategy": {"type": "RollingUpdate"},
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {"containers": [_healthy_container()]},
            },
        },
        "status": {
            "replicas": replicas,
            "readyReplicas": replicas,
            "unavailableReplicas": 0,
            "conditions": [
                {"type": "Available", "status": "True"},
                {"type": "Progressing", "status": "True", "reason": "NewReplicaSetAvailable"},
            ],
        },
    }


def _healthy_pdb(name: str = "api-pdb", ns: str = "prod", app_label: str = "api", allowed: int = 1) -> Dict[str, Any]:
    return {
        "metadata": {"name": name, "namespace": ns},
        "spec": {"selector": {"matchLabels": {"app": app_label}}},
        "status": {
            "disruptionsAllowed": allowed,
            "currentHealthy": 2,
            "desiredHealthy": 1,
        },
    }


class _BaseK8sTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def _clean_env(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        env = dict(os.environ)
        env.pop("KUBECONFIG", None)
        if extra:
            env.update(extra)
        return env

    def _run_py(
        self, *args: str, env: Optional[Dict[str, str]] = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(DIAGNOSE_PY), *args],
            capture_output=True,
            text=True,
            env=self._clean_env(env),
            check=False,
        )

    def _run_sh(
        self,
        *args: str,
        wrapper: Path = WRAPPER_SH,
        env: Optional[Dict[str, str]] = None,
        cwd: Optional[Path] = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(wrapper), *args],
            capture_output=True,
            text=True,
            env=self._clean_env(env),
            cwd=str(cwd) if cwd else None,
            check=False,
        )

    def _create_mock_kubectl(
        self,
        *,
        context_stdout: str = "prod-cluster\n",
        context_rc: int = 0,
        context_stderr: str = "",
        version_payload: Optional[Dict[str, Any]] = None,
        version_rc: int = 0,
        version_stderr: str = "",
        version_raw: Optional[str] = None,
        resources: Optional[Dict[str, Any]] = None,
        resource_errors: Optional[Dict[str, tuple[int, str]]] = None,
        logs_stdout: str = "2026-12-06T00:00:00Z INFO server ready\n",
        logs_rc: int = 0,
        logs_stderr: str = "",
        sleep_sec: float = 0.0,
        log_file: Optional[Path] = None,
        env_dump_file: Optional[Path] = None,
        name: str = "mock-kubectl",
    ) -> Path:
        if version_payload is None:
            version_payload = {
                "clientVersion": {"gitVersion": "v1.31.2"},
                "serverVersion": {"gitVersion": "v1.31.1"},
            }
        default_resources: Dict[str, Any] = {
            "nodes": {"items": [_healthy_node()]},
            "pods": {"items": [_healthy_pod()]},
            "events": {"items": []},
            "deployments,statefulsets,daemonsets": {"items": [_healthy_deployment()]},
            "deployments": {"items": [_healthy_deployment()]},
            "deployment": _healthy_deployment(),
            "poddisruptionbudgets": {"items": [_healthy_pdb()]},
            "persistentvolumeclaims": {
                "items": [
                    {
                        "metadata": {"name": "data-pvc", "namespace": "prod"},
                        "spec": {"storageClassName": "gp3", "volumeName": "pv-1"},
                        "status": {"phase": "Bound", "capacity": {"storage": "20Gi"}},
                    }
                ]
            },
            "persistentvolumes": {
                "items": [
                    {
                        "metadata": {"name": "pv-1"},
                        "spec": {
                            "storageClassName": "gp3",
                            "persistentVolumeReclaimPolicy": "Retain",
                            "capacity": {"storage": "20Gi"},
                        },
                        "status": {"phase": "Bound"},
                    }
                ]
            },
        }
        if resources:
            default_resources.update(resources)
        res_errors = resource_errors or {}
        invocations = log_file or (self.tmp / f"{name}_invocations.log")
        script = f"""#!{sys.executable}
import json, os, sys, time

args = sys.argv[1:]
with open({str(invocations)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

env_dump = {str(env_dump_file) if env_dump_file else None!r}
if env_dump:
    with open(env_dump, "w", encoding="utf-8") as efh:
        json.dump({{"LC_ALL": os.environ.get("LC_ALL"), "NO_COLOR": os.environ.get("NO_COLOR")}}, efh)

if {sleep_sec!r} > 0:
    time.sleep({sleep_sec!r})

# Strip global --kubeconfig= / --context= / --request-timeout= flags to inspect verb
clean = [a for a in args if not a.startswith(("--kubeconfig=", "--context=", "--request-timeout="))]
if len(clean) >= 2 and clean[0] == "config" and clean[1] == "current-context":
    sys.stdout.write({context_stdout!r})
    sys.stderr.write({context_stderr!r})
    sys.exit({context_rc})

if clean and clean[0] == "version":
    if {version_rc!r} != 0:
        sys.stderr.write({version_stderr!r})
        sys.exit({version_rc})
    raw = {version_raw!r}
    if raw is not None:
        sys.stdout.write(raw)
    else:
        sys.stdout.write(json.dumps({version_payload!r}))
    sys.exit(0)

if clean and clean[0] == "logs":
    sys.stdout.write({logs_stdout!r})
    sys.stderr.write({logs_stderr!r})
    sys.exit({logs_rc})

if len(clean) >= 2 and clean[0] == "get":
    kind = clean[1]
    err_map = {res_errors!r}
    if kind in err_map:
        rc, msg = err_map[kind]
        sys.stderr.write(msg)
        sys.exit(rc)
    res_map = {default_resources!r}
    if kind in res_map:
        sys.stdout.write(json.dumps(res_map[kind]))
        sys.exit(0)
    sys.stderr.write(f"Error from server (NotFound): {{kind}} not found\\n")
    sys.exit(1)

sys.stderr.write("unexpected args: " + repr(args) + "\\n")
sys.exit(2)
"""
        return _make_executable(self.tmp / name, script)


class TestSkillLayoutAndManifests(_BaseK8sTest):
    def test_required_files_exist(self) -> None:
        for path in (SKILL_MD, REF_QUICKREF, REF_CHECKLIST, WRAPPER_SH, DIAGNOSE_PY):
            self.assertTrue(path.is_file(), f"missing required file: {path}")

    def test_skill_md_frontmatter_schema(self) -> None:
        text = SKILL_MD.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("---\n"))
        parts = text.split("---\n", 2)
        self.assertEqual(len(parts), 3)
        frontmatter = parts[1]
        for expected in (
            "name: k8s-admin",
            "version: 0.1.0",
            "layer: application",
            "lifecycle: production",
            "category: devtools",
            "license: Apache-2.0",
            "claude-code",
            "gemini-cli",
            "openai-codex",
        ):
            self.assertIn(expected, frontmatter)

    def test_skill_md_safety_and_redaction_sections(self) -> None:
        text = SKILL_MD.read_text(encoding="utf-8")
        for keyword in (
            "CrashLoopBackOff",
            "ImagePullBackOff",
            "OOMKilled",
            "Pending",
            "kubectl delete",
            "kubectl drain",
            "kubectl cordon",
            "kubectl exec",
            "kubectl apply",
            "--dry-run=server",
            "PodDisruptionBudget",
            "client-key-data",
            "CoreDNS",
            "references/diagnostics-quickref.md",
            "references/rollout-safety-checklist.md",
        ):
            self.assertIn(keyword, text)

    def test_reference_docs_present_and_nonempty(self) -> None:
        q = REF_QUICKREF.read_text(encoding="utf-8")
        c = REF_CHECKLIST.read_text(encoding="utf-8")
        self.assertIn("scripts/k8s-inspect.sh", q)
        self.assertIn("rollout-preflight", q)
        self.assertIn("kubectl diff", c)
        self.assertIn("kubectl rollout undo", c)

    def test_script_permissions_executable_not_world_writable(self) -> None:
        for script in (WRAPPER_SH, DIAGNOSE_PY):
            mode = stat.S_IMODE(script.stat().st_mode)
            self.assertNotEqual(mode & stat.S_IXUSR, 0, f"{script} must be owner-executable")
            self.assertEqual(mode & 0o002, 0, f"{script} must not be world-writable")

    def test_wrapper_bash_syntax_clean(self) -> None:
        res = subprocess.run(
            ["bash", "-n", str(WRAPPER_SH)], capture_output=True, text=True, check=False
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_component_toml_registers_openclaw_and_hermes(self) -> None:
        raw_toml = (ROOT / "component.toml").read_text(encoding="utf-8")
        self.assertEqual(raw_toml.count('name = "k8s-admin"'), 2)
        self.assertEqual(raw_toml.count('source = "{datadir}/skills/k8s-admin/"'), 2)
        if tomllib is not None:
            manifest = tomllib.loads(raw_toml)
            frameworks = {
                a["framework"]
                for a in manifest["adapters"]
                if isinstance(a, dict) and "framework" in a
            }
            self.assertEqual(frameworks, {"openclaw", "hermes"})

    def test_readme_and_readme_zh_entries_alphabetized(self) -> None:
        for readme in (ROOT / "README.md", ROOT / "README_zh.md"):
            content = readme.read_text(encoding="utf-8")
            self.assertIn("- **k8s-admin** —", content)
            idx_docker = content.index("- **docker-admin**")
            idx_k8s = content.index("- **k8s-admin**")
            idx_kernel = content.index("- **kernel-dev**")
            self.assertLess(idx_docker, idx_k8s)
            self.assertLess(idx_k8s, idx_kernel)

    def test_released_skills_catalog_untouched(self) -> None:
        catalog = (ROOT / "packaging" / "released-skills.txt").read_text(encoding="utf-8")
        self.assertNotIn("k8s-admin", catalog)

    def test_no_shell_true_or_secret_dump_in_diagnose_source(self) -> None:
        src = DIAGNOSE_PY.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(DIAGNOSE_PY))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                        self.assertIsNot(kw.value.value, True, "shell=True is strictly forbidden")
        self.assertNotIn('"secrets"', src)
        self.assertNotIn("'secrets'", src)
        self.assertNotIn("config view --raw", src)


class TestWrapperScript(_BaseK8sTest):
    def test_wrapper_help_output(self) -> None:
        res = self._run_sh("--help")
        self.assertEqual(res.returncode, 0, res.stderr)
        for sub in (
            "cluster",
            "nodes",
            "pods",
            "events",
            "workloads",
            "storage",
            "logs",
            "rollout-preflight",
            "summary",
        ):
            self.assertIn(sub, res.stdout)

    def test_wrapper_via_symlink_and_cdpath(self) -> None:
        link = self.tmp / "k8s-inspect-link"
        link.symlink_to(WRAPPER_SH)
        res = self._run_sh(
            "--help",
            wrapper=link,
            env={"CDPATH": ".:/tmp", "K8S_ADMIN_PYTHON": sys.executable},
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("rollout-preflight", res.stdout)

    def test_wrapper_missing_python_reports_clean_error(self) -> None:
        res = self._run_sh("--help", env={"K8S_ADMIN_PYTHON": "nonexistent-python-xyz-999"})
        self.assertEqual(res.returncode, 1)
        self.assertIn("python3 runtime not found", res.stderr)

    def test_wrapper_respects_k8s_admin_python_override(self) -> None:
        mock_k = self._create_mock_kubectl()
        res = self._run_sh(
            "cluster",
            "--kubectl-bin",
            str(mock_k),
            "--json",
            env={"K8S_ADMIN_PYTHON": sys.executable},
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(json.loads(res.stdout)["ok"])

    def test_wrapper_passes_args_without_word_splitting(self) -> None:
        res = self._run_sh(
            "pods",
            "--namespace",
            "bad namespace;id",
            env={"K8S_ADMIN_PYTHON": sys.executable},
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("invalid --namespace", res.stderr)

    def test_wrapper_does_not_create_pycache(self) -> None:
        pycache = DIAGNOSE_PY.parent / "__pycache__"
        self.assertFalse(pycache.exists(), "__pycache__ must not exist in skill scripts dir")
        res = self._run_sh("--help", env={"K8S_ADMIN_PYTHON": sys.executable})
        self.assertEqual(res.returncode, 0)
        self.assertFalse(pycache.exists(), "wrapper -B must prevent __pycache__ creation")


class TestInputValidationAndInjectionGuards(_BaseK8sTest):
    def test_reject_namespace_option_injection(self) -> None:
        for bad in ("-A", "--all-namespaces", "-n", "--kubeconfig=/etc/passwd"):
            res = self._run_py("pods", f"--namespace={bad}")
            self.assertEqual(res.returncode, 2, f"expected usage error for {bad!r}")
            self.assertIn("option injection", res.stderr)

    def test_reject_namespace_invalid_rfc1123(self) -> None:
        for bad in ("Prod", "bad_ns", "ns;id", "ns/sub", "a" * 64, "ns-", " bad"):
            res = self._run_py("pods", f"--namespace={bad}")
            self.assertEqual(res.returncode, 2, f"expected rejection for {bad!r}")

    def test_reject_pod_option_injection_and_traversal(self) -> None:
        for bad in ("-f", "--follow", "../secret", "pod;whoami", "PodUpper", "pod\x00x"):
            with self.assertRaises(k8s_diagnose.ValidationError):
                k8s_diagnose.validate_resource_name(bad, "--pod")

    def test_reject_container_option_injection_and_control_chars(self) -> None:
        for bad in ("-c", "--all-containers", "app\nnewline", "app|cat", "App"):
            with self.assertRaises(k8s_diagnose.ValidationError):
                k8s_diagnose.validate_dns_label(bad, "--container")

    def test_reject_context_option_injection_and_shell_metachars(self) -> None:
        for bad in ("--server=http://evil", "-x", "ctx;id", "ctx$(id)", "ctx..bad", "ctx space"):
            res = self._run_py("cluster", f"--context={bad}")
            self.assertEqual(res.returncode, 2, f"expected rejection for context {bad!r}")

    def test_accept_valid_cloud_context_names(self) -> None:
        for good in (
            "prod-cluster",
            "arn:aws:eks:us-east-1:123456789012:cluster/prod",
            "gke_my-proj_us-central1_cluster-1",
            "kubernetes-admin@kubernetes",
        ):
            self.assertEqual(k8s_diagnose.validate_context_name(good), good)

    def test_reject_deployment_option_injection(self) -> None:
        res = self._run_py("rollout-preflight", "--deployment=--all-namespaces")
        self.assertEqual(res.returncode, 2)
        self.assertIn("option injection", res.stderr)

    def test_reject_selector_option_injection_and_metachars(self) -> None:
        for bad in ("-A", "--output=yaml", "app=web;rm -rf /", "app=$(id)", "app=`id`", "a..b"):
            res = self._run_py("pods", f"--selector={bad}")
            self.assertEqual(res.returncode, 2, f"expected rejection for selector {bad!r}")

    def test_accept_valid_label_selectors(self) -> None:
        for good in ("app=api", "k8s-app=kube-dns", "app=web,tier!=canary", "env in (prod,staging)"):
            self.assertEqual(k8s_diagnose.validate_label_selector(good), good)

    def test_reject_invalid_since_duration(self) -> None:
        for bad in ("-5m", "0m", "30d", "10m;id", "forever"):
            res = self._run_py("logs", "--pod", "api-1", f"--since={bad}")
            self.assertEqual(res.returncode, 2, f"expected rejection for --since={bad!r}")

    def test_reject_tail_out_of_bounds(self) -> None:
        for bad in ("0", "-10", "5001"):
            res = self._run_py("logs", "--pod", "api-1", f"--tail={bad}")
            self.assertEqual(res.returncode, 2)

    def test_reject_timeout_out_of_bounds(self) -> None:
        for bad in ("0", "-1", "121"):
            res = self._run_py("cluster", f"--timeout={bad}")
            self.assertEqual(res.returncode, 2)

    def test_reject_event_limit_and_restart_threshold_bounds(self) -> None:
        self.assertEqual(self._run_py("events", "--limit=0").returncode, 2)
        self.assertEqual(self._run_py("events", "--limit=501").returncode, 2)
        self.assertEqual(self._run_py("pods", "--restart-threshold=0").returncode, 2)
        self.assertEqual(self._run_py("pods", "--restart-threshold=10001").returncode, 2)

    def test_reject_kubectl_bin_option_injection_and_traversal(self) -> None:
        self.assertEqual(self._run_py("cluster", "--kubectl-bin=-v").returncode, 2)
        self.assertEqual(self._run_py("cluster", "--kubectl-bin=../kubectl").returncode, 2)
        self.assertEqual(self._run_py("cluster", "--kubectl-bin=kubectl;id").returncode, 2)

    def test_reject_namespace_and_all_namespaces_mutual_exclusion(self) -> None:
        res = self._run_py("pods", "--namespace", "prod", "--all-namespaces")
        self.assertEqual(res.returncode, 2)

    def test_reject_deployment_with_all_namespaces_in_preflight(self) -> None:
        res = self._run_py("rollout-preflight", "--deployment", "api", "--all-namespaces")
        self.assertEqual(res.returncode, 2)
        self.assertIn("cannot be combined", res.stderr)


class TestKubeconfigSecurityChecks(_BaseK8sTest):
    def test_reject_symlinked_kubeconfig_never_reads_contents(self) -> None:
        real = self.tmp / "real_kc"
        real.write_text("client-key-data: SUPER_SECRET_KEY_VALUE\n", encoding="utf-8")
        real.chmod(0o600)
        link = self.tmp / "sym_kc"
        link.symlink_to(real)
        inv = self.tmp / "inv.log"
        mock_k = self._create_mock_kubectl(log_file=inv)

        res = self._run_py("cluster", "--kubectl-bin", str(mock_k), "--kubeconfig", str(link), "--json")
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["findings"][0]["code"], "KUBECONFIG_UNSAFE")
        self.assertIn("symlink", data["findings"][0]["message"])
        self.assertNotIn("SUPER_SECRET_KEY_VALUE", res.stdout + res.stderr)
        self.assertFalse(inv.exists(), "kubectl must NOT be called with unsafe symlinked kubeconfig")

    def test_reject_world_writable_kubeconfig_never_reads_contents(self) -> None:
        kc = self.tmp / "world_kc"
        kc.write_text("token: WORLD_WRITABLE_SECRET_TOKEN\n", encoding="utf-8")
        kc.chmod(0o666)
        inv = self.tmp / "inv_ww.log"
        mock_k = self._create_mock_kubectl(log_file=inv)

        res = self._run_py("cluster", "--kubectl-bin", str(mock_k), "--kubeconfig", str(kc), "--json")
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertEqual(data["findings"][0]["code"], "KUBECONFIG_UNSAFE")
        self.assertIn("world-writable", data["findings"][0]["message"])
        self.assertNotIn("WORLD_WRITABLE_SECRET_TOKEN", res.stdout + res.stderr)
        self.assertFalse(inv.exists())

    def test_reject_directory_as_kubeconfig(self) -> None:
        kc_dir = self.tmp / "kc_dir"
        kc_dir.mkdir()
        res = self._run_py("cluster", "--kubeconfig", str(kc_dir), "--json")
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertEqual(data["findings"][0]["code"], "KUBECONFIG_UNSAFE")
        self.assertIn("non-regular", data["findings"][0]["message"])

    def test_reject_missing_kubeconfig(self) -> None:
        res = self._run_py("cluster", "--kubeconfig", str(self.tmp / "does_not_exist"), "--json")
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertEqual(data["findings"][0]["code"], "KUBECONFIG_UNSAFE")

    def test_reject_kubeconfig_path_traversal_and_leading_dash(self) -> None:
        self.assertEqual(self._run_py("cluster", "--kubeconfig=../kubeconfig").returncode, 2)
        self.assertEqual(self._run_py("cluster", "--kubeconfig=-/tmp/kc").returncode, 2)

    def test_warn_on_permissive_0644_kubeconfig_without_leaking_contents(self) -> None:
        kc = self.tmp / "perm_kc"
        kc.write_text("client-key-data: PERM_SECRET_SHOULD_NOT_LEAK\n", encoding="utf-8")
        kc.chmod(0o644)
        mock_k = self._create_mock_kubectl()

        res = self._run_py("cluster", "--kubectl-bin", str(mock_k), "--kubeconfig", str(kc), "--json")
        self.assertEqual(res.returncode, 3, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["status"], "warn")
        self.assertEqual(data["findings"][0]["code"], "KUBECONFIG_PERMISSIVE")
        self.assertNotIn("PERM_SECRET_SHOULD_NOT_LEAK", res.stdout + res.stderr)

    def test_accept_0600_regular_kubeconfig(self) -> None:
        kc = self.tmp / "good_kc"
        kc.write_text("apiVersion: v1\nkind: Config\n", encoding="utf-8")
        kc.chmod(0o600)
        inv = self.tmp / "inv_good.log"
        mock_k = self._create_mock_kubectl(log_file=inv)

        res = self._run_py("cluster", "--kubectl-bin", str(mock_k), "--kubeconfig", str(kc), "--json")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn(f"--kubeconfig={kc}", inv.read_text(encoding="utf-8"))

    def test_env_kubeconfig_symlink_fails_closed(self) -> None:
        real = self.tmp / "real_env_kc"
        real.write_text("token: ENV_SYM_SECRET\n", encoding="utf-8")
        real.chmod(0o600)
        link = self.tmp / "env_sym_kc"
        link.symlink_to(real)
        mock_k = self._create_mock_kubectl()

        res = self._run_py(
            "cluster",
            "--kubectl-bin",
            str(mock_k),
            "--json",
            env={"KUBECONFIG": str(link)},
        )
        self.assertEqual(res.returncode, 1)
        self.assertEqual(json.loads(res.stdout)["findings"][0]["code"], "KUBECONFIG_UNSAFE")
        self.assertNotIn("ENV_SYM_SECRET", res.stdout + res.stderr)


class TestSecretRedactionEngine(_BaseK8sTest):
    def test_redact_bearer_and_basic_auth_headers_quoted_and_unquoted(self) -> None:
        sample = (
            'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9_RAW_TOK '
            'Proxy-Authorization: Basic "dXNlcjpwYXNzMTIz" '
            "Bearer 'single-quoted-bearer' Bearer tok99 Basic QWxhZGRpbjpvcGVu"
        )
        out = k8s_diagnose.redact_text(sample)
        for secret in ("RAW_TOK", "dXNlcjpwYXNzMTIz", "single-quoted-bearer", "tok99", "QWxhZGRpbjpvcGVu"):
            self.assertNotIn(secret, out)

    def test_redact_cookie_and_set_cookie_including_quoted_semicolons(self) -> None:
        lines = [
            'Cookie: session="fixture-secret"',
            "Cookie: a=1; b=\"sec-b\"; c='single-sec'",
            'Set-Cookie: sid="set-cookie-val"; Path=/; HttpOnly; Secure',
            'Cookie: raw=1; tok="nested;semi;secret"',
        ]
        joined = "\n".join(k8s_diagnose.redact_text(x) for x in lines)
        for secret in ("fixture-secret", "sec-b", "single-sec", "set-cookie-val", "nested;semi;secret"):
            self.assertNotIn(secret, joined)
        self.assertIn("Path=/", joined)
        self.assertIn("HttpOnly", joined)

    def test_redact_url_embedded_credentials_across_schemes(self) -> None:
        sample = (
            "postgres://admin:SuperPgPass99@db.internal:5432/app "
            "redis://default:RedisSecret42@cache:6379/0 "
            "https://bot:HttpsPass77@registry.internal/v2/"
        )
        out = k8s_diagnose.redact_text(sample)
        for secret in ("SuperPgPass99", "RedisSecret42", "HttpsPass77"):
            self.assertNotIn(secret, out)
        self.assertIn("postgres://admin:[REDACTED]@db.internal:5432/app", out)
        self.assertIn("https://bot:[REDACTED]@registry.internal/v2/", out)

    def test_redact_pem_private_key_blocks(self) -> None:
        sample = (
            "prefix\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEpAIBAAKCAQEASECRETKEYBODY12345\n"
            "-----END RSA PRIVATE KEY-----\n"
            "suffix"
        )
        out = k8s_diagnose.redact_text(sample)
        self.assertNotIn("SECRETKEYBODY12345", out)
        self.assertIn("[REDACTED_PRIVATE_KEY]", out)

    def test_redact_kubeconfig_client_key_data_and_tokens(self) -> None:
        sample = (
            "client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVk=\n"
            "client-certificate-data: CERTDATA_XYZ\n"
            "id-token: IDTOK_999\n"
            "refresh-token: REFTOK_888\n"
        )
        out = k8s_diagnose.redact_text(sample)
        for secret in ("LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVk=", "CERTDATA_XYZ", "IDTOK_999", "REFTOK_888"):
            self.assertNotIn(secret, out)

    def test_redact_jwt_tokens(self) -> None:
        jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        out = k8s_diagnose.redact_text(f"saw jwt={jwt} in header")
        self.assertNotIn("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", out)
        self.assertIn("[REDACTED_JWT]", out)

    def test_redact_generic_kv_secrets_and_query_params(self) -> None:
        sample = (
            'db_err password="MyQuotedPassword!" api_key=AKIA_SECRET_KEY '
            "GET /cb?code=OAUTH_CODE_123&access_token=AT_999&page=2 HTTP/1.1"
        )
        out = k8s_diagnose.redact_text(sample)
        for secret in ("MyQuotedPassword!", "AKIA_SECRET_KEY", "OAUTH_CODE_123", "AT_999"):
            self.assertNotIn(secret, out)
        self.assertIn("page=2", out)

    def test_redaction_linear_time_on_adversarial_input(self) -> None:
        adv = (
            "Cookie: " + ("a=1; " * 4000) + 'tok="secret"\n'
            + ("Bearer " * 4000) + "\n"
            + ("password=" * 4000) + "\n"
        )
        t0 = time.monotonic()
        out = k8s_diagnose.redact_text(adv)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.25, f"redaction too slow: {elapsed:.4f}s")
        self.assertNotIn('"secret"', out)

    def test_pod_plaintext_secret_env_never_leaks_value(self) -> None:
        pod = _healthy_pod("secret-pod", "prod")
        pod["spec"]["containers"][0]["env"] = [
            {"name": "APP_ENV", "value": "production"},
            {"name": "DB_PASSWORD", "value": "ULTRA_SECRET_DB_PASS_9876"},
            {"name": "API_TOKEN", "valueFrom": {"secretKeyRef": {"name": "api-sec", "key": "tok"}}},
        ]
        mock_k = self._create_mock_kubectl(resources={"pods": {"items": [pod]}})
        res = self._run_py("pods", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(res.returncode, 3)
        data = json.loads(res.stdout)
        codes = [f["code"] for f in data["findings"]]
        self.assertIn("POD_PLAINTEXT_SECRET_ENV", codes)
        self.assertIn("app:DB_PASSWORD", res.stdout)
        self.assertNotIn("ULTRA_SECRET_DB_PASS_9876", res.stdout + res.stderr)

    def test_stderr_redaction_on_kubectl_error(self) -> None:
        mock_k = self._create_mock_kubectl(
            version_rc=1,
            version_stderr="Unable to connect: Authorization: Bearer SECRET_ERR_BEARER https://u:ErrPass@10.0.0.1:6443\n",
        )
        res = self._run_py("cluster", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("SECRET_ERR_BEARER", res.stdout + res.stderr)
        self.assertNotIn("ErrPass", res.stdout + res.stderr)


class TestClusterAndNodesSubcommands(_BaseK8sTest):
    def test_cluster_healthy_json_and_human(self) -> None:
        mock_k = self._create_mock_kubectl()
        r_json = self._run_py("cluster", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(r_json.returncode, 0, r_json.stderr)
        data = json.loads(r_json.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["context"], "prod-cluster")
        self.assertTrue(data["server_reachable"])
        self.assertEqual(data["server_version"], "v1.31.1")

        r_hum = self._run_py("cluster", "--kubectl-bin", str(mock_k))
        self.assertEqual(r_hum.returncode, 0)
        self.assertIn("cluster: OK", r_hum.stdout)
        self.assertIn("prod-cluster", r_hum.stdout)

    def test_cluster_unreachable_server_missing(self) -> None:
        mock_k = self._create_mock_kubectl(
            version_payload={"clientVersion": {"gitVersion": "v1.31.2"}}
        )
        res = self._run_py("cluster", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertFalse(data["ok"])
        self.assertFalse(data["server_reachable"])
        self.assertEqual(data["findings"][0]["code"], "CLUSTER_UNREACHABLE")

    def test_cluster_context_unset_warning(self) -> None:
        mock_k = self._create_mock_kubectl(context_rc=1, context_stderr="error: current-context is not set\n")
        res = self._run_py("cluster", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(res.returncode, 3)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "warn")
        self.assertEqual(data["findings"][0]["code"], "CONTEXT_UNSET")

    def test_cluster_missing_kubectl_binary(self) -> None:
        res = self._run_py("cluster", "--kubectl-bin", str(self.tmp / "no-such-kubectl"), "--json")
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["findings"][0]["code"], "KUBECTL_MISSING")

    def test_cluster_timeout_handled_cleanly(self) -> None:
        mock_k = self._create_mock_kubectl(sleep_sec=3.0)
        res = self._run_py("cluster", "--kubectl-bin", str(mock_k), "--timeout", "1", "--json")
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        codes = [f["code"] for f in data["findings"]]
        self.assertIn("KUBECTL_TIMEOUT", codes)

    def test_cluster_invalid_json_handled_cleanly(self) -> None:
        mock_k = self._create_mock_kubectl(version_raw="not-valid-json{{{")
        res = self._run_py("cluster", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertEqual(data["findings"][0]["code"], "INVALID_JSON")

    def test_nodes_healthy_all_ready(self) -> None:
        mock_k = self._create_mock_kubectl()
        res = self._run_py("nodes", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        self.assertEqual(data["node_count"], 1)
        self.assertEqual(data["ready_count"], 1)
        self.assertEqual(data["findings"], [])

    def test_nodes_not_ready_and_pressures_critical(self) -> None:
        bad_node = {
            "metadata": {"name": "worker-bad"},
            "spec": {"unschedulable": False, "taints": [{"key": "node.kubernetes.io/unreachable", "effect": "NoSchedule"}]},
            "status": {
                "conditions": [
                    {"type": "Ready", "status": "False", "reason": "KubeletNotReady", "message": "PLEG unhealthy"},
                    {"type": "MemoryPressure", "status": "True", "message": "memory low"},
                    {"type": "DiskPressure", "status": "True", "message": "disk 95%"},
                    {"type": "PIDPressure", "status": "True", "message": "pids exhausted"},
                    {"type": "NetworkUnavailable", "status": "True", "message": "CNI down"},
                ]
            },
        }
        mock_k = self._create_mock_kubectl(resources={"nodes": {"items": [bad_node]}})
        res = self._run_py("nodes", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(res.returncode, 1)
        codes = {f["code"] for f in json.loads(res.stdout)["findings"]}
        self.assertTrue(
            {
                "NODE_NOT_READY",
                "NODE_MEMORY_PRESSURE",
                "NODE_DISK_PRESSURE",
                "NODE_PID_PRESSURE",
                "NODE_NETWORK_UNAVAILABLE",
            }.issubset(codes)
        )

    def test_nodes_cordoned_unschedulable_warning_and_selector(self) -> None:
        cordoned = _healthy_node("worker-maint")
        cordoned["spec"]["unschedulable"] = True
        inv = self.tmp / "nodes_inv.log"
        mock_k = self._create_mock_kubectl(resources={"nodes": {"items": [cordoned]}}, log_file=inv)
        res = self._run_py("nodes", "--kubectl-bin", str(mock_k), "--selector", "role=worker", "--json")
        self.assertEqual(res.returncode, 3)
        data = json.loads(res.stdout)
        self.assertEqual(data["unschedulable_count"], 1)
        self.assertEqual(data["findings"][0]["code"], "NODE_UNSCHEDULABLE")
        self.assertIn("--selector=role=worker", inv.read_text(encoding="utf-8"))


class TestPodsSubcommand(_BaseK8sTest):
    def test_pods_healthy_clean_exit_0(self) -> None:
        mock_k = self._create_mock_kubectl()
        res = self._run_py("pods", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        self.assertEqual(data["pod_count"], 1)
        self.assertEqual(data["unhealthy_count"], 0)
        self.assertEqual(data["findings"], [])

    def test_pods_crashloopbackoff_and_oomkilled(self) -> None:
        pod = _healthy_pod("crash-pod", "prod")
        pod["status"]["containerStatuses"] = [
            {
                "name": "app",
                "ready": False,
                "restartCount": 12,
                "state": {"waiting": {"reason": "CrashLoopBackOff", "message": "back-off 5m restarting"}},
                "lastState": {"terminated": {"reason": "OOMKilled", "exitCode": 137}},
            }
        ]
        mock_k = self._create_mock_kubectl(resources={"pods": {"items": [pod]}})
        res = self._run_py("pods", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(res.returncode, 1)
        codes = {f["code"] for f in json.loads(res.stdout)["findings"]}
        self.assertIn("POD_CRASH_LOOP_BACKOFF", codes)
        self.assertIn("POD_OOM_KILLED", codes)
        self.assertIn("POD_HIGH_RESTARTS", codes)

    def test_pods_imagepullbackoff_and_createcontainerconfigerror(self) -> None:
        pod1 = _healthy_pod("img-pod", "prod")
        pod1["status"]["containerStatuses"] = [
            {"name": "app", "ready": False, "restartCount": 0, "state": {"waiting": {"reason": "ImagePullBackOff"}}}
        ]
        pod2 = _healthy_pod("cfg-pod", "prod")
        pod2["status"]["containerStatuses"] = [
            {"name": "app", "ready": False, "restartCount": 0, "state": {"waiting": {"reason": "CreateContainerConfigError"}}}
        ]
        mock_k = self._create_mock_kubectl(resources={"pods": {"items": [pod1, pod2]}})
        res = self._run_py("pods", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(res.returncode, 1)
        codes = {f["code"] for f in json.loads(res.stdout)["findings"]}
        self.assertIn("POD_IMAGE_PULL_BACKOFF", codes)
        self.assertIn("POD_CREATE_CONTAINER_ERROR", codes)

    def test_pods_evicted_and_pending_unschedulable(self) -> None:
        evicted = {
            "metadata": {"name": "evicted-1", "namespace": "prod"},
            "spec": {"containers": [_healthy_container()]},
            "status": {"phase": "Failed", "reason": "Evicted", "message": "ephemeral-storage exceeded"},
        }
        pending = {
            "metadata": {"name": "pending-1", "namespace": "prod"},
            "spec": {"containers": [_healthy_container()]},
            "status": {
                "phase": "Pending",
                "conditions": [
                    {"type": "PodScheduled", "status": "False", "reason": "Unschedulable", "message": "0/3 nodes: Insufficient cpu"}
                ],
            },
        }
        mock_k = self._create_mock_kubectl(resources={"pods": {"items": [evicted, pending]}})
        res = self._run_py("pods", "--kubectl-bin", str(mock_k), "--all-namespaces", "--json")
        self.assertEqual(res.returncode, 1)
        codes = {f["code"] for f in json.loads(res.stdout)["findings"]}
        self.assertIn("POD_EVICTED", codes)
        self.assertIn("POD_PENDING_UNSCHEDULABLE", codes)

    def test_pods_init_container_stalled(self) -> None:
        pod = _healthy_pod("init-pod", "prod")
        pod["status"]["phase"] = "Pending"
        pod["status"]["initContainerStatuses"] = [
            {"name": "migrate", "restartCount": 3, "state": {"waiting": {"reason": "CrashLoopBackOff"}}}
        ]
        mock_k = self._create_mock_kubectl(resources={"pods": {"items": [pod]}})
        res = self._run_py("pods", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(res.returncode, 1)
        codes = {f["code"] for f in json.loads(res.stdout)["findings"]}
        self.assertIn("POD_INIT_STALLED", codes)

    def test_pods_high_restarts_and_not_ready(self) -> None:
        pod = _healthy_pod("flaky-pod", "prod")
        pod["status"]["containerStatuses"] = [
            {"name": "app", "ready": False, "restartCount": 6, "state": {"running": {}}}
        ]
        mock_k = self._create_mock_kubectl(resources={"pods": {"items": [pod]}})
        res = self._run_py("pods", "--kubectl-bin", str(mock_k), "--restart-threshold", "5", "--json")
        self.assertEqual(res.returncode, 3)
        codes = {f["code"] for f in json.loads(res.stdout)["findings"]}
        self.assertIn("POD_HIGH_RESTARTS", codes)
        self.assertIn("POD_NOT_READY", codes)

    def test_pods_missing_probes_limits_latest_privileged_hostns(self) -> None:
        pod = {
            "metadata": {"name": "risky-pod", "namespace": "prod"},
            "spec": {
                "hostPID": True,
                "hostNetwork": True,
                "containers": [
                    {
                        "name": "risky",
                        "image": "nginx:latest",
                        "securityContext": {"privileged": True},
                    }
                ],
            },
            "status": {
                "phase": "Running",
                "containerStatuses": [{"name": "risky", "ready": True, "restartCount": 0, "state": {"running": {}}}],
            },
        }
        mock_k = self._create_mock_kubectl(resources={"pods": {"items": [pod]}})
        res = self._run_py("pods", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(res.returncode, 3)
        codes = {f["code"] for f in json.loads(res.stdout)["findings"]}
        self.assertTrue(
            {
                "POD_MISSING_PROBES",
                "POD_MISSING_RESOURCE_LIMITS",
                "POD_LATEST_IMAGE_TAG",
                "POD_PRIVILEGED_CONTAINER",
                "POD_HOST_NAMESPACE",
            }.issubset(codes)
        )

    def test_pods_succeeded_job_skips_probe_warnings(self) -> None:
        job_pod = {
            "metadata": {"name": "batch-job-abc", "namespace": "prod", "ownerReferences": [{"kind": "Job", "name": "batch-job"}]},
            "spec": {"containers": [{"name": "job", "image": "busybox:1.36"}]},
            "status": {"phase": "Succeeded", "containerStatuses": [{"name": "job", "ready": False, "restartCount": 0}]},
        }
        mock_k = self._create_mock_kubectl(resources={"pods": {"items": [job_pod]}})
        res = self._run_py("pods", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(res.returncode, 0)
        self.assertEqual(json.loads(res.stdout)["findings"], [])

    def test_pods_redacts_secrets_in_waiting_and_condition_messages(self) -> None:
        pod = _healthy_pod("leak-pod", "prod")
        pod["status"]["containerStatuses"] = [
            {
                "name": "app",
                "ready": False,
                "restartCount": 1,
                "state": {
                    "waiting": {
                        "reason": "ImagePullBackOff",
                        "message": "failed https://user:RegSecret99@reg.internal/img Authorization: Bearer RegBearer99",
                    }
                },
            }
        ]
        mock_k = self._create_mock_kubectl(resources={"pods": {"items": [pod]}})
        res = self._run_py("pods", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("RegSecret99", res.stdout)
        self.assertNotIn("RegBearer99", res.stdout)


class TestEventsWorkloadsStorageSubcommands(_BaseK8sTest):
    def test_events_empty_clean_exit_0(self) -> None:
        mock_k = self._create_mock_kubectl()
        res = self._run_py("events", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        self.assertEqual(data["warning_count"], 0)

    def test_events_warnings_sorted_categorized_and_redacted(self) -> None:
        events = [
            {
                "type": "Warning",
                "reason": "FailedScheduling",
                "count": 3,
                "lastTimestamp": "2026-12-06T08:00:00Z",
                "involvedObject": {"kind": "Pod", "namespace": "prod", "name": "api-1"},
                "message": "0/2 nodes available",
            },
            {
                "type": "Warning",
                "reason": "Failed",
                "count": 5,
                "lastTimestamp": "2026-12-06T09:00:00Z",
                "involvedObject": {"kind": "Pod", "namespace": "prod", "name": "api-2"},
                "message": "pull failed Cookie: sid=EVENT_COOKIE_SECRET token=EVENT_TOK_99",
            },
        ]
        mock_k = self._create_mock_kubectl(resources={"events": {"items": events}})
        res = self._run_py("events", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(res.returncode, 3)
        data = json.loads(res.stdout)
        self.assertEqual(data["warning_count"], 2)
        self.assertEqual(data["events"][0]["timestamp"], "2026-12-06T09:00:00Z")
        self.assertEqual(data["reason_counts"]["Failed"], 5)
        self.assertNotIn("EVENT_COOKIE_SECRET", res.stdout)
        self.assertNotIn("EVENT_TOK_99", res.stdout)

    def test_events_limit_and_include_normal(self) -> None:
        events = [
            {"type": "Normal", "reason": "Scheduled", "count": 1, "lastTimestamp": "2026-12-06T09:00:00Z", "involvedObject": {"kind": "Pod", "name": "p1"}, "message": "ok"},
            {"type": "Normal", "reason": "Started", "count": 1, "lastTimestamp": "2026-12-06T09:01:00Z", "involvedObject": {"kind": "Pod", "name": "p2"}, "message": "ok"},
        ]
        mock_k = self._create_mock_kubectl(resources={"events": {"items": events}})
        res = self._run_py("events", "--kubectl-bin", str(mock_k), "--include-normal", "--limit", "1", "--json")
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        self.assertEqual(data["event_count"], 1)
        self.assertEqual(data["events"][0]["reason"], "Started")

    def test_workloads_healthy_multi_replica(self) -> None:
        mock_k = self._create_mock_kubectl()
        res = self._run_py("workloads", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(res.returncode, 0)
        self.assertEqual(json.loads(res.stdout)["findings"], [])

    def test_workloads_unavailable_and_progress_deadline_exceeded(self) -> None:
        dep = _healthy_deployment("checkout", "prod", replicas=3)
        dep["status"]["readyReplicas"] = 1
        dep["status"]["unavailableReplicas"] = 2
        dep["status"]["conditions"] = [
            {"type": "Progressing", "status": "False", "reason": "ProgressDeadlineExceeded", "message": "timed out"}
        ]
        mock_k = self._create_mock_kubectl(resources={"deployments,statefulsets,daemonsets": {"items": [dep]}})
        res = self._run_py("workloads", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(res.returncode, 1)
        codes = {f["code"] for f in json.loads(res.stdout)["findings"]}
        self.assertIn("WORKLOAD_UNAVAILABLE_REPLICAS", codes)
        self.assertIn("WORKLOAD_PROGRESS_DEADLINE_EXCEEDED", codes)

    def test_workloads_single_replica_recreate_paused_warnings(self) -> None:
        dep = _healthy_deployment("solo", "prod", replicas=1)
        dep["spec"]["strategy"] = {"type": "Recreate"}
        dep["spec"]["paused"] = True
        mock_k = self._create_mock_kubectl(resources={"deployments,statefulsets,daemonsets": {"items": [dep]}})
        res = self._run_py("workloads", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(res.returncode, 3)
        codes = {f["code"] for f in json.loads(res.stdout)["findings"]}
        self.assertTrue(
            {"WORKLOAD_SINGLE_REPLICA", "WORKLOAD_RECREATE_STRATEGY", "WORKLOAD_PAUSED"}.issubset(codes)
        )

    def test_workloads_statefulset_and_daemonset_degraded(self) -> None:
        sts = {
            "kind": "StatefulSet",
            "metadata": {"name": "db", "namespace": "prod"},
            "spec": {"replicas": 3, "template": {"spec": {"containers": [_healthy_container()]}}},
            "status": {"readyReplicas": 2},
        }
        ds = {
            "kind": "DaemonSet",
            "metadata": {"name": "agent", "namespace": "kube-system"},
            "spec": {"template": {"spec": {"containers": [_healthy_container()]}}},
            "status": {"desiredNumberScheduled": 4, "numberReady": 3, "numberUnavailable": 1},
        }
        mock_k = self._create_mock_kubectl(resources={"deployments,statefulsets,daemonsets": {"items": [sts, ds]}})
        res = self._run_py("workloads", "--kubectl-bin", str(mock_k), "--all-namespaces", "--json")
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertEqual(data["workload_count"], 2)
        unavail = [f for f in data["findings"] if f["code"] == "WORKLOAD_UNAVAILABLE_REPLICAS"]
        self.assertEqual(len(unavail), 2)

    def test_storage_healthy_bound_pvc_and_pv(self) -> None:
        mock_k = self._create_mock_kubectl()
        res = self._run_py("storage", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        self.assertEqual(data["pvc_count"], 1)
        self.assertEqual(data["pv_count"], 1)

    def test_storage_pvc_pending_lost_and_pv_failed_released(self) -> None:
        pvcs = [
            {"metadata": {"name": "p1", "namespace": "prod"}, "spec": {"storageClassName": "fast"}, "status": {"phase": "Pending"}},
            {"metadata": {"name": "p2", "namespace": "prod"}, "spec": {"storageClassName": "fast"}, "status": {"phase": "Lost"}},
        ]
        pvs = [
            {"metadata": {"name": "pv-fail"}, "spec": {"persistentVolumeReclaimPolicy": "Retain"}, "status": {"phase": "Failed"}},
            {"metadata": {"name": "pv-rel"}, "spec": {"persistentVolumeReclaimPolicy": "Retain"}, "status": {"phase": "Released"}},
        ]
        mock_k = self._create_mock_kubectl(
            resources={"persistentvolumeclaims": {"items": pvcs}, "persistentvolumes": {"items": pvs}}
        )
        res = self._run_py("storage", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(res.returncode, 1)
        codes = {f["code"] for f in json.loads(res.stdout)["findings"]}
        self.assertTrue({"PVC_PENDING", "PVC_LOST", "PV_FAILED", "PV_RELEASED"}.issubset(codes))

    def test_storage_pv_rbac_forbidden_degrades_to_warning(self) -> None:
        mock_k = self._create_mock_kubectl(
            resource_errors={
                "persistentvolumes": (1, 'Error from server (Forbidden): persistentvolumes is forbidden: User "dev" cannot list\n')
            }
        )
        res = self._run_py("storage", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(res.returncode, 3)
        data = json.loads(res.stdout)
        self.assertEqual(data["pvc_count"], 1)
        self.assertEqual(data["findings"][0]["code"], "PV_LIST_FORBIDDEN")


class TestLogsRolloutPreflightAndSummary(_BaseK8sTest):
    def test_logs_clean_no_errors_exit_0(self) -> None:
        mock_k = self._create_mock_kubectl(logs_stdout="INFO started\nINFO health ok\n")
        res = self._run_py("logs", "--kubectl-bin", str(mock_k), "--pod", "api-1", "--namespace", "prod", "--json")
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        self.assertEqual(data["analysis"]["line_count"], 2)
        self.assertEqual(data["analysis"]["matched_error_lines"], 0)

    def test_logs_categorizes_errors_redacts_secrets_and_caps_line_length(self) -> None:
        long_err = "ERROR dial tcp 10.0.0.5:5432: connect: connection refused Authorization: Bearer LOG_BEARER_SECRET " + ("x" * 400)
        logs = "\n".join(
            [
                "FATAL out of memory while processing Cookie: session=\"LOG_COOKIE_SECRET\"",
                "ERROR lookup db.prod.svc.cluster.local: no such host postgres://u:LOG_PG_PASS@db/app",
                long_err,
            ]
        ) + "\n"
        mock_k = self._create_mock_kubectl(logs_stdout=logs)
        res = self._run_py("logs", "--kubectl-bin", str(mock_k), "--pod", "api-1", "--json")
        self.assertEqual(res.returncode, 3)
        data = json.loads(res.stdout)
        cats = data["analysis"]["categories"]
        self.assertEqual(cats["oom_or_killed"], 1)
        self.assertEqual(cats["dns_failure"], 1)
        self.assertEqual(cats["connection_refused"], 1)
        for sample in data["analysis"]["samples"]:
            self.assertLessEqual(len(sample), 300)
        for secret in ("LOG_BEARER_SECRET", "LOG_COOKIE_SECRET", "LOG_PG_PASS"):
            self.assertNotIn(secret, res.stdout)

    def test_logs_passes_container_previous_since_tail_and_separator(self) -> None:
        inv = self.tmp / "logs_inv.log"
        mock_k = self._create_mock_kubectl(log_file=inv)
        res = self._run_py(
            "logs",
            "--kubectl-bin",
            str(mock_k),
            "--pod",
            "api-1",
            "--namespace",
            "prod",
            "--container",
            "app",
            "--tail",
            "50",
            "--since",
            "30m",
            "--previous",
            "--json",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        recorded = json.loads(inv.read_text(encoding="utf-8").strip())
        self.assertIn("--namespace=prod", recorded)
        self.assertIn("--container=app", recorded)
        self.assertIn("--tail=50", recorded)
        self.assertIn("--since=30m", recorded)
        self.assertIn("--previous", recorded)
        self.assertEqual(recorded[-2:], ["--", "api-1"])

    def test_logs_never_passes_follow_flag(self) -> None:
        inv = self.tmp / "logs_nofollow.log"
        mock_k = self._create_mock_kubectl(log_file=inv)
        res = self._run_py("logs", "--kubectl-bin", str(mock_k), "--pod", "api-1", "--json")
        self.assertEqual(res.returncode, 0)
        recorded = json.loads(inv.read_text(encoding="utf-8").strip())
        self.assertNotIn("-f", recorded)
        self.assertNotIn("--follow", recorded)

    def test_rollout_preflight_safe_to_rollout_true(self) -> None:
        mock_k = self._create_mock_kubectl()
        res = self._run_py(
            "rollout-preflight",
            "--kubectl-bin",
            str(mock_k),
            "--namespace",
            "prod",
            "--deployment",
            "api",
            "--json",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data["ok"])
        self.assertTrue(data["safe_to_rollout"])
        self.assertEqual(data["deployment_count"], 1)
        self.assertTrue(any("--dry-run=server" in s for s in data["recommended_next_steps"]))

    def test_rollout_preflight_blocks_on_pdb_zero_disruptions(self) -> None:
        mock_k = self._create_mock_kubectl(
            resources={"poddisruptionbudgets": {"items": [_healthy_pdb(allowed=0)]}}
        )
        res = self._run_py(
            "rollout-preflight", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json"
        )
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertFalse(data["safe_to_rollout"])
        self.assertIn("PDB_DISRUPTIONS_BLOCKED", [f["code"] for f in data["findings"]])

    def test_rollout_preflight_blocks_on_degraded_deployment_or_notready_node(self) -> None:
        bad_node = _healthy_node("node-1")
        bad_node["status"]["conditions"][0]["status"] = "False"
        mock_k = self._create_mock_kubectl(resources={"nodes": {"items": [bad_node]}})
        res = self._run_py(
            "rollout-preflight", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json"
        )
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertFalse(data["safe_to_rollout"])
        self.assertIn("NODE_NOT_READY", [f["code"] for f in data["findings"]])

    def test_rollout_preflight_warns_on_missing_pdb_and_single_replica(self) -> None:
        dep_multi = _healthy_deployment("web", "prod", replicas=3)
        dep_solo = _healthy_deployment("cron", "prod", replicas=1)
        mock_k = self._create_mock_kubectl(
            resources={
                "deployments": {"items": [dep_multi, dep_solo]},
                "poddisruptionbudgets": {"items": []},
            }
        )
        res = self._run_py(
            "rollout-preflight", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json"
        )
        self.assertEqual(res.returncode, 3)
        data = json.loads(res.stdout)
        self.assertTrue(data["safe_to_rollout"])
        codes = {f["code"] for f in data["findings"]}
        self.assertIn("PDB_MISSING", codes)
        self.assertIn("WORKLOAD_SINGLE_REPLICA", codes)

    def test_summary_aggregates_clean_warn_and_critical_states(self) -> None:
        # Clean summary -> exit 0
        mock_clean = self._create_mock_kubectl(name="k-clean")
        r0 = self._run_py("summary", "--kubectl-bin", str(mock_clean), "--all-namespaces", "--json")
        self.assertEqual(r0.returncode, 0, r0.stdout + r0.stderr)
        d0 = json.loads(r0.stdout)
        self.assertEqual(d0["status"], "ok")
        self.assertEqual(d0["counts"]["nodes_ready"], 1)

        # Warn summary -> exit 3 (human output renders summary: WARN)
        cordoned = _healthy_node("node-cordon")
        cordoned["spec"]["unschedulable"] = True
        mock_warn = self._create_mock_kubectl(resources={"nodes": {"items": [cordoned]}}, name="k-warn")
        r3 = self._run_py("summary", "--kubectl-bin", str(mock_warn), "--all-namespaces")
        self.assertEqual(r3.returncode, 3)
        self.assertIn("summary: WARN", r3.stdout)

        # Critical summary -> exit 1
        pvc_pend = {"metadata": {"name": "stuck", "namespace": "prod"}, "spec": {}, "status": {"phase": "Pending"}}
        mock_fail = self._create_mock_kubectl(
            resources={"persistentvolumeclaims": {"items": [pvc_pend]}}, name="k-fail"
        )
        r1 = self._run_py("summary", "--kubectl-bin", str(mock_fail), "--all-namespaces", "--json")
        self.assertEqual(r1.returncode, 1)
        self.assertEqual(json.loads(r1.stdout)["status"], "fail")

    def test_rollout_preflight_blocks_when_target_deployment_missing(self) -> None:
        mock_k = self._create_mock_kubectl(resources={"deployment": {}})
        res = self._run_py(
            "rollout-preflight",
            "--kubectl-bin",
            str(mock_k),
            "--namespace",
            "prod",
            "--deployment",
            "ghost",
            "--json",
        )
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertFalse(data["safe_to_rollout"])
        self.assertIn("RESOURCE_NOT_FOUND", [f["code"] for f in data["findings"]])

    def test_subprocess_sets_lc_all_c_and_no_color(self) -> None:
        env_file = self.tmp / "env_dump.json"
        mock_k = self._create_mock_kubectl(env_dump_file=env_file)
        res = self._run_py("cluster", "--kubectl-bin", str(mock_k), "--json")
        self.assertEqual(res.returncode, 0)
        dumped = json.loads(env_file.read_text(encoding="utf-8"))
        self.assertEqual(dumped["LC_ALL"], "C")
        self.assertEqual(dumped["NO_COLOR"], "1")

    def test_logs_redacts_multiline_and_truncated_pem_and_pgp_private_keys(self) -> None:
        logs = "\n".join(
            [
                "INFO starting tls loader",
                "ERROR x509: bad certificate while loading key:",
                "-----BEGIN RSA PRIVATE KEY-----",
                "MIIEpAIBAAKCAQEAMULTILINE_RSA_SECRET_LINE1",
                "MIIEpAIBAAKCAQEAMULTILINE_RSA_SECRET_LINE2",
                "-----END RSA PRIVATE KEY-----",
                "-----BEGIN PGP PRIVATE KEY BLOCK-----",
                "lQOYBGPGP_SECRET_PAYLOAD_LINE1",
                "-----END PGP PRIVATE KEY BLOCK-----",
                "ERROR truncated key at tail:",
                "-----BEGIN EC PRIVATE KEY-----",
                "MHcCAQEEITRUNCATED_UNTERMINATED_EC_SECRET",
            ]
        ) + "\n"
        mock_k = self._create_mock_kubectl(logs_stdout=logs)
        res = self._run_py("logs", "--kubectl-bin", str(mock_k), "--pod", "tls-pod", "--json")
        self.assertEqual(res.returncode, 3, res.stdout + res.stderr)
        for secret in (
            "MULTILINE_RSA_SECRET_LINE1",
            "MULTILINE_RSA_SECRET_LINE2",
            "PGP_SECRET_PAYLOAD_LINE1",
            "TRUNCATED_UNTERMINATED_EC_SECRET",
        ):
            self.assertNotIn(secret, res.stdout)
        self.assertIn("[REDACTED_PRIVATE_KEY]", res.stdout)

    def test_redact_structured_json_secrets_and_non_eyj_jwts(self) -> None:
        non_eyj_jwt = "eyAiYWxnIjogIkhTMjU2IiB9.eyAic3ViIjogIjEyMzQ1IiB9.JSON_JWT_SIG_SECRET_999"
        json_line = (
            '{"level":"error","Authorization":"Bearer JSON_BEARER_SEC",'
            '"Cookie":"sid=JSON_COOKIE_SEC; raw=\\"nested;semi_sec\\"",'
            '"password":"JSON_PASS_SEC","token":"JSON_TOK_SEC",'
            '"client-key-data":"JSON_CKD_SEC",'
            f'"jwt":"{non_eyj_jwt}","user":"alice"}}'
        )
        out = k8s_diagnose.redact_text(json_line)
        for secret in (
            "JSON_BEARER_SEC",
            "JSON_COOKIE_SEC",
            "nested;semi_sec",
            "JSON_PASS_SEC",
            "JSON_TOK_SEC",
            "JSON_CKD_SEC",
            "JSON_JWT_SIG_SECRET_999",
        ):
            self.assertNotIn(secret, out, f"secret leaked in JSON redaction: {out}")
        self.assertIn('"user":"alice"', out)

    def test_pem_redaction_strictly_linear_on_6000_unmatched_begin_headers(self) -> None:
        adv = "-----BEGIN PRIVATE KEY-----\n" * 6000
        t0 = time.monotonic()
        out = k8s_diagnose.redact_pem_private_keys(adv)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5, f"PEM redaction not O(N): took {elapsed:.4f}s")
        self.assertEqual(out, "[REDACTED_PRIVATE_KEY]")

    def test_bounded_popen_stops_at_output_cap_and_logs_passes_limit_bytes(self) -> None:
        inv = self.tmp / "limit_bytes.log"
        mock_k = self._create_mock_kubectl(log_file=inv)
        r_log = self._run_py("logs", "--kubectl-bin", str(mock_k), "--pod", "api-1", "--json")
        self.assertEqual(r_log.returncode, 0, r_log.stderr)
        recorded = json.loads(inv.read_text(encoding="utf-8").strip())
        self.assertIn(f"--limit-bytes={k8s_diagnose.MAX_OUTPUT_BYTES}", recorded)

        flood_bin = _make_executable(
            self.tmp / "mock-flood",
            f"""#!{sys.executable}
import sys
chunk = b"A" * 65536
for _ in range(100):
    try:
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
    except BrokenPipeError:
        break
""",
        )
        with mock.patch.object(k8s_diagnose, "MAX_OUTPUT_BYTES", 2048):
            runner = k8s_diagnose.KubectlRunner(kubectl_bin=str(flood_bin), timeout_sec=5)
            res = runner.run(["logs", "--", "flood-pod"])
        self.assertTrue(res["ok"])
        self.assertTrue(res["truncated"])
        self.assertEqual(len(res["stdout"]), 2048)

    def test_summary_handles_pods_failure_without_keyerror_and_uniform_missing_kubectl_schema(self) -> None:
        mock_err = self._create_mock_kubectl(
            resource_errors={"pods": (1, "Error from server (Forbidden): pods is forbidden\n")},
            name="k-pods-err",
        )
        r_err = self._run_py("summary", "--kubectl-bin", str(mock_err), "--namespace", "prod", "--json")
        self.assertEqual(r_err.returncode, 1, r_err.stderr)
        d_err = json.loads(r_err.stdout)
        self.assertFalse(d_err["ok"])
        self.assertEqual(d_err["counts"]["pods_unhealthy"], 0)
        self.assertIn("KUBECTL_RBAC_FORBIDDEN", [f["code"] for f in d_err["findings"]])

        r_miss = self._run_py("summary", "--kubectl-bin", str(self.tmp / "missing-k"), "--json")
        self.assertEqual(r_miss.returncode, 1)
        d_miss = json.loads(r_miss.stdout)
        self.assertEqual(set(d_miss.keys()), {"command", "ok", "status", "counts", "cluster", "findings"})
        self.assertEqual(set(d_miss["counts"].keys()), set(d_err["counts"].keys()))
        self.assertEqual(set(d_miss["cluster"].keys()), {"context", "server_reachable", "client_version", "server_version"})

    def test_pods_failed_unknown_init_and_ephemeral_containers(self) -> None:
        failed_pod = {
            "metadata": {"name": "failed-1", "namespace": "prod"},
            "spec": {
                "initContainers": [
                    {
                        "name": "init-sec",
                        "image": "busybox:1.36",
                        "securityContext": {"privileged": True},
                        "env": [{"name": "INIT_TOKEN", "value": "INIT_SECRET_LEAK_777"}],
                    }
                ],
                "ephemeralContainers": [
                    {
                        "name": "dbg",
                        "image": "busybox:1.36",
                        "securityContext": {"privileged": True},
                    }
                ],
                "containers": [_healthy_container()],
            },
            "status": {
                "phase": "Failed",
                "reason": "DeadlineExceeded",
                "message": "Pod was active on the node longer than the specified deadline",
                "initContainerStatuses": [
                    {
                        "name": "init-sec",
                        "restartCount": 6,
                        "lastState": {"terminated": {"reason": "OOMKilled", "exitCode": 137}},
                    }
                ],
                "ephemeralContainerStatuses": [
                    {
                        "name": "dbg",
                        "restartCount": 0,
                        "state": {"terminated": {"reason": "OOMKilled", "exitCode": 137}},
                    }
                ],
            },
        }
        unknown_pod = {
            "metadata": {"name": "unk-1", "namespace": "prod"},
            "spec": {"containers": [_healthy_container()]},
            "status": {"phase": "Unknown", "message": "Node lost"},
        }
        mock_k = self._create_mock_kubectl(resources={"pods": {"items": [failed_pod, unknown_pod]}})
        res = self._run_py("pods", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(res.returncode, 1)
        codes = {f["code"] for f in json.loads(res.stdout)["findings"]}
        self.assertTrue(
            {
                "POD_FAILED",
                "POD_UNKNOWN",
                "POD_OOM_KILLED",
                "POD_HIGH_RESTARTS",
                "POD_PRIVILEGED_CONTAINER",
                "POD_PLAINTEXT_SECRET_ENV",
            }.issubset(codes)
        )
        self.assertNotIn("INIT_SECRET_LEAK_777", res.stdout)

    def test_rollout_preflight_pdb_selector_filtering_empty_pdb_and_rolling_update_checks(self) -> None:
        unrelated_pdb = _healthy_pdb("other-pdb", "prod", app_label="other-svc", allowed=0)
        unrelated_pdb["status"]["expectedPods"] = 2
        empty_pdb = _healthy_pdb("empty-pdb", "prod", app_label="api", allowed=0)
        empty_pdb["status"]["expectedPods"] = 0
        healthy_api_pdb = _healthy_pdb("api-pdb", "prod", app_label="api", allowed=1)
        healthy_api_pdb["status"]["expectedPods"] = 2
        mock_ok = self._create_mock_kubectl(
            resources={"poddisruptionbudgets": {"items": [unrelated_pdb, empty_pdb, healthy_api_pdb]}},
            name="k-pdb-filter",
        )
        r_ok = self._run_py(
            "rollout-preflight", "--kubectl-bin", str(mock_ok), "--namespace", "prod", "--deployment", "api", "--json"
        )
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout)
        self.assertTrue(json.loads(r_ok.stdout)["safe_to_rollout"])

        deadlock_dep = _healthy_deployment("api", "prod", replicas=2)
        deadlock_dep["spec"]["strategy"] = {
            "type": "RollingUpdate",
            "rollingUpdate": {"maxUnavailable": 0, "maxSurge": 0},
        }
        mock_dl = self._create_mock_kubectl(resources={"deployment": deadlock_dep}, name="k-dl")
        r_dl = self._run_py(
            "rollout-preflight", "--kubectl-bin", str(mock_dl), "--namespace", "prod", "--deployment", "api", "--json"
        )
        self.assertEqual(r_dl.returncode, 1)
        d_dl = json.loads(r_dl.stdout)
        self.assertFalse(d_dl["safe_to_rollout"])
        self.assertIn("WORKLOAD_ROLLOUT_DEADLOCK", [f["code"] for f in d_dl["findings"]])

        full_dep = _healthy_deployment("api", "prod", replicas=3)
        full_dep["spec"]["strategy"] = {
            "type": "RollingUpdate",
            "rollingUpdate": {"maxUnavailable": "100%", "maxSurge": "25%"},
        }
        mock_full = self._create_mock_kubectl(resources={"deployment": full_dep}, name="k-full")
        r_full = self._run_py(
            "rollout-preflight", "--kubectl-bin", str(mock_full), "--namespace", "prod", "--deployment", "api", "--json"
        )
        self.assertEqual(r_full.returncode, 3)
        self.assertIn("WORKLOAD_ROLLOUT_UNSAFE_MAX_UNAVAILABLE", [f["code"] for f in json.loads(r_full.stdout)["findings"]])

    def test_storage_detects_terminating_pvc_and_pv(self) -> None:
        pvcs = [
            {
                "metadata": {"name": "term-pvc", "namespace": "prod", "deletionTimestamp": "2026-12-06T09:00:00Z"},
                "spec": {"storageClassName": "gp3"},
                "status": {"phase": "Bound"},
            }
        ]
        pvs = [
            {
                "metadata": {"name": "term-pv", "deletionTimestamp": "2026-12-06T09:00:00Z"},
                "spec": {"persistentVolumeReclaimPolicy": "Delete"},
                "status": {"phase": "Bound"},
            }
        ]
        mock_k = self._create_mock_kubectl(
            resources={"persistentvolumeclaims": {"items": pvcs}, "persistentvolumes": {"items": pvs}}
        )
        res = self._run_py("storage", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(res.returncode, 3)
        data = json.loads(res.stdout)
        codes = {f["code"] for f in data["findings"]}
        self.assertIn("PVC_TERMINATING", codes)
        self.assertIn("PV_TERMINATING", codes)
        self.assertEqual(data["pvcs"][0]["phase"], "Terminating")
        self.assertEqual(data["pvs"][0]["phase"], "Terminating")

    def test_logs_classifies_multi_container_waiting_no_previous_and_empty_guidance(self) -> None:
        cases = [
            ("error: a container name must be specified for pod api-1, choose one of: [app sidecar]\n", "LOG_CONTAINER_REQUIRED", "--container"),
            ('Error from server (BadRequest): container "app" in pod "api-1" is waiting to start: ContainerCreating\n', "LOG_CONTAINER_WAITING", "--previous"),
            ('Error from server (BadRequest): previous terminated container "app" in pod "api-1" not found\n', "LOG_NO_PREVIOUS", "without --previous"),
        ]
        for idx, (stderr_msg, expected_code, expected_hint) in enumerate(cases):
            mk = self._create_mock_kubectl(logs_rc=1, logs_stderr=stderr_msg, name=f"k-logerr-{idx}")
            r = self._run_py("logs", "--kubectl-bin", str(mk), "--pod", "api-1", "--json")
            self.assertEqual(r.returncode, 1)
            f = json.loads(r.stdout)["findings"][0]
            self.assertEqual(f["code"], expected_code)
            self.assertIn(expected_hint, f["remediation"])

        mk_empty = self._create_mock_kubectl(logs_stdout="", name="k-logempty")
        r_empty = self._run_py("logs", "--kubectl-bin", str(mk_empty), "--pod", "api-1", "--json")
        self.assertEqual(r_empty.returncode, 0)
        d_empty = json.loads(r_empty.stdout)
        self.assertEqual(d_empty["findings"][0]["code"], "LOG_EMPTY")
        self.assertIn("--previous", d_empty["findings"][0]["remediation"])

    def test_events_v1_series_workloads_strip_pod_labels_and_init_audit(self) -> None:
        v1_events = [
            {
                "type": "Warning",
                "reason": "BackOff",
                "series": {"count": 9, "lastObservedTime": "2026-12-06T10:15:00Z"},
                "regarding": {"kind": "Pod", "namespace": "prod", "name": "api-v1"},
                "note": "Back-off restarting failed container",
            }
        ]
        dep = _healthy_deployment("api", "prod", replicas=2)
        dep["spec"]["template"]["spec"]["initContainers"] = [
            {"name": "init-bad", "image": "busybox:latest", "securityContext": {"privileged": True}}
        ]
        mock_k = self._create_mock_kubectl(
            resources={
                "events": {"items": v1_events},
                "deployments,statefulsets,daemonsets": {"items": [dep]},
            }
        )
        r_ev = self._run_py("events", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(r_ev.returncode, 3)
        d_ev = json.loads(r_ev.stdout)
        self.assertEqual(d_ev["events"][0]["timestamp"], "2026-12-06T10:15:00Z")
        self.assertEqual(d_ev["events"][0]["count"], 9)
        self.assertEqual(d_ev["events"][0]["object"], "prod/Pod/api-v1")

        r_wk = self._run_py("workloads", "--kubectl-bin", str(mock_k), "--namespace", "prod", "--json")
        self.assertEqual(r_wk.returncode, 3)
        d_wk = json.loads(r_wk.stdout)
        self.assertNotIn("pod_labels", d_wk["workloads"][0])
        codes = {f["code"] for f in d_wk["findings"]}
        self.assertIn("WORKLOAD_PRIVILEGED_CONTAINER", codes)
        self.assertIn("WORKLOAD_LATEST_IMAGE_TAG", codes)

    def test_kubeconfig_owner_mismatch_and_p2_hygiene_checks(self) -> None:
        kc = self.tmp / "kc_owner"
        kc.write_text("apiVersion: v1\nkind: Config\n", encoding="utf-8")
        kc.chmod(0o600)
        with mock.patch.object(os, "getuid", return_value=os.getuid() + 1):
            _, findings = k8s_diagnose.audit_kubeconfig_path(str(kc))
        self.assertEqual(findings[0]["code"], "KUBECONFIG_OWNER_MISMATCH")

        spaced_kc = self.tmp / "kc_space "
        spaced_kc.write_text("apiVersion: v1\nkind: Config\n", encoding="utf-8")
        spaced_kc.chmod(0o644)
        with mock.patch.dict(os.environ, {"KUBECONFIG": str(spaced_kc)}):
            _, env_findings = k8s_diagnose.resolve_kubeconfig_audit(None)
        self.assertEqual(env_findings[0]["code"], "KUBECONFIG_PERMISSIVE")

        self.assertNotIn("import shutil", DIAGNOSE_PY.read_text(encoding="utf-8"))
        self.assertNotIn("nginx-admin", SKILL_MD.read_text(encoding="utf-8"))
        sh_text = WRAPPER_SH.read_text(encoding="utf-8")
        self.assertIn('dirname -- "$SOURCE"', sh_text)
        self.assertIn('readlink -- "$SOURCE"', sh_text)
        self.assertIn('command -v -- "$PYTHON_BIN"', sh_text)


if __name__ == "__main__":
    unittest.main()
